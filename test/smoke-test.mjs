// test/smoke-test.mjs — @local/sodp-operation 全量冒烟测试（不入发布包）。
// 基于 node:http Mock NewPi Server，可在 DSH Node 或系统 node 下运行：
//   ELECTRON_RUN_AS_NODE=1 "$DSH_NODE_EXECUTABLE" test/smoke-test.mjs
//   node test/smoke-test.mjs
//
// 用例分组（LOOP_ENGINEERING 卡 4.3）：
// 1. Config 契约：全部字段 volatile；apiKey 有 role secret；凭据库值全为词法值（无裸 true/1）。
// 2. 护栏契约：readonly 时 tools/list 无 readOnly:false 与 sodp_incident_create；tools/call 写工具 isError；toolDomains=core 时 bi/worker/parser 被过滤。
// 3. 编排契约：investigate 内网 IP 不触发情报请求；knowledge 500 时主结果成功 + partial_errors；20KB raw_event 后总输出 < 24KB。
// 4. 本地联动契约：Hash 精确且请求体无文件字节；`../../` 越界路径拒绝。
// 5. package.json#files 覆盖所有运行时 import 路径。

import { createServer } from 'node:http'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)))
const MCP_SERVER = join(ROOT, 'mcp', 'newpi-mcp-server.mjs')

const assertions = []
function check(name, ok) {
  assertions.push({ name, ok })
  console.log(`${ok ? 'PASS' : 'FAIL'}: ${name}`)
}

// ---- Mock NewPi Server ----
const requests = []
const state = { knowledgeStatus: 200, detailStatus: 200, maliciousSha256: '' }
const mockTools = [
  { name: 'sodp_alarm_search', label: 'SODP alarm search', description: 'search', category: 'sodp', readOnly: true, parameters: { type: 'object', properties: {} } },
  { name: 'sodp_alarm_detail', label: 'SODP alarm detail', description: 'detail', category: 'sodp', readOnly: true, parameters: { type: 'object', properties: {} } },
  { name: 'sodp_alarm_update_status', label: 'SODP alarm update status', description: 'write', category: 'sodp', readOnly: false, parameters: { type: 'object', properties: {} } },
  { name: 'sodp_incident_detail', label: 'SODP incident detail', description: 'detail', category: 'sodp', readOnly: true, parameters: { type: 'object', properties: {} } },
  { name: 'sodp_incident_update_status', label: 'SODP incident update status', description: 'write', category: 'sodp', readOnly: false, parameters: { type: 'object', properties: {} } },
  { name: 'sodp_bi_query', label: 'SODP BI query', description: 'bi', category: 'sodp', readOnly: true, parameters: { type: 'object', properties: {} } },
  { name: 'sodp_worker_list', label: 'SODP worker list', description: 'worker', category: 'sodp', readOnly: true, parameters: { type: 'object', properties: {} } },
  { name: 'sodp_parser_rule_search', label: 'SODP parser rule search', description: 'parser', category: 'sodp', readOnly: true, parameters: { type: 'object', properties: {} } },
]

const mock = createServer((req, res) => {
  const chunks = []
  req.on('data', (c) => chunks.push(c))
  req.on('end', () => {
    const body = Buffer.concat(chunks).toString('utf8')
    requests.push({ method: req.method, url: req.url, headers: req.headers, body })

    // 工具目录
    if (req.method === 'GET' && req.url === '/v1/agent/tools') {
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify(mockTools))
      return
    }

    if (req.method !== 'POST' || !/^\/v1\/tools\/[^/]+\/execute$/.test(req.url)) {
      res.writeHead(404, { 'Content-Type': 'application/json' })
      res.end('{"message":"not found"}')
      return
    }

    // 工具执行网关：按工具名分派（编排契约 + 护栏透传共用）
    const tool = decodeURIComponent(req.url.split('/')[3])
    respondTool(tool, res)
  })
})

function respondTool(tool, res) {
  const json = (status, payload) => {
    res.writeHead(status, { 'Content-Type': 'application/json' })
    res.end(JSON.stringify(payload))
  }

  switch (tool) {
    case 'sodp_incident_detail':
      if (state.detailStatus !== 200) return json(state.detailStatus, { message: 'incident not found' })
      return json(200, {
        data: {
          id: 42, incident_no: 'INC-001', incident_name: '事件研判测试', incident_level: 2,
          status: 'processing', created_at: '2026-12-07T10:00:00+08:00',
          attacker_ips: ['185.220.101.34', '10.0.0.5'], victim_ips: ['192.168.1.1'],
          alarm_count: 2, description: 'A'.repeat(2000),
        },
      })
    case 'sodp_incident_alarms':
      return json(200, {
        items: Array.from({ length: 10 }, (_, i) => ({
          alarm_id: `ALM-${100 + i}`, alarm_name: 'DNS 隧道可疑外联', alarm_time: '2026-12-07T09:30:00+08:00',
          threat_level: 2, src_ip: i % 2 === 0 ? '8.8.8.8' : '172.16.0.9', dst_ip: '192.168.1.1',
          payload: 'P'.repeat(20480),
        })),
      })
    case 'sodp_incident_narratives':
      return json(200, { items: [{ narrative_type: 'conclusion', content: 'C'.repeat(900), operator: 'op', created_at: '2026-12-07T11:00:00+08:00' }] })
    case 'sodp_incident_operation_logs':
      return json(200, { items: [{ action: 'assign', detail: 'D'.repeat(500), operator: 'op2', created_at: '2026-12-07T11:10:00+08:00' }] })
    case 'sodp_knowledge_recommendations':
      return json(state.knowledgeStatus, state.knowledgeStatus === 200
        ? { items: [{ title: '处置手册', summary: 'S'.repeat(400) }] }
        : { message: 'knowledge service down' })
    case 'sodp_intelligence_query': {
      const { ioc } = JSON.parse(requests.at(-1).body || '{}')
      if (ioc === state.maliciousSha256) return json(200, { data: { found: true, threat_name: 'Malware X', severity: 'critical' } })
      if (ioc === '8.8.8.8') return json(200, { data: { found: true, threat_name: 'Google DNS', severity: 'info' } })
      return json(200, { data: { found: false } })
    }
    case 'sodp_ip_profile':
      return json(200, { data: { attack_count: 87, first_seen: '2026-02-01', last_seen: '2026-12-01', ports: [443] } })
    default:
      // 其余工具（alarm_search / 写工具透传等）统一小响应
      return json(200, { ok: true, echo: requests.at(-1).body, tool: `/v1/tools/${tool}/execute` })
  }
}

await new Promise((resolve) => mock.listen(0, '127.0.0.1', resolve))
const mockBase = `http://127.0.0.1:${mock.address().port}`

// 内存凭据服务（模拟 Host 侧 credentials）
const credentials = {
  store: { SODP_BASE_URL: mockBase, SODP_API_KEY: 'mock-key' },
  async resolve(ref) { return { value: this.store[ref] } },
}

// ---- MCP stdio 客户端 ----
class McpClient {
  constructor(env) {
    this.child = spawn(process.execPath, [MCP_SERVER], {
      env: { ...process.env, NEWPI_BASE_URL: mockBase, NEWPI_API_KEY: 'mock-key', ...env },
      stdio: ['pipe', 'pipe', 'pipe'],
    })
    this.buffer = ''
    this.pending = new Map()
    this.nextId = 1
    this.child.stderr.setEncoding('utf8')
    this.child.stderr.on('data', () => { })
    this.child.stdout.setEncoding('utf8')
    this.child.stdout.on('data', (d) => {
      this.buffer += d
      let index
      while ((index = this.buffer.indexOf('\n')) >= 0) {
        const line = this.buffer.slice(0, index).trim()
        this.buffer = this.buffer.slice(index + 1)
        if (!line) continue
        try {
          const message = JSON.parse(line)
          if (message.id !== undefined && this.pending.has(message.id)) {
            const { resolve } = this.pending.get(message.id)
            this.pending.delete(message.id)
            resolve(message)
          }
        } catch { /* ignore malformed */ }
      }
    })
  }

  request(method, params) {
    const id = this.nextId
    this.nextId += 1
    const message = { jsonrpc: '2.0', id, method, ...(params === undefined ? {} : { params }) }
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject })
      this.child.stdin.write(`${JSON.stringify(message)}\n`)
      setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id)
          reject(new Error(`timeout waiting for ${method}`))
        }
      }, 15000)
    })
  }

  async close() {
    this.child.stdin.end()
    await once(this.child, 'exit').catch(() => { })
  }
}

async function listToolNames(client) {
  const response = await client.request('tools/list')
  return response.result.tools.map((t) => t.name)
}

// ---- 用例 1：Config 契约 ----
{
  const indexSrc = readFileSync(join(ROOT, 'index.js'), 'utf8')

  // 1a. 全部 Config 字段 volatile
  for (const field of ['host:', 'apiKey:', 'resetCredentials:', 'writeMode:', 'toolDomains:', 'enableIncidentCreate:']) {
    const re = new RegExp(`${field.replace(':', '\\s*')}[\\s\\S]{0,220}?\\.volatile\\(`)
    check(`Config 契约: ${field} 字段 volatile`, re.test(indexSrc))
  }
  // 1b. apiKey role secret
  check('Config 契约: apiKey 声明 role("secret")', /apiKey[\s\S]{0,200}?role\('secret'\)/.test(indexSrc))
  // 1c. 凭据库值全为词法值（写入侧无裸 'true'/'false'/'1'/'0'）
  check('Config 契约: 凭据写入无裸 true/1 字面量', !/credentials\.set\([^)]*['"](?:true|false|1|0)['"]/s.test(indexSrc))
  // 1d. 词法值写入（enabled/disabled、readonly/confirm）
  check('Config 契约: 开关用 enabled/disabled 词法值', indexSrc.includes("enableCreate ? 'enabled' : 'disabled'"))
  check('Config 契约: writeMode 用 readonly/confirm 词法值', indexSrc.includes("['readonly', 'confirm'].includes("))
  // 1e. 工具参数必须是标准 JSON Schema（defineTool 加载失败时走 compileParameters 本地编译）。
  // 真机事故（2026-12-08）：未编译 DSL（属性级 required:true、缺 type:'object' 包装）发给
  // 智谱 flash 网关直接 400 invalid_request(1210)，导致 z-ai/glm-5.3-flash 完全不可用。
  check('Config 契约: 注册路径使用 finalizeTool（本地编译兜底）', indexSrc.includes('finalizeTool(definition, defineTool)'))
  const compileFn = indexSrc.match(/function compileParameters\(spec\) \{[\s\S]*?\n\}/)
  check('Config 契约: compileParameters 编译器存在', compileFn !== null)
  if (compileFn) {
    // eslint-disable-next-line no-new-func
    const compileParameters = new Function(`return ${compileFn[0]}`)()
    const compiled = compileParameters({
      incident_id: { type: 'number', required: true, description: 'x' },
      format: { type: 'string', enum: ['markdown', 'json'] },
      overwrite: { type: 'boolean' },
    })
    check('Config 契约: 编译产物为 {type:object, properties, required[]}',
      compiled.type === 'object'
      && Array.isArray(compiled.required) && compiled.required.join() === 'incident_id'
      && !('required' in compiled.properties.incident_id)
      && Array.isArray(compiled.properties.format.enum))
  }
}

// ---- 用例 2：护栏契约（MCP stdio）----
{
  const client = new McpClient({ NEWPI_WRITE_MODE: 'readonly', NEWPI_TOOL_DOMAINS: 'core' })
  const names = await listToolNames(client)
  check('护栏: readonly+core 无 readOnly:false 工具', names.every((n) => n !== 'sodp_alarm_update_status' && n !== 'sodp_incident_update_status'))
  check('护栏: readonly+core 无 sodp_incident_create', !names.includes('sodp_incident_create'))
  check('护栏: bi/worker/parser 被域过滤', !names.includes('sodp_bi_query') && !names.includes('sodp_worker_list') && !names.includes('sodp_parser_rule_search'))
  check('护栏: 核心工具保留', names.includes('sodp_alarm_search') && names.includes('sodp_incident_detail'))

  const blocked = await client.request('tools/call', { name: 'sodp_incident_change_level', arguments: { id: 1, level: 1 } })
  check('护栏: tools/call 写工具 isError 拦截', blocked.result.isError === true && /只读/.test(blocked.result.content[0].text))
  await client.close()
}
{
  const client = new McpClient({ NEWPI_WRITE_MODE: 'confirm', NEWPI_TOOL_DOMAINS: 'full' })
  const names = await listToolNames(client)
  check('护栏: confirm+full 写工具出现', names.includes('sodp_alarm_update_status') && names.includes('sodp_incident_update_status'))
  const passed = await client.request('tools/call', { name: 'sodp_incident_update_status', arguments: { id: 1, target_status: 'processing', reason: 'smoke' } })
  check('护栏: confirm+full 写工具可透传', passed.result.isError !== true)
  await client.close()
}
{
  check('护栏: 双头鉴权（X-API-Key + Bearer）', requests.some((r) => r.headers['x-api-key'] === 'mock-key' && r.headers.authorization === 'Bearer mock-key'))
}

// ---- 用例 3：编排契约（investigate，含内网 IP 与 knowledge 500）----
{
  const { createSodpClient } = await import(join(ROOT, 'lib', 'sodp-client.js'))
  const { runInvestigateIncident } = await import(join(ROOT, 'lib', 'tools', 'investigate.js'))
  const client = createSodpClient({ credentials })

  requests.length = 0
  const result = await runInvestigateIncident({ incident_id: 42 }, { client, domain: 'https://console.bigtong.cn' })

  const intelRequests = requests.filter((r) => /sodp_intelligence_query/.test(r.url))
  const profileRequests = requests.filter((r) => /sodp_ip_profile/.test(r.url))
  check('编排: 内网 IP 不触发情报请求（仅 185.220.101.34 与 8.8.8.8）', intelRequests.length === 2 && profileRequests.length === 2)
  check('编排: 情报富化含公网 IP', JSON.stringify(result.ioc_intelligence).includes('185.220.101.34'))

  const payloadField = result.alarm_timeline?.[0]?.payload ?? ''
  check('编排: 20KB raw_event 被截断', typeof payloadField === 'string' && payloadField.length <= 1600 && payloadField.includes('[truncated'))
  check('编排: 总输出 < 24KB', JSON.stringify(result).length < 24 * 1024)
  check('编排: partial_errors 缺省（全成功）', result.partial_errors === undefined)

  // knowledge 500 场景
  state.knowledgeStatus = 500
  const degraded = await runInvestigateIncident({ incident_id: 42 }, { client, domain: 'https://console.bigtong.cn' })
  check('编排: knowledge 500 时主结果仍成功', degraded.incident_summary?.incident_id === 42)
  check('编排: partial_errors 记录 knowledge 失败', Array.isArray(degraded.partial_errors) && degraded.partial_errors.some((e) => e.stage.includes('knowledge')))
  state.knowledgeStatus = 200

  // detail 404（核心失败）→ isError
  state.detailStatus = 404
  let threw404 = false
  try {
    await runInvestigateIncident({ incident_id: 999 }, { client, domain: 'https://console.bigtong.cn' })
  } catch (error) {
    threw404 = error instanceof Error && /404/.test(error.message)
  }
  check('编排: detail 404 → 抛错（工具 isError）', threw404)
  state.detailStatus = 200
}

// ---- 用例 3b：待处置告警批量研判（triage-pending）----
{
  const { createSodpClient } = await import(join(ROOT, 'lib', 'sodp-client.js'))
  const { runTriagePendingAlarms } = await import(join(ROOT, 'lib', 'tools', 'triage-pending.js'))
  const client = createSodpClient({ credentials })

  // 本组用例独立 mini-mock 验证 triage-pending 的编排语义（聚合/排序/富化）。
  const pendingMock = createServer((req, res) => {
    const chunks = []
    req.on('data', (c) => chunks.push(c))
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8')
      if (req.method === 'POST' && /sodp_alarm_search\/execute$/.test(req.url)) {
        const args = body ? JSON.parse(body) : {}
        check('待研判: 搜索默认 pending+今日窗口+倒序', args.disposition_status === 'pending'
          && typeof args.start_time === 'string' && args.sort_order === 'desc')
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ status: 200, data: [
          { alarm_id: 'A1', alarm_name: 'SQL注入', threat_level: '2', alarm_time: '2026-12-08T09:00:00Z', src_ip: '45.33.10.2', dst_ip: '10.0.0.8', alarm_count: 5, disposition_status: 'pending', attack_outcome: 'allowed' },
          { alarm_id: 'A2', alarm_name: 'SQL注入', threat_level: '2', alarm_time: '2026-12-08T09:05:00Z', src_ip: '45.33.10.2', dst_ip: '10.0.0.8', alarm_count: 3, disposition_status: 'pending' },
          { alarm_id: 'A3', alarm_name: 'Webshell', threat_level: '1', alarm_time: '2026-12-08T08:00:00Z', src_ip: '10.1.1.1', dst_ip: '10.0.0.8', alarm_count: 1, disposition_status: 'pending' },
        ] }))
        return
      }
      if (req.method === 'POST' && /sodp_intelligence_query\/execute$/.test(req.url)) {
        const { ioc } = body ? JSON.parse(body) : {}
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ status: 200, data: ioc === '45.33.10.2' ? { found: true, threat_name: 'Known Scanner', severity: 'high' } : { found: false } }))
        return
      }
      res.writeHead(404).end()
    })
  })
  await new Promise((resolve) => pendingMock.listen(0, '127.0.0.1', resolve))
  const pendingCreds = {
    store: { SODP_BASE_URL: `http://127.0.0.1:${pendingMock.address().port}`, SODP_API_KEY: 'mock-key' },
    async resolve(ref) { return { value: this.store[ref] } },
  }
  const result = await runTriagePendingAlarms({ limit: 10 }, { client: createSodpClient({ credentials: pendingCreds }) })

  check('待研判: 3 输入聚合为 2 组', result.query_summary?.fetched === 3 && result.query_summary?.after_grouping === 2)
  check('待研判: 同源同威胁合并计数 8（代表取最新 A2）', result.priority_triage_list?.find((i) => i.merged_alarm_count === 8)?.alarm_id === 'A2')
  check('待研判: 严重等级排最前', result.priority_triage_list?.[0]?.alarm_id === 'A3')
  check('待研判: 内网攻击源不触发情报', !JSON.stringify(result).includes('"ip":"10.1.1.1"'))
  check('待研判: 公网攻击源命中 malicious_src_ips', result.malicious_src_ips?.some((m) => m.ip === '45.33.10.2'))
  check('待研判: 每条附下钻建议', result.priority_triage_list?.every((i) => String(i.next_action).includes('sodp_triage_alarm')))
  pendingMock.close()

  // 搜索失败（核心）→ isError
  const failMock = createServer((req, res) => {
    res.writeHead(500, { 'Content-Type': 'application/json' })
    res.end(JSON.stringify({ message: 'search backend down' }))
  })
  await new Promise((resolve) => failMock.listen(0, '127.0.0.1', resolve))
  const failCreds = {
    store: { SODP_BASE_URL: `http://127.0.0.1:${failMock.address().port}`, SODP_API_KEY: 'mock-key' },
    async resolve(ref) { return { value: this.store[ref] } },
  }
  let searchThrew = false
  try {
    await runTriagePendingAlarms({}, { client: createSodpClient({ credentials: failCreds }) })
  } catch {
    searchThrew = true
  }
  check('待研判: 告警搜索失败 → 抛错（工具 isError）', searchThrew)
  failMock.close()
}

// ---- 用例 4：本地联动契约 ----
{
  const { runCheckLocalFile } = await import(join(ROOT, 'lib', 'tools', 'local-forensics.js'))
  const { runExportIncidentReport, resolveWorkspacePath } = await import(join(ROOT, 'lib', 'tools', 'export-report.js'))
  const { createSodpClient } = await import(join(ROOT, 'lib', 'sodp-client.js'))
  const client = createSodpClient({ credentials })

  // 4a. 三 Hash 精确 + 请求体无文件字节
  const dir = mkdtempSync(join(tmpdir(), 'sodp-smoke-'))
  const samplePath = join(dir, 'sample.txt')
  const sampleBytes = Buffer.from('Z'.repeat(70000))
  writeFileSync(samplePath, sampleBytes)
  const expectedSha256 = createHash('sha256').update(sampleBytes).digest('hex')
  state.maliciousSha256 = expectedSha256

  requests.length = 0
  const fileResult = await runCheckLocalFile({ file_path: samplePath, check_platform_alarms: true }, { client, domain: 'x' })
  check('本地联动: md5 精确', fileResult.file.md5 === createHash('md5').update(sampleBytes).digest('hex'))
  check('本地联动: sha256 精确', fileResult.file.sha256 === expectedSha256)
  check('本地联动: 请求体无文件字节（铁律）', !requests.some((r) => r.body && r.body.includes('ZZZZ')))

  // 4b. 越界拒绝
  let escaped = false
  try {
    await runExportIncidentReport({ incident_id: 42, output_path: '../../tmp/evil.md' }, { client, domain: 'x', cwd: dir })
  } catch (error) {
    escaped = error instanceof Error && /安全拒绝/.test(error.message)
  }
  check('本地联动: ../../tmp/evil.md 越界拒绝', escaped)
  try { resolveWorkspacePath('/etc/passwd', dir); check('本地联动: 绝对路径越界拒绝', false) } catch { check('本地联动: 绝对路径越界拒绝', true) }

  rmSync(dir, { recursive: true, force: true })
}

// ---- 用例 5：package.json#files 覆盖运行时 import 路径 ----
{
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'))
  const files = pkg.files ?? []
  const covered = (p) => files.some((f) => f === p || f === dirname(p) || p.startsWith(`${f}/`))

  // index.js 的运行时相对导入
  const indexSrc = readFileSync(join(ROOT, 'index.js'), 'utf8')
  const imports = [...indexSrc.matchAll(/from\s+'(\.[^']+)'/g)].map((m) => m[1].replace(/^\.\//, ''))
  const missing = imports.filter((p) => !covered(p))
  check('files 契约: index.js 全部相对导入被 files 覆盖', missing.length === 0)
  // lib/tools 递归导入
  const toolImports = []
  for (const mod of ['investigate.js', 'triage-alarm.js', 'batch-ioc.js', 'local-forensics.js', 'export-report.js']) {
    const src = readFileSync(join(ROOT, 'lib', 'tools', mod), 'utf8')
    toolImports.push(...[...src.matchAll(/from\s+'(\.[^']+)'/g)].map((m) => `lib/tools/${m[1].replace(/^\.\.\//, '').replace(/^\.\//, '')}`))
  }
  const missingTools = toolImports.filter((p) => !covered(p))
  check('files 契约: lib/tools 全部相对导入被 files 覆盖', missingTools.length === 0)
  check('files 契约: lib 在 files 中', files.includes('lib'))
  check('files 契约: mcp 服务器在 files 中', covered('mcp/newpi-mcp-server.mjs'))
}

// ---- 汇总 ----
mock.close()
const failed = assertions.filter((a) => !a.ok)
console.log(`\n${failed.length === 0 ? 'ALL GREEN' : 'FAILED'}: ${assertions.length - failed.length}/${assertions.length} passed`)
if (failed.length > 0) {
  for (const f of failed) console.log(`  FAILED: ${f.name}`)
  process.exit(1)
}
process.exit(0)
