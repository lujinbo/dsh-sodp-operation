import Schema from 'schemastery'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { isEnabledLexical, isToolExposed, resolveDomains } from './lib/write-policy.js'
import { createSodpClient, SodpHttpError } from './lib/sodp-client.js'
import { generateLlmVerdict, describeLlmRoute } from './lib/llm-verdict.js'
import { tryRegisterRemoteService } from './lib/remote-service.js'
import { runInvestigateIncident } from './lib/tools/investigate.js'
import { runTriageAlarm } from './lib/tools/triage-alarm.js'
import { runIocVerdict } from './lib/tools/ioc-verdict.js'
import { runBatchIocCheck } from './lib/tools/batch-ioc.js'
import { runCheckLocalFile, runScanLocalIocs } from './lib/tools/local-forensics.js'
import { runExportIncidentReport } from './lib/tools/export-report.js'
import { runTriagePendingAlarms } from './lib/tools/triage-pending.js'
import { runCreateIncidentFromAlarm } from './lib/tools/create-incident.js'
import { runIncidentAppendProbe, runAppendAlarmsToIncident } from './lib/tools/incident-append.js'

// Config：全部字段 volatile（表单原地生效，且是 GUI 配置表单的必要条件）。
// apiKey 保存即写入凭据库 SODP_API_KEY，随后清空本字段——配置文件不落明文。
export const Config = Schema.object({
  host: Schema.string()
    .role('url')
    .volatile()
    .description('SODP 平台地址，例如 https://console.bigtong.cn'),
  apiKey: Schema.string()
    .role('secret')
    .volatile()
    .description('API Key（个人中心获取）；保存后写入凭据库，此处不落盘'),
  resetCredentials: Schema.boolean()
    .volatile()
    .default(false)
    .description('保存时清除凭据库中已存的域名与 API Key'),
  writeMode: Schema.string()
    .volatile()
    .default('readonly')
    .description('安全护栏：readonly=只读研判（写工具不暴露）；confirm=允许写操作（写工具仍需逐次用户确认）'),
  toolDomains: Schema.string()
    .volatile()
    .default('core')
    .description('工具域裁剪（逗号分隔）：core=告警/事件/FQL/情报等研判核心；full=全部工具；也可 asset_log,ids_rule,bi_report_ops 组合'),
  enableIncidentCreate: Schema.boolean()
    .volatile()
    .default(false)
    .description('开启 sodp_incident_create 创建事件工具（默认关闭；需 writeMode=confirm 才实际暴露；变更后 MCP 连接自动刷新）'),
})

export const name = 'SODP-config'

/** 凭据引用名（POSIX 标识符） */
export const HOST_CREDENTIAL_REF = 'SODP_BASE_URL'
export const API_KEY_CREDENTIAL_REF = 'SODP_API_KEY'
export const CREATE_ENABLED_CREDENTIAL_REF = 'SODP_INCIDENT_CREATE_ENABLED'
export const WRITE_MODE_CREDENTIAL_REF = 'SODP_WRITE_MODE'
export const TOOL_DOMAINS_CREDENTIAL_REF = 'SODP_TOOL_DOMAINS'

export const inject = ['credentials', 'tools']

/** 从 DSH 安装目录动态加载 dsh-tools 的 defineTool（本地 checkout 不能裸导入 shipped 包） */
async function loadDefineTool() {
  const installDir = process.env.DSH_INSTALL_DIR
  if (!installDir) return undefined
  try {
    const mod = await import(pathToFileURL(join(installDir, '..', 'dsh-tools', 'lib', 'index.js')).href)
    return typeof mod.defineTool === 'function' ? mod.defineTool : undefined
  } catch {
    return undefined
  }
}

function fieldValue(cell) {
  return typeof cell?.get === 'function' ? cell.get() : cell
}

function normalizeDomain(value) {
  return String(value ?? '').trim().replace(/\/+$/, '')
}

async function syncCredential(credentials, ref, nextValue) {
  if (!nextValue) return 'skipped'
  const current = await credentials.resolve(ref)
  if (current !== undefined && current.value === nextValue) return 'unchanged'
  await credentials.set(ref, nextValue)
  return 'stored'
}

/** 改写本行已保存的配置：清空已安全入库存的 apiKey 明文、复位 reset 标记 */
async function editRowConfig(ctx, change) {
  const entry = ctx.fiber?.entry
  const editor = ctx.get('configEditor')
  if (entry === undefined || editor === undefined) {
    throw new Error('SODP-config: 配置无法在此 profile 中保存（configEditor 不可用）')
  }
  await editor.edit(entry, (current) => ({ ...current, ...change }))
}

/**
 * 把配置面板的值同步进凭据库；幂等，未变化的值不重写，避免 MCP 连接被无谓搅动。
 * @returns 例如 `{ domainResult: 'stored', keyResult: 'unchanged', resetRequested: false }`
 */
async function syncFromConfig(ctx, config, credentials) {
  const resetRequested = fieldValue(config.resetCredentials) === true

  let domainResult
  let keyResult
  let apiKey

  if (resetRequested) {
    await credentials.unset(HOST_CREDENTIAL_REF)
    await credentials.unset(API_KEY_CREDENTIAL_REF)
    domainResult = 'unset'
    keyResult = 'unset'
    apiKey = ''
  } else {
    // 复位之后表单值是有意过期的：保存新值之前保持凭据库为空
    const domain = normalizeDomain(fieldValue(config.host))
    domainResult = await syncCredential(credentials, HOST_CREDENTIAL_REF, domain)

    apiKey = typeof fieldValue(config.apiKey) === 'string' ? fieldValue(config.apiKey).trim() : ''
    // 空的 apiKey 字段（已从配置清空）保留已存密钥：删除只通过 resetCredentials 进行
    keyResult = apiKey !== ''
      ? await syncCredential(credentials, API_KEY_CREDENTIAL_REF, apiKey)
      : 'unchanged'
  }

  // 开关与策略作为凭据库引用值同步：MCP 子进程 env 经 ${credential:...}
  // 注入；引用值更新会让 dsh-mcp-client 自动重解析并刷新连接。
  // 注意不用 'true'/'false' 甚至 '1'/'0'：凭据库的 YAML 序列化器会丢引号输出裸值，
  // 裸 true/false 变布尔、裸 1/0 变整数，都会触发 Host 端 must be a string 校验失败。
  // 'enabled'/'disabled'、'readonly'/'confirm'、'core'/'full'/逗号域名列表是裸输出仍为字符串的安全词法值。
  const enableCreate = fieldValue(config.enableIncidentCreate) === true
  const createResult = await syncCredential(credentials, CREATE_ENABLED_CREDENTIAL_REF, enableCreate ? 'enabled' : 'disabled')

  const writeMode = ['readonly', 'confirm'].includes(String(fieldValue(config.writeMode)).trim().toLowerCase())
    ? String(fieldValue(config.writeMode)).trim().toLowerCase()
    : 'readonly'
  const writeResult = await syncCredential(credentials, WRITE_MODE_CREDENTIAL_REF, writeMode)

  // 词法串原样同步（归一化：小写、去空格；未知词由 MCP 侧 resolveDomains 忽略并告警）
  const toolDomains = String(fieldValue(config.toolDomains) ?? '').trim().toLowerCase().replace(/\s*,\s*/g, ',')
  const domainsResult = await syncCredential(credentials, TOOL_DOMAINS_CREDENTIAL_REF, toolDomains || 'core')

  // 已安全入库存的明文随即清空，配置文件永远不保留 Key 明文。
  // 清理失败只告警不致命：凭据已在库中并生效。
  if (resetRequested || apiKey !== '') {
    const patch = {}
    if (resetRequested) patch.resetCredentials = false
    if (apiKey !== '') patch.apiKey = ''
    try {
      await editRowConfig(ctx, patch)
    } catch (error) {
      ctx.logger?.warn?.(`[SODP-config] 凭据已写入凭据库，但清理配置字段失败：${error instanceof Error ? error.message : String(error)}`)
    }
  }

  ctx.logger?.info?.(`[SODP-config] domain ${domainResult}, apiKey ${keyResult}, incidentCreate ${createResult}, writeMode ${writeResult}, toolDomains ${domainsResult}`)
  return { domainResult, keyResult, createResult, writeResult, domainsResult, resetRequested }
}

// ---- 连通性探测 ----

const PROBE_TIMEOUT_MS = 8000

async function probeCatalog(domain, apiKey, cancelSignal) {
  const signals = [AbortSignal.timeout(PROBE_TIMEOUT_MS)]
  if (cancelSignal !== undefined) signals.push(cancelSignal)
  const startedAt = Date.now()
  try {
    const response = await fetch(`${domain}/v1/agent/tools`, {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        ...(apiKey ? { 'X-API-Key': apiKey, Authorization: `Bearer ${apiKey}` } : {}),
      },
      signal: AbortSignal.any(signals),
    })
    const text = await response.text()
    let body
    try { body = JSON.parse(text) } catch { body = undefined }
    const latencyMs = Date.now() - startedAt
    if (!response.ok) return { ok: false, httpStatus: response.status, latencyMs, detail: text.slice(0, 200) }
    const count = Array.isArray(body) ? body.length : Array.isArray(body?.data) ? body.data.length : undefined
    const catalog = Array.isArray(body) ? body : Array.isArray(body?.data) ? body.data : undefined
    return { ok: true, toolCount: count, latencyMs, catalog }
  } catch (error) {
    return { ok: false, latencyMs: Date.now() - startedAt, error: error?.message ?? String(error) }
  }
}

export function apply(ctx, config) {
  const credentials = ctx.get('credentials')
  if (credentials === undefined) {
    ctx.logger?.warn?.('[SODP-config] 本 profile 未挂载凭据服务（credentials），无法保存域名与 API Key')
    return
  }

  // 启动与 volatile 编辑（settings/document-updated 事件）驱动同步；幂等可重复调用
  void syncFromConfig(ctx, config, credentials).catch((error) => { ctx.logger?.error?.(error) })
  ctx.on?.('settings/document-updated', () => {
    void syncFromConfig(ctx, config, credentials).catch(() => { })
  })

  // ---- 诊断与编排工具 ----

  void (async () => {
    const defineTool = await loadDefineTool()
    const definitions = []
    const register = (definition) => {
      try {
        ctx.tools.register(finalizeTool(definition, defineTool))
        definitions.push(definition.name)
      } catch (error) {
        ctx.logger?.warn?.(`[SODP-config] 工具 ${definition.name} 注册失败：${error instanceof Error ? error.message : String(error)}`)
      }
    }

    // 原生复合工具共享的 SODP 客户端：凭据即时快照，executeTool 走网关。
    const sodpClient = createSodpClient({ credentials })

    // LLM 定性闭包：懒读 ctx.get('llm')/agentDefaultModel（模型或路由不可用时
    // 编排工具记 llm_skipped_reason 降级，不失败）。
    const llmVerdict = (input) => generateLlmVerdict(ctx, input)

    // 写工具 agent 入口的运行时门禁：writeMode 凭据可变，注册期不预知，
    // execute 内即时校验（与 execTool 白名单门禁双层防护）。
    const requireConfirmWriteMode = async (toolName) => {
      const writeMode = String((await credentials.resolve(WRITE_MODE_CREDENTIAL_REF))?.value ?? 'readonly')
        .trim().toLowerCase()
      if (writeMode !== 'confirm') {
        throw new Error(`${toolName} 需要 writeMode=confirm（当前为只读 ${writeMode}）：请在插件配置面板切换写模式后重试`)
      }
    }

    // ---- sodp/* Remote 命名空间（控制台 RPC 数据通道，卡 U1.1 契约）----
    // 控制台 client.js 一律经 connection.rpc.call('/api','sodp/<method>') 直调；
    // 未注册时网关无 /api/sodp/* 路由 → HTTP 404。resolveState 每次调用即时读
    // 凭据（不缓存明文）；nativeTools 命中即插件进程内执行（远端网关无这些编排
    // 工具名，转发只会 Unknown tool），未命中才 SodpClient.executeTool 转发。
    const resolveState = async () => ({
      domain: (await credentials.resolve(HOST_CREDENTIAL_REF))?.value,
      apiKey: (await credentials.resolve(API_KEY_CREDENTIAL_REF))?.value,
      writeMode: (await credentials.resolve(WRITE_MODE_CREDENTIAL_REF))?.value,
      toolDomains: (await credentials.resolve(TOOL_DOMAINS_CREDENTIAL_REF))?.value,
    })
    const nativeTools = {
      sodp_triage_alarm: (args, env) => runTriageAlarm(args, { client: sodpClient, signal: env?.signal, llmVerdict }),
      sodp_triage_pending_alarms: (args, env) => runTriagePendingAlarms(args, { client: sodpClient, signal: env?.signal, llmVerdict }),
      sodp_investigate_incident: async (args, env) => runInvestigateIncident(args, {
        client: sodpClient,
        domain: (await credentials.resolve(HOST_CREDENTIAL_REF))?.value,
        signal: env?.signal,
        llmVerdict,
      }),
      sodp_ioc_verdict: (args, env) => runIocVerdict(args, { client: sodpClient, signal: env?.signal, llmVerdict }),
      sodp_batch_ioc_check: (args, env) => runBatchIocCheck(args, { client: sodpClient, signal: env?.signal, llmVerdict }),
      sodp_check_local_file: (args, env) => runCheckLocalFile(args, { client: sodpClient, signal: env?.signal }),
      sodp_scan_local_iocs: (args, env) => runScanLocalIocs(args, { client: sodpClient, signal: env?.signal }),
      sodp_export_incident_report: (args, env) => runExportIncidentReport(args, { client: sodpClient, signal: env?.signal, cwd: process.cwd() }),
      sodp_incident_append_probe: (args, env) => runIncidentAppendProbe(args, { client: sodpClient, signal: env?.signal }),
      sodp_incident_create_from_alarm: (args, env) => runCreateIncidentFromAlarm(args, { client: sodpClient, signal: env?.signal }),
      sodp_incident_append_alarms: (args, env) => runAppendAlarmsToIncident(args, { client: sodpClient, signal: env?.signal }),
    }
    const remoteReg = await tryRegisterRemoteService(ctx, {
      resolveState,
      client: sodpClient,
      nativeTools,
      warn: (message) => ctx.logger?.warn?.(`[SODP-config] ${message}`),
    })
    if (remoteReg.registered) {
      ctx.logger?.info?.('[SODP-config] sodp Remote 命名空间已注册（testConnection/health/execTool/history*）')
    }

    const investigateDefinition = {
      name: 'sodp_investigate_incident',
      description:
        '事件全景研判（一次调用替代 5~8 次串行 MCP 调用）：并行拉取事件详情、关联告警时间线、研判记录、操作日志与知识库推荐；' +
        '从攻击者/受害者 IP 提取公网 IOC（Top8）并发查询威胁情报与 IP 画像。' +
        '核心子查询（事件详情/告警）失败时报错；其余失败记入 partial_errors 不阻断。输出按 24KB 预算脱水。',
      parameters: {
        incident_id: { type: 'number', required: true, description: '事件 id（SODP 平台事件详情页的数字 id，不是 incident_no）' },
        max_alarms: { type: 'number', description: '关联告警时间线最多返回条数（默认 10，最大 30）' },
        enrich_iocs: { type: 'boolean', description: '是否对公网攻击源 IP 做情报富化（默认 true）' },
        include_knowledge: { type: 'boolean', description: '是否附带知识库处置建议（默认 true）' },
      },
      // 输出统一 string（execute 返回 JSON 文本）：{ type:'json' } 在 defineTool
      // 加载失败的裸定义回退路径会被 tools.register 的 assertSupportedJsonSchema
      // 拒绝（只支持 object/array/string/number/integer/boolean/null）。
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: String(value) }],
      },
      isConcurrencySafe: () => true,
      async execute(args, exec) {
        const domain = (await credentials.resolve(HOST_CREDENTIAL_REF))?.value
        try {
          const result = await runInvestigateIncident(args, { client: sodpClient, domain, signal: exec?.signal, llmVerdict })
          return JSON.stringify(result, null, 2)
        } catch (error) {
          if (error instanceof SodpHttpError) {
            throw new Error(`sodp_investigate_incident 失败：${error.message}`)
          }
          throw error
        }
      },
    }
    register(investigateDefinition)

    const triageDefinition = {
      name: 'sodp_triage_alarm',
      description:
        '单告警溯源（一次调用替代 4~6 次串行 MCP 调用）：告警详情 + 关联原始事件样本（payload 1500 字截断）+' +
        '平台已有 AI 分析报告 + IDS 规则上下文（有 rule_id 时）+ 攻击源公网 IP 情报富化。' +
        '告警不存在时报错；关联关系/AI 报告等非核心失败记入 partial_errors 不阻断。',
      parameters: {
        alarm_id: { type: 'string', required: true, description: '聚合告警 ID（alarm_id 字符串，如 ALM-1024）' },
        max_raw_events: { type: 'number', description: '最多拉取的原始事件样本数（默认 3，最大 10）' },
        enrich_iocs: { type: 'boolean', description: '是否对公网攻击源 IP 做情报富化（默认 true）' },
      },
      // 输出统一 string（execute 返回 JSON 文本）：{ type:'json' } 在 defineTool
      // 加载失败的裸定义回退路径会被 tools.register 的 assertSupportedJsonSchema
      // 拒绝（只支持 object/array/string/number/integer/boolean/null）。
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: String(value) }],
      },
      isConcurrencySafe: () => true,
      async execute(args, exec) {
        try {
          const result = await runTriageAlarm(args, { client: sodpClient, signal: exec?.signal, llmVerdict })
          return JSON.stringify(result, null, 2)
        } catch (error) {
          if (error instanceof SodpHttpError) {
            throw new Error(`sodp_triage_alarm 失败：${error.message}`)
          }
          throw error
        }
      },
    }
    register(triageDefinition)

    const batchIocDefinition = {
      name: 'sodp_batch_ioc_check',
      description:
        '批量 IOC 核查（≥2 个 IOC 时使用，禁止循环单调单目工具）：自动判型（IP/域名/URL/MD5/SHA1/SHA256）去重，' +
        '内网地址跳过，并发查询威胁情报（IP 可附带画像），可选查本平台近 7 天告警命中。' +
        '输出按 malicious_hits / suspicious_hits / clean_or_unknown / internal_skipped 分桶。',
      parameters: {
        iocs: {
          type: 'array',
          items: { type: 'string' },
          required: true,
          description: '待核查 IOC 列表（最多 30 个：IP/域名/URL/MD5/SHA1/SHA256）',
        },
        include_ip_profile: { type: 'boolean', description: '是否对公网 IP 附带行为画像（默认 true）' },
        check_recent_hits: { type: 'boolean', description: '是否查本平台近 7 天告警命中（默认 false）' },
      },
      // 输出统一 string（execute 返回 JSON 文本）：{ type:'json' } 在 defineTool
      // 加载失败的裸定义回退路径会被 tools.register 的 assertSupportedJsonSchema
      // 拒绝（只支持 object/array/string/number/integer/boolean/null）。
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: String(value) }],
      },
      isConcurrencySafe: () => true,
      async execute(args, exec) {
        const result = await runBatchIocCheck(args, { client: sodpClient, signal: exec?.signal, llmVerdict })
        return JSON.stringify(result, null, 2)
      },
    }
    register(batchIocDefinition)

    const checkLocalFileDefinition = {
      name: 'sodp_check_local_file',
      description:
        '本地文件 Hash 撞情报：流式计算本地文件 md5/sha1/sha256 + 大小，只上传哈希摘要查威胁情报（绝不上传文件内容），' +
        '可选查本平台近 7 天同 Hash 告警。适合对可疑样本做快速定性。',
      parameters: {
        file_path: { type: 'string', required: true, description: '本地文件绝对路径' },
        check_platform_alarms: { type: 'boolean', description: '是否查本平台近 7 天同 Hash 告警命中（默认 false）' },
      },
      // 输出统一 string（execute 返回 JSON 文本）：{ type:'json' } 在 defineTool
      // 加载失败的裸定义回退路径会被 tools.register 的 assertSupportedJsonSchema
      // 拒绝（只支持 object/array/string/number/integer/boolean/null）。
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: String(value) }],
      },
      isConcurrencySafe: () => true,
      async execute(args, exec) {
        const result = await runCheckLocalFile(args, { client: sodpClient, signal: exec?.signal })
        return JSON.stringify(result, null, 2)
      },
    }
    register(checkLocalFileDefinition)

    const scanLocalIocsDefinition = {
      name: 'sodp_scan_local_iocs',
      description:
        '本地日志 IOC 提取批量核查：读取本地文本/日志/CSV，提取公网 IP/域名/URL/哈希（剔私网），批量查威胁情报并按' +
        'malicious/suspicious/clean 分桶输出风险核查表。适合「扫描这个日志里的可疑外联并查情报」类任务。',
      parameters: {
        file_path: { type: 'string', required: true, description: '本地文本/日志/CSV 文件绝对路径' },
        max_bytes: { type: 'number', description: '最多扫描的字节数（默认 2MB，上限 16MB）' },
        max_iocs: { type: 'number', description: '最多提取的 IOC 数（默认 30，上限 100）' },
      },
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: String(value) }],
      },
      isConcurrencySafe: () => true,
      async execute(args, exec) {
        const result = await runScanLocalIocs(args, { client: sodpClient, signal: exec?.signal })
        return JSON.stringify(result, null, 2)
      },
    }
    register(scanLocalIocsDefinition)

    const exportReportDefinition = {
      name: 'sodp_export_incident_report',
      description:
        '事件取证报告落盘：复用事件全景研判管线，按应急复盘模板（事件概览/五元组与资产范围/攻击时间线/IOC 定性/' +
        '已执行处置/加固建议）渲染 Markdown 或 JSON 报告写入工作区文件。output_path 必须位于当前工作区内，' +
        '目标已存在需显式 overwrite。写文件操作，串行执行。',
      parameters: {
        incident_id: { type: 'number', required: true, description: '事件 id（SODP 平台事件详情页的数字 id）' },
        output_path: { type: 'string', required: true, description: '报告输出路径（相对当前工作区，禁止 .. 越界）' },
        format: { type: 'string', enum: ['markdown', 'json'], description: '报告格式（默认 markdown）' },
        overwrite: { type: 'boolean', description: '目标已存在时是否覆盖（默认 false）' },
      },
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: String(value) }],
      },
      isConcurrencySafe: () => false,
      async execute(args, exec) {
        const result = await runExportIncidentReport(args, { client: sodpClient, signal: exec?.signal, cwd: process.cwd() })
        return JSON.stringify(result, null, 2)
      },
    }
    register(exportReportDefinition)

/** 宽容 JSON 字符串参数解码（部分路由双重编码对象/数组参数）。 */
function safeParseJson(text) {
  try {
    const parsed = JSON.parse(String(text))
    return parsed && typeof parsed === 'object' ? parsed : undefined
  } catch {
    return undefined
  }
}

/**
 * 本地把工具参数 DSL 编译为标准 JSON Schema（defineTool 不可用时的兜底）。
 * DSL 形态：{ field: { type, required?: true, description?, enum?, items? } }
 * 输出形态：{ type:'object', properties:{...无 required 布尔...}, required:[...] }
 *
 * 背景（2026-12-08 真机事故）：defineTool 动态加载失败走裸定义注册时，未编译的
 * DSL（属性级 "required":true、缺 type:'object' 包装）被原样投影给 LLM；智谱
 * flash 网关严格校验工具 schema，直接 400 invalid_request(1210)，导致
 * z-ai/glm-5.3-flash 完全不可用（glm-5.3 宽容后端不受影响）。此编译器保证
 * 无论 defineTool 是否加载成功，发出的都是合法 JSON Schema。
 */
function compileParameters(spec) {
  const properties = {}
  const required = []
  for (const [key, node] of Object.entries(spec ?? {})) {
    const compiled = { type: node.type }
    if (node.description !== undefined) compiled.description = node.description
    if (node.enum !== undefined) compiled.enum = node.enum
    if (node.items !== undefined) compiled.items = node.items
    properties[key] = compiled
    if (node.required === true) required.push(key)
  }
  return required.length > 0
    ? { type: 'object', properties, required }
    : { type: 'object', properties }
}

/** defineTool 可用 → 交给它编译；不可用 → 本地编译后裸注册（两条路都产出合法 schema）。 */
function finalizeTool(definition, defineTool) {
  return defineTool ? defineTool(definition) : { ...definition, parameters: compileParameters(definition.parameters) }
}

const triagePendingDefinition = {
      name: 'sodp_triage_pending_alarms',
      description:
        '待处置告警批量研判（一句话替代「拉告警列表+逐个看+逐个查情报」的多轮串行）：按条件拉未处置告警' +
        '（默认今日 pending），聚合去重后按威胁等级+聚合数排序输出优先研判清单，公网攻击源并发情报富化，' +
        '每条附下钻建议（sodp_triage_alarm）。适合「研判今日未处理的告警」类任务。',
      parameters: {
        disposition_status: { type: 'string', enum: ['pending', 'processing', 'ignored', 'resolved'], description: '处置状态过滤（默认 pending=未处置）' },
        start_time: { type: 'string', description: '起始时间 ISO8601（默认今日 00:00 本地时区）' },
        days: { type: 'number', description: '覆盖天数（1=今日默认；与 start_time 二选一）' },
        limit: { type: 'number', description: '返回条数（默认 10，最大 30）' },
        enrich_iocs: { type: 'boolean', description: '是否对公网攻击源做情报富化（默认 true）' },
        threat_levels: { type: 'array', items: { type: 'number' }, description: '只看指定等级（1=严重 2=高危 3=中危 4=低危）' },
      },
      // 输出统一 string（execute 返回 JSON 文本）：{ type:'json' } 在 defineTool
      // 加载失败的裸定义回退路径会被 tools.register 的 assertSupportedJsonSchema
      // 拒绝（只支持 object/array/string/number/integer/boolean/null）。
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: String(value) }],
      },
      isConcurrencySafe: () => true,
      async execute(args, exec) {
        // 宽容解码：部分路由把对象参数序列化为 JSON 字符串（已知 GLM 路由问题）
        const parsed = typeof args === 'string' ? safeParseJson(args) : args
        const result = await runTriagePendingAlarms(parsed ?? {}, { client: sodpClient, signal: exec?.signal, llmVerdict })
        return JSON.stringify(result, null, 2)
      },
    }
    register(triagePendingDefinition)

    const iocVerdictDefinition = {
      name: 'sodp_ioc_verdict',
      description:
        '单 IOC 定性速查（一次调用替代情报+画像+定性三次串行）：自动判型（IP/域名/URL/MD5/SHA1/SHA256）+' +
        '并发威胁情报与 IP 画像 + LLM 定性结论（conclusion 字段：verdict/verdict_label/summary/advice）。' +
        '已查得的情报/画像可直传作证据避免重复查询；web_search=true 开启联网 OSINT 补查。',
      parameters: {
        ioc: { type: 'string', required: true, description: '待定性 IOC（IP/域名/URL/MD5/SHA1/SHA256）' },
        ioc_type: { type: 'string', description: '显式指定类型（默认自动判型）' },
        intelligence: { type: 'object', description: '已查得的威胁情报证据（可选直传）' },
        ip_profile: { type: 'object', description: '已查得的 IP 画像证据（可选直传）' },
        web_search: { type: 'boolean', description: '模型经 osint_lookup 联网补查公开 OSINT（默认 false）' },
        include_llm_verdict: { type: 'boolean', description: '是否附带 LLM 定性结论（默认 true）' },
      },
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: String(value) }],
      },
      isConcurrencySafe: () => true,
      async execute(args, exec) {
        const result = await runIocVerdict(args, { client: sodpClient, signal: exec?.signal, llmVerdict })
        return JSON.stringify(result, null, 2)
      },
    }
    register(iocVerdictDefinition)

    const appendProbeDefinition = {
      name: 'sodp_incident_append_probe',
      description:
        '追加目标只读探测（建单前先用）：按同租户/同客户/告警名称/源目的 IP 唯一性键，查最近一条已处置' +
        '告警所属事件；24h 内且非终态 → eligible，优先追加告警而非新建重复事件。',
      parameters: {
        tenant_id: { type: 'string', description: '唯一性键：同租户 id（缺省不参与过滤）' },
        customer_name: { type: 'string', description: '唯一性键：同客户' },
        alarm_name: { type: 'string', description: '唯一性键：告警名称（threat_name 同义）' },
        threat_name: { type: 'string', description: 'alarm_name 别名' },
        src_ip: { type: 'string', description: '唯一性键：源 IP' },
        dst_ip: { type: 'string', description: '唯一性键：目的 IP' },
        exclude_alarm_ids: { type: 'array', items: { type: 'string' }, description: '排除告警（当前待研判告警组自身）' },
        days: { type: 'number', description: '已处置告警检索窗口（默认 7 天，≤7）' },
      },
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: String(value) }],
      },
      isConcurrencySafe: () => true,
      async execute(args, exec) {
        const result = await runIncidentAppendProbe(args, { client: sodpClient, signal: exec?.signal })
        return JSON.stringify(result, null, 2)
      },
    }
    register(appendProbeDefinition)

    const createFromAlarmDefinition = {
      name: 'sodp_incident_create_from_alarm',
      description:
        '告警转事件（write-capable，调用前需用户确认；execute 内运行时校验 writeMode=confirm）：' +
        '按 INCIDENT_CREATE_STANDARD 契约 POST /api/v1/alarms/{id}/incident（单数路径）建单，' +
        'alarm_ids 与 tenant_id 必填（缺 tenant_id 会产生孤儿事件）；等级按研判定级 0~4（误报一律 4）；' +
        '可选 final_status（如 ignored）创建后一步置终态。',
      parameters: {
        alarm_ids: { type: 'array', items: { type: 'string' }, required: true, description: '关联告警 ID 数组（含主告警，自动去重）' },
        alarm_id: { type: 'string', description: '单告警便捷入参（与 alarm_ids 合并去重）' },
        incident_name: { type: 'string', required: true, description: '事件名称（建议「客户|标题|定性」格式 ≤40 字）' },
        incident_level: { type: 'number', required: true, description: '研判定级 0~4（0=暂不确定 1=严重 2=高危 3=中危 4=低危，误报一律 4）' },
        tenant_id: { type: 'number', required: true, description: '归属租户 id（必填，防孤儿事件）' },
        conclusion: { type: 'string', description: '一句话研判结论' },
        description: { type: 'string', description: '事件描述（可写七段式研判报告全文）' },
        suggestion: { type: 'string', description: '处置建议（60~150 字）' },
        system_name: { type: 'string', description: '源系统/设备名' },
        attacker_ips: { type: 'array', items: { type: 'string' }, description: '攻击 IP 列表' },
        victim_ips: { type: 'array', items: { type: 'string' }, description: '受害 IP 列表' },
        attack_count: { type: 'number', description: '聚合次数' },
        disposal_operations: { type: 'array', description: '处置操作 id 列表（number/string 混合）' },
        final_status: { type: 'string', description: '创建后目标状态（如 ignored，经 /incidents/{id}/status 流转）' },
      },
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: String(value) }],
      },
      isConcurrencySafe: () => false,
      async execute(args, exec) {
        await requireConfirmWriteMode('sodp_incident_create_from_alarm')
        const result = await runCreateIncidentFromAlarm(args, { client: sodpClient, signal: exec?.signal })
        return JSON.stringify(result, null, 2)
      },
    }
    register(createFromAlarmDefinition)

    const appendAlarmsDefinition = {
      name: 'sodp_incident_append_alarms',
      description:
        '追加告警到已有事件（write-capable，调用前需用户确认；execute 内运行时校验 writeMode=confirm）：' +
        'POST /api/v1/incidents/{id}/alarms 把告警绑定进既有事件（先用 sodp_incident_append_probe 探可追加目标）。',
      parameters: {
        incident_id: { type: 'number', required: true, description: '目标事件数字 id（如 6881）' },
        alarm_ids: { type: 'array', items: { type: 'string' }, required: true, description: '追加告警 ID 数组（自动去重）' },
        alarm_id: { type: 'string', description: '单告警便捷入参（与 alarm_ids 合并去重）' },
        operator_id: { type: 'string', description: '操作人 id（可选透传）' },
      },
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: String(value) }],
      },
      isConcurrencySafe: () => false,
      async execute(args, exec) {
        await requireConfirmWriteMode('sodp_incident_append_alarms')
        const result = await runAppendAlarmsToIncident(args, { client: sodpClient, signal: exec?.signal })
        return JSON.stringify(result, null, 2)
      },
    }
    register(appendAlarmsDefinition)

    const definition = {
      name: 'SODP_status',
      description:
        '检查 SODP 连接状态：域名与 API Key 是否已配置（不含明文），并探测远端工具目录端点 /v1/agent/tools。当 mcp__SODP__* 工具缺失或调用失败时使用。',
      parameters: {},
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: value }],
      },
      isConcurrencySafe: () => true,
      async execute(_args, exec) {
        // 自愈：确保凭据库反映当前表单值（失步时幂等补同步）
        await syncFromConfig(ctx, config, credentials)

        const keyInfo = await credentials.describe(API_KEY_CREDENTIAL_REF)
        const storedDomain = (await credentials.resolve(HOST_CREDENTIAL_REF))?.value

        // Bug A 修复：写入的是 'enabled'/'disabled' 词法值，读取用共用语义判定
        // （兼容历史值 'true'/'1'），不再是恒为 false 的 === 'true' 判断。
        const createRefValue = (await credentials.resolve(CREATE_ENABLED_CREDENTIAL_REF))?.value
        const writeModeRef = (await credentials.resolve(WRITE_MODE_CREDENTIAL_REF))?.value
        const domainsRef = (await credentials.resolve(TOOL_DOMAINS_CREDENTIAL_REF))?.value

        const { domains: effectiveDomains, warnings: domainWarnings } = resolveDomains(domainsRef)
        const writeMode = String(writeModeRef ?? 'readonly').trim().toLowerCase() === 'confirm' ? 'confirm' : 'readonly'

        const summary = {
          domainConfigured: !!storedDomain,
          domain: storedDomain,
          apiKeyConfigured: keyInfo?.configured === true,
          apiKeySource: keyInfo?.source,
          incidentCreateEnabled: isEnabledLexical(createRefValue),
          writeMode,
          nativeTools: definitions.length ? definitions : undefined,
          toolDomains: {
            configured: domainsRef ?? 'core',
            effectiveDomains,
            warnings: domainWarnings.length ? domainWarnings : undefined,
          },
          probe: undefined,
          hint: undefined,
        }

        if (!summary.domainConfigured || !summary.apiKeyConfigured) {
          summary.hint = '尚未配置完成：在插件管理页打开 SODP 告警运营（@local/sodp-operation）的配置面板，填写域名与 API Key 并保存。'
          return JSON.stringify(summary, null, 2)
        }

        const apiKey = (await credentials.resolve(API_KEY_CREDENTIAL_REF))?.value ?? ''
        const probe = await probeCatalog(storedDomain, apiKey, exec?.signal)
        // catalog 仅用于本地估算 exposedToolCount，不进入诊断输出（避免 67 个工具 schema 撑爆上下文）
        if (probe.ok && Array.isArray(probe.catalog)) {
          summary.toolDomains.exposedToolCount = probe.catalog
            .filter((tool) => tool && typeof tool.name === 'string')
            .filter((tool) => isToolExposed(tool.name, { writeMode, domains: effectiveDomains }))
            .length
        }
        const { catalog: _omit, ...probeSummary } = probe
        summary.probe = probeSummary
        summary.llm = describeLlmRoute(ctx)
        summary.hint = probe.ok
          ? `连接正常，远端工具清单共 ${probe.toolCount ?? '未知'} 个工具（当前策略下暴露 ${summary.toolDomains?.exposedToolCount ?? '?'} 个），以 mcp__SODP__<工具名> 形式可用。`
          : '探测失败：检查域名是否可达、API Key 是否有效（HTTP 401/403 表示 Key 无效或权限不足）。'
        return JSON.stringify(summary, null, 2)
      },
    }
    register(definition)
    ctx.logger?.info?.(`[SODP-config] 原生工具已注册：${definitions.join(', ')}`)
  })().catch((error) => { ctx.logger?.error?.(error) })

  return () => {
    // 清理（工具与监听随 fiber 释放）
  }
}
