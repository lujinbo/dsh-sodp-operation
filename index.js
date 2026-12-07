import Schema from 'schemastery'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

// Config：host + apiKey 均为 volatile（表单原地生效，且是 GUI 配置表单的必要条件）。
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
  enableIncidentCreate: Schema.boolean()
    .volatile()
    .default(false)
    .description('开启 sodp_incident_create 创建事件工具（默认关闭；变更后 MCP 连接自动刷新）'),
})

export const name = 'SODP-config'

/** 凭据引用名（POSIX 标识符） */
export const HOST_CREDENTIAL_REF = 'SODP_BASE_URL'
export const API_KEY_CREDENTIAL_REF = 'SODP_API_KEY'
export const CREATE_ENABLED_CREDENTIAL_REF = 'SODP_INCIDENT_CREATE_ENABLED'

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

  // 开关作为凭据库引用值同步：MCP 子进程 env 经 ${credential:...}
  // 注入；引用值更新会让 dsh-mcp-client 自动重解析并刷新连接。
  // 注意不用 'true'/'false' 甚至 '1'/'0'：凭据库的 YAML 序列化器会丢引号输出裸值，
  // 裸 true/false 变布尔、裸 1/0 变整数，都会触发 Host 端 must be a string 校验失败。
  // 'enabled'/'disabled' 是裸输出时仍解析为字符串的安全词法值。
  const enableCreate = fieldValue(config.enableIncidentCreate) === true
  const createResult = await syncCredential(credentials, CREATE_ENABLED_CREDENTIAL_REF, enableCreate ? 'enabled' : 'disabled')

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

  ctx.logger?.info?.(`[SODP-config] domain ${domainResult}, apiKey ${keyResult}, incidentCreate ${createResult}`)
  return { domainResult, keyResult, createResult, resetRequested }
}

// ---- 连通性探测 ----

const PROBE_TIMEOUT_MS = 8000

async function probeCatalog(domain, apiKey, cancelSignal) {
  const signals = [AbortSignal.timeout(PROBE_TIMEOUT_MS)]
  if (cancelSignal !== undefined) signals.push(cancelSignal)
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
    if (!response.ok) return { ok: false, httpStatus: response.status, detail: text.slice(0, 200) }
    const count = Array.isArray(body) ? body.length : Array.isArray(body?.data) ? body.data.length : undefined
    return { ok: true, toolCount: count }
  } catch (error) {
    return { ok: false, error: error?.message ?? String(error) }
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

  // ---- 诊断工具 ----

  void (async () => {
    const defineTool = await loadDefineTool()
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

        const summary = {
          domainConfigured: !!storedDomain,
          domain: storedDomain,
          apiKeyConfigured: keyInfo?.configured === true,
          apiKeySource: keyInfo?.source,
          incidentCreateEnabled: (await credentials.resolve(CREATE_ENABLED_CREDENTIAL_REF))?.value === 'true',
          probe: undefined,
          hint: undefined,
        }

        if (!summary.domainConfigured || !summary.apiKeyConfigured) {
          summary.hint = '尚未配置完成：在插件管理页打开 SODP 告警运营（@local/sodp-operation）的配置面板，填写域名与 API Key 并保存。'
          return JSON.stringify(summary, null, 2)
        }

        const apiKey = (await credentials.resolve(API_KEY_CREDENTIAL_REF))?.value ?? ''
        summary.probe = await probeCatalog(storedDomain, apiKey, exec?.signal)
        summary.hint = summary.probe.ok
          ? `连接正常，远端工具清单共 ${summary.probe.toolCount ?? '未知'} 个工具，以 mcp__SODP__<工具名> 形式可用。`
          : '探测失败：检查域名是否可达、API Key 是否有效（HTTP 401/403 表示 Key 无效或权限不足）。'
        return JSON.stringify(summary, null, 2)
      },
    }
    ctx.tools.register(defineTool ? defineTool(definition) : definition)
  })().catch((error) => { ctx.logger?.error?.(error) })

  return () => {
    // 清理（工具与监听随 fiber 释放）
  }
}
