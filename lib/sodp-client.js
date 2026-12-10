// lib/sodp-client.js — 统一 HTTP 客户端（Host 侧编排工具使用）。
//
// 职责：
// - 每次工具执行 snapshotAuth()：即时 resolve 凭据引用，不缓存明文（Key 轮换即时生效）；
// - executeTool()：POST /v1/tools/{name}/execute 网关（继承服务端租户隔离，绝不手拼底层 API）；
// - 双头鉴权（X-API-Key + Authorization: Bearer）与 index.js 探测行为对齐；
// - mapPool()：并发池，单子任务失败返回 { ok:false, error } 不抛出（Partial Success 语义）。

export const HOST_CREDENTIAL_REF = 'SODP_BASE_URL'
export const API_KEY_CREDENTIAL_REF = 'SODP_API_KEY'

const DEFAULT_TIMEOUT_MS = 60000

/** HTTP 非 2xx 的归一化错误（status + detail 供编排层判断 404/500 等分支）。 */
export class SodpHttpError extends Error {
  constructor(status, detail, toolName) {
    const hint = status === 404 ? '（目标不存在：检查 id 是否正确）'
      : status === 401 || status === 403 ? '（鉴权失败：检查 API Key 或权限）'
        : ''
    super(`SODP 网关 HTTP ${status}${toolName ? ` on ${toolName}` : ''}: ${detail}${hint}`)
    this.name = 'SodpHttpError'
    this.status = status
    this.detail = detail
    this.toolName = toolName
  }
}

function normalizeDomain(value) {
  return String(value ?? '').trim().replace(/\/+$/, '')
}

/**
 * @param {{ resolve: (ref: string) => Promise<{ value?: string }|undefined> }} credentials
 *   DSH 凭据服务（ctx.get('credentials')）；测试可传内存实现。
 */
export function createSodpClient({ credentials, fetchImpl = fetch }) {
  if (credentials === undefined || typeof credentials.resolve !== 'function') {
    throw new Error('createSodpClient requires a credentials service with resolve()')
  }

  /** 即时解析凭据快照（不缓存明文）。 */
  async function snapshotAuth() {
    const domain = normalizeDomain((await credentials.resolve(HOST_CREDENTIAL_REF))?.value)
    const apiKey = String((await credentials.resolve(API_KEY_CREDENTIAL_REF))?.value ?? '').trim()
    if (!domain) throw new Error('SODP 凭据未配置：请先在插件配置面板保存平台域名（SODP_BASE_URL）')
    if (!apiKey) throw new Error('SODP 凭据未配置：请先在插件配置面板保存 API Key（SODP_API_KEY）')
    return { domain, apiKey }
  }

  function buildHeaders(apiKey) {
    return {
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-API-Key': apiKey,
      Authorization: `Bearer ${apiKey}`,
    }
  }

  /**
   * 经网关执行远端工具。HTTP 非 2xx 抛 SodpHttpError；网络/超时抛原生错误。
   * @param {string} name 工具名（如 sodp_incident_detail）
   * @param {object} args 工具参数（JSON body）
   * @param {{ signal?: AbortSignal, timeoutMs?: number }} [options]
   */
  async function executeTool(name, args, { signal, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    const { domain, apiKey } = await snapshotAuth()
    const signals = [AbortSignal.timeout(timeoutMs)]
    if (signal !== undefined) signals.push(signal)
    const response = await fetchImpl(`${domain}/v1/tools/${encodeURIComponent(name)}/execute`, {
      method: 'POST',
      headers: buildHeaders(apiKey),
      body: JSON.stringify(args ?? {}),
      signal: AbortSignal.any(signals),
    })
    const text = await response.text()
    let body = text
    if (text) {
      try { body = JSON.parse(text) } catch { /* keep raw text */ }
    }
    if (!response.ok) {
      const detail = typeof body === 'string' ? body : JSON.stringify(body)
      throw new SodpHttpError(response.status, String(detail).slice(0, 400), name)
    }
    return unwrapGatewayContent(body)
  }

  /**
   * 网关响应归一化：/v1/tools/<name>/execute 返回 MCP content 包装
   * { content: [{ type: 'text', text: '<业务JSON>' }], details } —— 业务 JSON 在
   * content[0].text 里（真机已核验 2026-12-08）。裸 JSON 响应（Mock/旧网关）原样返回。
   */
  function unwrapGatewayContent(body) {
    if (body && typeof body === 'object' && !Array.isArray(body)
      && Array.isArray(body.content) && body.content.length > 0) {
      const first = body.content[0]
      if (first && first.type === 'text' && typeof first.text === 'string') {
        try {
          return JSON.parse(first.text)
        } catch {
          return first.text
        }
      }
    }
    return body
  }

  /**
   * 直连平台 REST API（非网关工具）：告警转事件、事件状态流转等在
   * /v1/agent/tools 目录之外的端点。同样经 snapshotAuth + 双头鉴权；
   * HTTP 非 2xx 抛 SodpHttpError（toolName 位置带 method+path 便于排错）。
   * 注意：返回体可能为 HTTP 200 + 业务码（status>=1000）或空体——业务成败
   * 判定归调用方（与 execTool 透传语义一致，见 client.js platformBizError）。
   * @param {{ method?: string, path: string, body?: unknown, signal?: AbortSignal, timeoutMs?: number }} options
   */
  async function requestApi({ method = 'GET', path, body, signal, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    const { domain, apiKey } = await snapshotAuth()
    const signals = [AbortSignal.timeout(timeoutMs)]
    if (signal !== undefined) signals.push(signal)
    const response = await fetchImpl(`${domain}${path}`, {
      method,
      headers: buildHeaders(apiKey),
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      signal: AbortSignal.any(signals),
    })
    const text = await response.text()
    let parsed = text
    if (text) {
      try { parsed = JSON.parse(text) } catch { /* keep raw text */ }
    }
    if (!response.ok) {
      const detail = typeof parsed === 'string' ? parsed : JSON.stringify(parsed)
      throw new SodpHttpError(response.status, String(detail).slice(0, 400), `${method} ${path}`)
    }
    return parsed
  }

  return { snapshotAuth, executeTool, requestApi }
}

/**
 * 并发池：以固定并发度跑完所有子任务；单子任务失败不抛出，返回 { ok:false, error }。
 * @template T, R
 * @param {T[]} items
 * @param {number} concurrency
 * @param {(item: T, index: number) => Promise<R>} fn
 * @returns {Promise<Array<{ ok: true, value: R } | { ok: false, error: string }>>}
 */
export async function mapPool(items, concurrency = 4, fn) {
  const list = Array.from(items ?? [])
  const results = new Array(list.length)
  let cursor = 0

  async function worker() {
    while (true) {
      const index = cursor
      cursor += 1
      if (index >= list.length) return
      try {
        results[index] = { ok: true, value: await fn(list[index], index) }
      } catch (error) {
        results[index] = { ok: false, error: error instanceof Error ? error.message : String(error) }
      }
    }
  }

  const lanes = Math.max(1, Math.min(concurrency, list.length))
  await Promise.all(Array.from({ length: lanes }, () => worker()))
  return results
}
