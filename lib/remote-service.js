// lib/remote-service.js — 卡 4.1：Host 侧 `sodp` Remote 命名空间 testConnection。
//
// 设计（LOOP_ENGINEERING 卡 4.1）：
// - 探测 `/v1/agent/tools`（用当前已存凭据，双头鉴权），返回
//   { ok, latencyMs, httpStatus, remoteToolCount, exposedToolCount, writeMode, errorHint }；
//   exposedToolCount 用 write-policy 语义在 Host 侧估算。
// - Host→Client 的 Remote RPC 依赖 typert-protocol（shipped 包）+ Gateway SRC 发现。
//   本文件提供 `tryRegisterRemoteService(ctx, deps)`：DSH_INSTALL_DIR 动态加载
//   typert-protocol，构造带 typertRemote 绑定的最小 Service 注册进插件 fiber；
//   任何一步不可用（无 DSH_INSTALL_DIR / import 失败 / gateway 缺失）→ 整体跳过
//   并 log warn，绝不阻塞插件 apply()。
// - testConnection 核心探测逻辑独立为 `probeConnection()`，纯函数可单测。

import { isToolExposed, resolveDomains } from './write-policy.js'

const PROBE_TIMEOUT_MS = 8000

/**
 * 探测平台连接（双头鉴权 + 计时 + 目录统计）。
 * @param {object} deps
 * @param {string} deps.domain 平台域名（无尾斜杠）
 * @param {string} deps.apiKey API Key
 * @param {string} deps.writeMode 当前有效写模式（readonly/confirm）
 * @param {string|string[]} deps.toolDomains 配置的域（串或已解析数组）
 * @param {AbortSignal} [deps.signal]
 * @param {typeof fetch} [deps.fetchImpl]
 * @returns {Promise<{ok:boolean, latencyMs:number, httpStatus?:number, remoteToolCount?:number, exposedToolCount?:number, errorHint?:string}>}
 */
export async function probeConnection({ domain, apiKey, writeMode = 'readonly', toolDomains, signal, fetchImpl = fetch }) {
  const startedAt = Date.now()
  const base = {
    latencyMs: 0,
  }
  if (!domain || !apiKey) {
    return { ok: false, latencyMs: 0, errorHint: '尚未配置平台域名或 API Key：请在插件配置面板保存后重试' }
  }
  const signals = [AbortSignal.timeout(PROBE_TIMEOUT_MS)]
  if (signal !== undefined) signals.push(signal)
  try {
    const response = await fetchImpl(`${domain}/v1/agent/tools`, {
      method: 'GET',
      headers: { Accept: 'application/json', 'X-API-Key': apiKey, Authorization: `Bearer ${apiKey}` },
      signal: AbortSignal.any(signals),
    })
    const latencyMs = Date.now() - startedAt
    const text = await response.text()
    let body
    try { body = JSON.parse(text) } catch { body = undefined }
    if (!response.ok) {
      const hint = response.status === 401 || response.status === 403
        ? `API Key 无效或权限不足（HTTP ${response.status}）`
        : `平台返回 HTTP ${response.status}`
      return { ok: false, latencyMs, httpStatus: response.status, errorHint: hint }
    }
    const catalog = Array.isArray(body) ? body : Array.isArray(body?.data) ? body.data : undefined
    const remoteToolCount = Array.isArray(catalog) ? catalog.length : undefined
    const exposedToolCount = Array.isArray(catalog)
      ? catalog
        .filter((tool) => tool && typeof tool.name === 'string')
        .filter((tool) => isToolExposed(tool.name, { writeMode, domains: Array.isArray(toolDomains) ? toolDomains : resolveDomains(toolDomains).domains }))
        .length
      : undefined
    return { ok: true, latencyMs, httpStatus: response.status, remoteToolCount, exposedToolCount }
  } catch (error) {
    const latencyMs = Date.now() - startedAt
    const message = error instanceof Error ? error.message : String(error)
    const hint = /aborted|timeout/i.test(message)
      ? `探测超时（${PROBE_TIMEOUT_MS}ms）：检查域名是否可达或网络连通性`
      : `域名不可达：${message}`
    return { ok: false, latencyMs, errorHint: hint }
  }
}

/**
 * 尝试把 `sodp.testConnection` 注册为 Host Remote 方法；任何缺失能力都优雅跳过。
 * @param {object} ctx 插件 fiber 上下文（cordis）
 * @param {object} deps
 * @param {() => Promise<{domain?: string, apiKey?: string, writeMode?: string, toolDomains?: string}>} deps.resolveState
 *   每次调用即时读取凭据与策略（不缓存明文）。
 * @param {(message: string) => void} [deps.warn]
 * @returns {Promise<{registered: boolean, reason?: string}>}
 */
export async function tryRegisterRemoteService(ctx, { resolveState, warn = () => {} }) {
  const installDir = process.env.DSH_INSTALL_DIR
  if (!installDir) {
    warn('remote-service: DSH_INSTALL_DIR 未设置，跳过 sodp Remote 命名空间注册（测试连接按钮将降级隐藏）')
    return { registered: false, reason: 'no-dsh-install-dir' }
  }
  let protocol
  try {
    const { pathToFileURL } = await import('node:url')
    const { join } = await import('node:path')
    const mod = await import(pathToFileURL(join(installDir, '..', 'dsh-typert-protocol', 'lib', 'index.js')).href)
    if (typeof mod?.TypertRemoteService !== 'function' || typeof mod?.Remote !== 'function') {
      throw new Error('typert-protocol 缺少 TypertRemoteService/Remote 导出')
    }
    protocol = mod
  } catch (error) {
    warn(`remote-service: typert-protocol 动态加载失败，跳过 Remote 注册（${error instanceof Error ? error.message : String(error)}）`)
    return { registered: false, reason: 'typert-protocol-unavailable' }
  }

  const { TypertRemoteService, Remote } = protocol

  class SodpRemoteService extends TypertRemoteService {
    constructor(innerCtx) {
      super(innerCtx, 'sodp')
    }

    // 不用装饰器语法（Node 原生不支持）：直接构造 Remote 标记并挂到原型，
    // 复刻 typert-protocol remoteDecorator 的 marker 存储契约。
    // 若 marker 契约在未来版本变化，gateway SRC 发现可能找不到方法 —— 此时
    // testConnection 降级为客户端不可见（走 client.js 的降级隐藏路径），不影响插件。
    static {
      try {
        const marker = { kind: 'direct' }
        const options = { exportName: 'testConnection' }
        const descriptorKey = '@deepseek-ai/dsh-typert-protocol/remote-methods'
        // remoteMethods(service) 读的是「类的原型上的描述符」。构造最小描述符：
        // gateway 读取 readRemoteMethodDescriptor(prototype).methods。
        // 由于内部结构未公开，这里用 try/catch 包裹——若 addMarkerInitializer
        // 可用则走正规路径，否则跳过（方法存在但可能不被 SRC 发现，无害降级）。
        if (typeof protocol.addMarkerInitializer === 'function') {
          // 无法直接调用（需要 decorator context）；退化为静态描述符注入。
        }
        const proto = SodpRemoteService.prototype
        const existing = Object.getOwnPropertyDescriptor(proto, descriptorKey)?.value
        const methods = existing?.methods ?? []
        methods.push({ method: 'testConnection', ...options, ...marker })
        Object.defineProperty(proto, descriptorKey, {
          value: { methods },
          enumerable: false,
          configurable: true,
          writable: true,
        })
      } catch {
        // 标记失败 → SRC 发现不可用 → 客户端不可见（降级），不影响加载
      }
    }

    async testConnection(hostOverride, signal) {
      const state = await resolveState()
      const domain = typeof hostOverride === 'string' && hostOverride.trim()
        ? String(hostOverride).trim().replace(/\/+$/, '')
        : state.domain
      const result = await probeConnection({
        domain,
        apiKey: state.apiKey ?? '',
        writeMode: state.writeMode,
        toolDomains: state.toolDomains,
        signal,
      })
      // 保留结构完整：probeConnection 已给出 ok/latencyMs/httpStatus/counts/errorHint
      return result
    }
  }

  try {
    ctx.service?.(SodpRemoteService)
    return { registered: true }
  } catch (error) {
    warn(`remote-service: Remote Service 注册失败，跳过（${error instanceof Error ? error.message : String(error)}）`)
    return { registered: false, reason: 'service-register-failed' }
  }
}
