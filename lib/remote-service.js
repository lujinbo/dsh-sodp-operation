// lib/remote-service.js — 卡 U1.1：Host 侧 `sodp` Remote 命名空间（控制台 RPC 数据通道）。
//
// 运行时契约（LOOP_UI_CONSOLE.md §5.1 于 DSH 0.2.2-rc.5 实测回填，不得凭记忆改动）：
// 1. cordis Context 没有 ctx.service（只有 ctx.registry 提供 inject/plugin）——注册必须
//    `ctx.plugin(SodpRemoteService)`；先 `typeof ctx.plugin === 'function'` 检查，
//    任何一步失败 → 返回 { registered:false, reason } 并 warn，绝不阻塞插件 apply()。
// 2. 服务类 `extends TypertRemoteService`（动态 import
//    `$DSH_INSTALL_DIR/../dsh-typert-protocol/lib/index.js`，DSH_INSTALL_DIR 用
//    pathToFileURL+join，加载失败降级跳过），构造 `super(innerCtx, 'sodp')`。
// 3. 方法标记必须写在类原型描述符 '@deepseek-ai/dsh-typert-protocol/remote-methods' 上，
//    对象形状必须 { version: 1, methods: [{ method, invocation: { kind: 'direct' }, exportName? }] }
//    ——readRemoteMethodDescriptor 强校验 version===1；网关无条件读 marker.invocation.kind。
//    旧版 marker（{method,exportName,kind:'direct'} 且缺 version）是坏的——那正是
//    testConnection 从未生效的根因，本文件全部重写。
// 4. 网关 SRC 发现按实现函数的参数名生成 wire 字段：参数必须是简单标识符（无解构/
//    默认值/rest），`signal` 必须是末位参数（作取消参数）；方法实现放在类原型上
//    （普通 class 方法语法）。参数名避免与常见 lookup 资源名撞名。
// 5. 客户端调用是位置传参（按实现参数顺序）+ 可选末位 AbortSignal；RPC 层把返回值
//    包装为 { ok: true, value } | { ok: false, error }。
//
// 方法组（namespace 'sodp'）：
// - testConnection(hostOverride, signal)  保留既有 probeConnection 语义
// - health(signal)                        连接健康 + 当前策略（供控制台徽标）
// - execTool(toolName, toolArgs, signal)  白名单 + write-policy 门禁 → 本地编排工具表
//   （nativeTools，命中即插件进程内执行）→ 未命中才 SodpClient.executeTool 转发网关
// - historyAppend(record, signal)         委托 lib/history-store.js（卡 U1.2）
// - historyList(filters, signal)          委托 lib/history-store.js（卡 U1.2）
// - historyUpdate(id, patch, signal)      按 id 局部更新（卡 U3.4：对话溯源回写 sessionId）
//
// 可单测的纯函数与工厂：assertToolAllowed / normalizeExecError / clampExecResult /
// createSodpConsoleMethods（不依赖 typert-protocol，plain node 下可直接单测）。

import { SodpHttpError } from './sodp-client.js'
import { isToolExposed, isWriteTool, resolveDomains } from './write-policy.js'
import { enforceBudget } from './redact-and-trim.js'
import { createHistoryStore } from './history-store.js'

const PROBE_TIMEOUT_MS = 8000
/** execTool 单次执行超时（AbortSignal.timeout 与调用方 signal 合并，取更早触发者）。 */
const EXEC_TIMEOUT_MS = 20000
/**
 * 本地编排工具（nativeTools）执行预算：编排工具只存在于插件进程（远端网关无此工具），
 * 内部多级串行查询（详情→关系→报告→原始事件→富化），峰值期 20s 预算必然不够。
 * 取 260s ≥ 控制台 UI 的 U23_TRIAGE_TIMEOUT(250s)：串行主路径为
 * ~25s 取证 + ≤180s 七段式生成 + ≤25s 降级补判 ≈ 230s；并发排队者由
 * LLM 闸门 150s 上限提前失败转补判/模板兜底，UI 取消经合并 signal 即时传播。
 */
const NATIVE_EXEC_TIMEOUT_MS = 260000
/** execTool 返回体积上限（~200KB，JSON 序列化长度）。 */
const EXEC_BUDGET_BYTES = 200 * 1024
/** enforceBudget 内层预算：留出 truncated/originalBytes 包装字段的余量。 */
const EXEC_BUDGET_KB = 195

const REMOTE_DESCRIPTOR_KEY = '@deepseek-ai/dsh-typert-protocol/remote-methods'
const REMOTE_METHOD_NAMES = ['testConnection', 'health', 'execTool', 'historyAppend', 'historyList', 'historyUpdate']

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

/** 归一化 writeMode：仅 'confirm' 视为可写，其余一律 readonly。 */
function normalizeWriteMode(value) {
  return String(value ?? 'readonly').trim().toLowerCase() === 'confirm' ? 'confirm' : 'readonly'
}

/** 归一化 domains：数组原样（小写化），其余走 resolveDomains 词法解析。 */
function normalizeDomains(value) {
  return Array.isArray(value)
    ? value.map((item) => String(item).trim().toLowerCase()).filter(Boolean)
    : resolveDomains(value).domains
}

/**
 * 白名单 + 策略判定（纯函数，供 execTool 与单测共用）。
 * @param {string} toolName 工具名
 * @param {{ writeMode?: string, domains?: string[]|string }} [policy]
 * @returns {{ allowed: boolean, reason: string }}
 */
export function assertToolAllowed(toolName, policy = {}) {
  if (typeof toolName !== 'string' || !toolName.startsWith('sodp_')) {
    return { allowed: false, reason: `工具名必须是 sodp_ 前缀字符串（got ${toolName === null ? 'null' : typeof toolName}）` }
  }
  const writeMode = normalizeWriteMode(policy.writeMode)
  const domains = normalizeDomains(policy.domains)
  if (!isToolExposed(toolName, { writeMode, domains })) {
    const reason = isWriteTool(toolName) && writeMode !== 'confirm'
      ? `写工具在 writeMode=${writeMode} 下被拒（当前策略只读，需 confirm 才暴露写操作）`
      : `工具不在当前工具域内（domains=${domains.join(',') || 'core'}）`
    return { allowed: false, reason }
  }
  return { allowed: true, reason: 'allowed' }
}

/**
 * execTool 异常归一化：SodpHttpError → UPSTREAM_HTTP_<status>，其余 → EXEC_FAILED。
 * @param {unknown} error
 * @param {{ budgetMs?: number }} [options] 本地编排工具传 NATIVE_EXEC_TIMEOUT_MS 以正确回显预算。
 * @returns {{ error: string, errorHint: string }}
 */
export function normalizeExecError(error, { budgetMs = EXEC_TIMEOUT_MS } = {}) {
  if (error instanceof SodpHttpError) {
    return { error: `UPSTREAM_HTTP_${error.status}`, errorHint: error.message }
  }
  const message = error instanceof Error ? error.message : String(error)
  if (error instanceof Error && error.name === 'TimeoutError' || /timeout/i.test(message)) {
    return { error: 'EXEC_FAILED', errorHint: `执行超时（${budgetMs}ms）：上游未在预算内返回` }
  }
  if (error instanceof Error && error.name === 'AbortError') {
    return { error: 'EXEC_FAILED', errorHint: '调用方已取消该请求' }
  }
  return { error: 'EXEC_FAILED', errorHint: message }
}

function jsonSize(value) {
  try {
    const text = JSON.stringify(value)
    return text === undefined ? 0 : text.length
  } catch {
    return Number.POSITIVE_INFINITY
  }
}

/**
 * execTool 结果体积护栏（~200KB）：超限时逐级截断并附 truncated 标记；
 * 不可序列化时整体折叠为骨架。返回值始终 JSON 可序列化。
 * @param {unknown} data
 */
export function clampExecResult(data) {
  const size = jsonSize(data)
  if (!Number.isFinite(size)) {
    return { data: null, truncated: true, summary: '工具返回不可 JSON 序列化，已整体折叠' }
  }
  if (size <= EXEC_BUDGET_BYTES) return data

  let clamped
  try {
    clamped = enforceBudget(data, { totalMaxKb: EXEC_BUDGET_KB })
  } catch {
    clamped = undefined
  }
  let wrapped = clamped === undefined
    ? { truncated: true, summary: `工具返回超出 ${EXEC_BUDGET_KB}KB 预算，已整体折叠` }
    : { ...clamped, truncated: true, originalBytes: size }
  const wrappedSize = jsonSize(wrapped)
  if (!Number.isFinite(wrappedSize) || wrappedSize > EXEC_BUDGET_BYTES) {
    // 兜底骨架：只留元信息，不再携带数据体
    wrapped = {
      truncated: true,
      summary: `工具返回超出 ${EXEC_BUDGET_KB}KB 预算，已整体折叠`,
      originalBytes: size,
    }
  }
  return wrapped
}

/**
 * 宽容解码 wire 入参：undefined/null → {}；JSON 对象 → 原样；
 * JSON 字符串（部分路由双重编码）→ 解析为对象；其余 → undefined（调用方判 INVALID_ARGS）。
 */
function coerceObjectArg(value) {
  if (value === undefined || value === null) return {}
  if (typeof value === 'string') {
    try {
      const parsed = JSON.parse(value)
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : undefined
    } catch {
      return undefined
    }
  }
  return typeof value === 'object' && !Array.isArray(value) ? value : undefined
}

/**
 * 构造 sodp 命名空间的五个方法实现（不依赖 typert-protocol，plain node 可单测）。
 * @param {object} deps
 * @param {() => Promise<{domain?: string, apiKey?: string, writeMode?: string, toolDomains?: string|string[]}>|object} deps.resolveState
 *   每次调用即时读取凭据与策略（不缓存明文）。
 * @param {{ executeTool: (name: string, args: object, options?: object) => Promise<unknown> }} [deps.client]
 *   createSodpClient 的实例。
 * @param {{ append: Function, list: Function, prune: Function }} [deps.historyStore]
 *   缺省用 lib/history-store.js 默认 store（$DSH_HOME/sodp/history.jsonl）。
 * @param {Record<string, (args: object, env: { signal?: AbortSignal }) => Promise<unknown>>} [deps.nativeTools]
 *   本地编排工具表（工具名 → runner，如 sodp_triage_alarm 等 7 个 lib/tools/* 编排器）。
 *   与 MCP 适配器同款「先查本地再转发」：命中即本地执行（不进网关），未命中才转发远端。
 */
export function createSodpConsoleMethods({ resolveState, client, historyStore, nativeTools } = {}) {
  if (typeof resolveState !== 'function') {
    throw new Error('createSodpConsoleMethods requires a resolveState() dependency')
  }
  let fallbackStore
  const resolveStore = () => {
    if (historyStore) return historyStore
    if (!fallbackStore) fallbackStore = createHistoryStore()
    return fallbackStore
  }

  return {
    /** 保留既有语义：探测 /v1/agent/tools（hostOverride 归一化后优先于凭据域名）。 */
    async testConnection(hostOverride, signal) {
      const state = await resolveState()
      const domain = typeof hostOverride === 'string' && hostOverride.trim()
        ? String(hostOverride).trim().replace(/\/+$/, '')
        : state.domain
      return probeConnection({
        domain,
        apiKey: state.apiKey ?? '',
        writeMode: state.writeMode,
        toolDomains: state.toolDomains,
        signal,
      })
    },

    /** 连接健康 + 当前策略（JSON 安全对象，供控制台徽标；不含任何明文凭据）。 */
    async health(signal) {
      const state = await resolveState()
      const probe = await probeConnection({
        domain: state.domain,
        apiKey: state.apiKey ?? '',
        writeMode: state.writeMode,
        toolDomains: state.toolDomains,
        signal,
      })
      return {
        ...probe,
        writeMode: normalizeWriteMode(state.writeMode),
        toolDomains: normalizeDomains(state.toolDomains),
        domainConfigured: Boolean(state.domain),
        apiKeyConfigured: Boolean(state.apiKey),
      }
    },

    /**
     * 经网关执行 sodp_* 工具：先白名单 + write-policy 门禁（被拒绝不发网关请求），
     * 再查本地编排工具表（nativeTools，命中即本地执行，网关无这些工具），未命中才
     * SodpClient.executeTool（20s 超时与调用方 signal 合并），结果裁剪到 ~200KB。
     */
    async execTool(toolName, toolArgs, signal) {
      const state = await resolveState()
      // 本地编排工具（sodp_triage_alarm 等）：插件进程内执行，远端网关不存在这些工具名，
      // 转发只会得到 HTTP 500 Unknown tool。它们不属于远端目录，toolDomains 域裁剪对其
      // 不适用（agent 工具注册本就不按域过滤）；writeMode 写门禁仍生效。
      const nativeRun = typeof nativeTools?.[toolName] === 'function' ? nativeTools[toolName] : null
      const verdict = assertToolAllowed(toolName, {
        writeMode: state.writeMode,
        domains: nativeRun ? ['full'] : state.toolDomains,
      })
      if (!verdict.allowed) {
        return { ok: false, error: 'POLICY_REJECTED', errorHint: verdict.reason }
      }
      const args = coerceObjectArg(toolArgs)
      if (args === undefined) {
        return { ok: false, error: 'INVALID_ARGS', errorHint: 'toolArgs 必须是 JSON 对象（或可解析为对象的 JSON 字符串）' }
      }
      const signals = []
      if (signal !== undefined) signals.push(signal)
      if (nativeRun) {
        signals.push(AbortSignal.timeout(NATIVE_EXEC_TIMEOUT_MS))
        try {
          const data = await nativeRun(args, { signal: signals.length > 1 ? AbortSignal.any(signals) : signals[0] })
          return { ok: true, data: clampExecResult(data) }
        } catch (error) {
          return { ok: false, ...normalizeExecError(error, { budgetMs: NATIVE_EXEC_TIMEOUT_MS }) }
        }
      }
      if (!client || typeof client.executeTool !== 'function') {
        return { ok: false, error: 'EXEC_FAILED', errorHint: 'SodpClient 未注入：execTool 不可用' }
      }
      signals.push(AbortSignal.timeout(EXEC_TIMEOUT_MS))
      try {
        const data = await client.executeTool(toolName, args, { signal: AbortSignal.any(signals) })
        return { ok: true, data: clampExecResult(data) }
      } catch (error) {
        const normalized = normalizeExecError(error)
        // 远端网关 "Unknown tool"：说明该名本应命中本地编排表却未命中——典型场景是 host 侧
        // 插件进程仍运行旧版本模块（Node ESM 按 URL 缓存，disable→enable 不刷新 lib/）。
        // 附升级提示，让控制台能区分「平台工具真不存在」与「本地编排表版本滞后」。
        if (/Unknown tool/i.test(normalized.errorHint)) {
          normalized.errorHint = `${normalized.errorHint}（远端网关无此工具名：应为本地编排工具，host 侧插件可能仍是旧版本，需整体重启 Harness 刷新模块缓存）`
        }
        return { ok: false, ...normalized }
      }
    },

    /** 归档一条研判记录到本地历史（卡 U1.2），返回写入的完整记录。 */
    async historyAppend(record, signal) {
      void signal
      try {
        const input = coerceObjectArg(record)
        if (input === undefined) {
          return { ok: false, error: 'INVALID_ARGS', errorHint: 'record 必须是 JSON 对象（或可解析为对象的 JSON 字符串）' }
        }
        return { ok: true, data: resolveStore().append(input) }
      } catch (error) {
        return { ok: false, error: 'STORE_FAILED', errorHint: error instanceof Error ? error.message : String(error) }
      }
    },

    /** 查询本地研判历史（读取即 prune），按 ts 倒序 + 过滤 + limit。 */
    async historyList(filters, signal) {
      void signal
      try {
        const input = coerceObjectArg(filters)
        if (input === undefined) {
          return { ok: false, error: 'INVALID_ARGS', errorHint: 'filters 必须是 JSON 对象（或可解析为对象的 JSON 字符串）' }
        }
        return { ok: true, data: resolveStore().list(input) }
      } catch (error) {
        return { ok: false, error: 'STORE_FAILED', errorHint: error instanceof Error ? error.message : String(error) }
      }
    },
    /** 按 id 局部更新一条历史记录（卡 U3.4：对话溯源回写 sessionId），返回更新后的记录。 */
    async historyUpdate(id, patch, signal) {
      void signal
      try {
        if (typeof id !== 'string' || !id) {
          return { ok: false, error: 'INVALID_ARGS', errorHint: 'id 必须是非空字符串' }
        }
        const patchObj = coerceObjectArg(patch)
        if (patchObj === undefined) {
          return { ok: false, error: 'INVALID_ARGS', errorHint: 'patch 必须是 JSON 对象（或可解析为对象的 JSON 字符串）' }
        }
        const updated = resolveStore().update(id, patchObj)
        if (updated === null) return { ok: false, error: 'NOT_FOUND', errorHint: `未找到 id=${id} 的历史记录（可能已过 7 天被清理）` }
        return { ok: true, data: updated }
      } catch (error) {
        return { ok: false, error: 'STORE_FAILED', errorHint: error instanceof Error ? error.message : String(error) }
      }
    },
  }
}

/** 从 DSH 安装目录动态加载 dsh-typert-protocol；失败返回 undefined 并 warn（降级跳过）。 */

export async function tryRegisterRemoteService(ctx, { resolveState, client, historyStore, nativeTools, warn = () => {} } = {}) {
  const skip = (reason, message) => {
    warn(message ?? `remote-service: sodp Remote 命名空间跳过注册（${reason}）`)
    return { registered: false, reason }
  }
  if (!ctx || typeof ctx.plugin !== 'function') {
    return skip('no-ctx-plugin', 'remote-service: cordis ctx.plugin 不可用，跳过 sodp Remote 注册')
  }
  if (typeof resolveState !== 'function') {
    return skip('no-resolve-state', 'remote-service: 缺少 resolveState 依赖，跳过 sodp Remote 注册')
  }

  const methods = createSodpConsoleMethods({ resolveState, client, historyStore, nativeTools })
  const REMOTE_NAMES = ['testConnection', 'health', 'execTool', 'historyAppend', 'historyList', 'historyUpdate']

  // 零依赖 SRC 注册：不 import typert-protocol。网关发现最小契约：
  //   - 服务实例带 typertRemote = { service, serviceKey, namespace }（readBinding 校验）
  //   - 类原型带 versioned 方法描述符 { version: 1, methods: [{ method, invocation }] }
  class SodpRemoteService {
    constructor(innerCtx) {
      this.ctx = innerCtx
      this.name = 'sodp'
      this.typertRemote = Object.freeze({ service: this, serviceKey: this.name, namespace: this.name })
      this.ctx.reflect.provide(this.name, this)
    }
    async testConnection(hostOverride, signal) { return methods.testConnection(hostOverride, signal) }
    async health(signal) { return methods.health(signal) }
    async execTool(toolName, toolArgs, signal) { return methods.execTool(toolName, toolArgs, signal) }
    async historyAppend(record, signal) { return methods.historyAppend(record, signal) }
    async historyList(filters, signal) { return methods.historyList(filters, signal) }
    async historyUpdate(id, patch, signal) { return methods.historyUpdate(id, patch, signal) }
  }
  Object.defineProperty(SodpRemoteService.prototype, REMOTE_DESCRIPTOR_KEY, {
    configurable: true,
    value: Object.freeze({
      version: 1,
      methods: Object.freeze(REMOTE_NAMES.map((method) => Object.freeze({ method, invocation: Object.freeze({ kind: 'direct' }) }))),
    }),
  })

  try {
    ctx.plugin(SodpRemoteService)
    return { registered: true }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    return skip('plugin-register-failed', `remote-service: Remote Service 注册失败，跳过（${message}）`)
  }
}
