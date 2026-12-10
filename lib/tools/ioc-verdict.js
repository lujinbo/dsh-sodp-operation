// lib/tools/ioc-verdict.js — sodp_ioc_verdict 单 IOC 情报速查 + LLM 定性编排工具。
//
// 证据双来源：
// - 调用方已查（控制台「IOC 威胁情报 & 外部 IP 画像」卡）：intelligence / ip_profile
//   入参直接作证据，零平台重复查询；
// - 未提供（agent 直调）：插件进程内经 client.executeTool 自查
//   sodp_intelligence_query（IP 类型并发 sodp_ip_profile）。
// 证据就绪后统一走 env.llmVerdict 定性（Harness 部署默认模型）。
//
// 语义（与 triage-alarm / investigate / batch-ioc 同口径）：
// - ioc 无法判型（unknown）→ 工具 isError；internal_ip 不查外部情报（直接给 note）；
// - 情报/画像子查询失败 → partial_errors 继续（Partial Success）；
// - include_llm_verdict=false / llmVerdict 未注入 / 路由不可用 → llm_skipped_reason（非失败）；
// - 输出 conclusion.{verdict,verdict_label,summary,advice} 与 U23_VERDICT_LABELS 同表。

import { enforceBudget } from '../redact-and-trim.js'
import { classifyIoc } from '../ioc-extractor.js'
import { OSINT_TOOL_SCHEMA, osintExecute } from '../web-osint.js'

const IOC_TYPES_FOR_INTELLIGENCE = new Set(['ip', 'domain', 'url', 'md5', 'sha1', 'sha256'])

function partialError(stage, error) {
  return { stage, error: error instanceof Error ? error.message : String(error) }
}

function unwrap(result) {
  if (result && typeof result === 'object' && !Array.isArray(result)) {
    return result.data ?? result.result ?? result
  }
  return result
}

/**
 * 情报证据归一化：同时兼容远端网关裸形态 {status,message,data}（控制台直查回传）、
 * 编排工具已脱水形态 {found,threat_name,...}（agent 自查路径再走一遍也无损）。
 * status 200=命中情报库 / 1002=无该 IOC 记录（中性非错误）。
 */
function normalizeIntel(raw) {
  if (raw === undefined || raw === null) return undefined
  const body = unwrap(raw)
  if (!body || typeof body !== 'object') {
    return { note: typeof raw === 'string' ? raw.slice(0, 200) : '情报返回非对象' }
  }
  const gateway = raw && typeof raw === 'object' && !Array.isArray(raw) && raw.status !== undefined
  const data = gateway ? unwrap(raw.data) : body
  const status = gateway ? Number(raw.status) : undefined
  const inner = data && typeof data === 'object' && !Array.isArray(data) ? data : {}
  const found = inner.found ?? inner.hit ?? inner.matched
    ?? (status === 200 ? true : status === 1002 ? false : undefined)
  const out = {
    status,
    hit: found === true || found === 1 ? true : found === false || found === 0 ? false : undefined,
    threat_name: inner.threat_name ?? inner.threat?.name,
    severity: inner.severity ?? inner.level ?? inner.risk,
    family: inner.family,
    source: inner.source ?? inner.source_name,
    tags: inner.tags,
    confidence: inner.confidence,
  }
  if (typeof inner.description === 'string') out.description = inner.description.slice(0, 300)
  if (status !== undefined && status !== 200 && status !== 1002) {
    out.service_error = `情报服务异常（status=${status}）${typeof raw.message === 'string' ? `：${raw.message}` : ''}`
  }
  if (raw.query_failed === true) out.query_failed = String(raw.error ?? '查询失败').slice(0, 200)
  return out
}

function normalizeProfile(raw) {
  if (raw === undefined || raw === null) return undefined
  const body = unwrap(raw)
  if (!body || typeof body !== 'object') {
    return { note: typeof raw === 'string' ? raw.slice(0, 200) : '画像返回非对象' }
  }
  const summary = body.summary && typeof body.summary === 'object' ? body.summary : body
  const out = {
    ip: body.ip,
    ip_type: body.ip_type,
    window: body.window,
    attack_count: summary.attack_count ?? summary.attacks ?? summary.alarm_count,
    first_seen: summary.first_seen ?? summary.first_attack_time,
    last_seen: summary.last_seen ?? summary.last_attack_time,
    active_days: summary.active_days,
    countries: summary.countries ?? summary.country,
    ports: Array.isArray(summary.ports) ? summary.ports.slice(0, 5) : summary.ports,
    threat_tags: summary.threat_tags ?? summary.tags,
  }
  const degraded = body.data_quality?.degraded_sources
  if (degraded !== undefined && degraded !== null && !(Array.isArray(degraded) && degraded.length === 0)) {
    out.degraded_sources = degraded
  }
  if (raw.query_failed === true) out.query_failed = String(raw.error ?? '查询失败').slice(0, 200)
  return out
}

/**
 * 执行单 IOC 定性速查。
 * @param {object} args { ioc, ioc_type?, intelligence?, ip_profile?, include_llm_verdict=true }
 * @param {{ client?: { executeTool(name,args,opts) }, signal?: AbortSignal, llmVerdict?: Function }} env
 */
export async function runIocVerdict(args, env) {
  const ioc = String(args?.ioc ?? '').trim()
  if (!ioc) throw new Error('sodp_ioc_verdict 失败：ioc 不能为空')

  const classified = classifyIoc(ioc)
  const explicitType = typeof args.ioc_type === 'string' && args.ioc_type.trim()
    ? args.ioc_type.trim().toLowerCase()
    : undefined
  const iocType = explicitType ?? (classified.type !== 'unknown' ? classified.type : undefined)
  if (iocType === undefined) {
    throw new Error(`sodp_ioc_verdict 失败：无法判型（${ioc}），支持 IP / 域名 / URL / MD5 / SHA1 / SHA256`)
  }

  const partialErrors = []

  // 内网地址：无外部情报可查，直接出结论说明（不走 LLM，语义与批量核查 internal_skipped 桶一致）。
  if (classified.type === 'internal_ip' || iocType === 'internal_ip') {
    return enforceBudget({
      ioc,
      ioc_type: 'internal_ip',
      note: '内网地址，外部威胁情报与 IP 画像不适用，跳过',
      llm_skipped_reason: '内网地址无外部情报证据，LLM 定性跳过',
    }, { totalMaxKb: 24 })
  }

  // ---- 证据就绪：调用方已传 → 直接用；缺 → client 自查（情报 + IP 类型画像并发）----
  const { client, signal } = env
  const opts = signal ? { signal } : {}
  let intelRaw = args.intelligence
  let profileRaw = args.ip_profile
  const queryable = IOC_TYPES_FOR_INTELLIGENCE.has(iocType)
  const needIntel = intelRaw === undefined && queryable
  const needProfile = iocType === 'ip' && profileRaw === undefined
  if ((needIntel || needProfile) && typeof client?.executeTool === 'function') {
    const [intel, profile] = await Promise.allSettled([
      needIntel ? client.executeTool('sodp_intelligence_query', { ioc, ioc_type: iocType }, opts) : Promise.resolve(undefined),
      needProfile ? client.executeTool('sodp_ip_profile', { ip: ioc }, opts) : Promise.resolve(undefined),
    ])
    if (intel.status === 'fulfilled') intelRaw = intel.value
    else if (needIntel) partialErrors.push(partialError(`intelligence:${ioc}`, intel.reason))
    if (profile.status === 'fulfilled') profileRaw = profile.value
    else if (needProfile) partialErrors.push(partialError(`ip_profile:${ioc}`, profile.reason))
  } else {
    if (needIntel) partialErrors.push(partialError('intelligence', new Error('未提供情报证据且 client 不可自查')))
    if (needProfile) partialErrors.push(partialError('ip_profile', new Error('未提供画像证据且 client 不可自查')))
  }

  const intelligence = normalizeIntel(intelRaw)
  const ipProfile = normalizeProfile(profileRaw)

  // ---- LLM 定性（skipped 静默、失败记 partial_errors；控制台无 verdict 时仅展示原始证据）----
  // web_search=true → agentic 模式：osint_lookup 工具声明给模型，模型可联网查
  // 公开 OSINT（ThreatFox/URLhaus/ipinfo/BGPView/DNS/crt.sh/MalwareBazaar/hashlookup）
  // 补充证据后定性；调用日志进 conclusion.searches / 顶层 web_searches。
  let conclusion
  let llmSkippedReason
  const webSearch = args.web_search === true
  if (args.include_llm_verdict === false) llmSkippedReason = '已通过 include_llm_verdict=false 关闭'
  else if (typeof env.llmVerdict !== 'function') llmSkippedReason = 'llmVerdict 未注入：host 侧插件模块仍是旧版本（Node ESM 按 URL 缓存，disable→enable 不刷新 lib/，需整体重启 Harness）'
  else {
    const res = await env.llmVerdict({
      kind: 'IOC 威胁情报与外部 IP 画像研判',
      evidence: {
        ioc,
        ioc_type: iocType,
        intelligence,
        ip_profile: ipProfile,
        semantics: 'intelligence.status 200=命中情报库/1002=无该IOC记录；hit=true 或 threat_name 非空为有效命中'
          + (webSearch ? '；可调用 osint_lookup 联网补充公开 OSINT 证据' : ''),
      },
      signal,
      ...(webSearch ? { tools: { schemas: [OSINT_TOOL_SCHEMA], execute: osintExecute } } : {}),
    }).catch((error) => ({ ok: false, error: error instanceof Error ? error.message : String(error) }))
    if (res?.ok) conclusion = res.conclusion
    else if (res?.skipped === true) llmSkippedReason = res.reason
    else if (res) partialErrors.push(partialError('llm_verdict', res.error))
    else llmSkippedReason = 'llmVerdict 返回空结果'
  }

  const webSearches = conclusion?.searches
  return enforceBudget({
    ioc,
    ioc_type: iocType,
    intelligence,
    ip_profile: ipProfile,
    conclusion,
    web_searches: Array.isArray(webSearches) && webSearches.length ? webSearches : undefined,
    llm_skipped_reason: llmSkippedReason,
    partial_errors: partialErrors.length ? partialErrors : undefined,
    hint: '批量 ≥2 个 IOC 用 sodp_batch_ioc_check；关联告警深挖用 sodp_triage_alarm；联网 OSINT 补查用 web_search=true。',
  }, { totalMaxKb: 24 })
}
