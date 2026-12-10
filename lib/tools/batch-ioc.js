// lib/tools/batch-ioc.js — sodp_batch_ioc_check 批量 IOC 核查工具。
//
// 一次调用核查 ≤30 个 IOC：判型去重 → 私网标 internal_skipped 跳过 →
// 并发 4 查威胁情报（+可选 IP 画像）→ 可选 FQL 拼接查近 7 天平台命中。
// 输出分桶：malicious_hits / suspicious_hits / clean_or_unknown / internal_skipped；
// 并经 LLM 对整体分桶出定性结论（conclusion 字段）。
//
// 语义（LOOP_ENGINEERING 卡 2.4）：
// - IOC 类型：ip / domain / url / md5 / sha1 / sha256（ioc-extractor 共用判型）；
// - 单个 IOC 查询失败 → 该 IOC 进 partial_errors 桶继续（Partial Success）；
// - check_recent_hits=true 时用 sodp_fql_query 查 alarm 数据源近 7 天命中；
// - include_llm_verdict=false / llmVerdict 未注入 → llm_skipped_reason（非失败）。

import { mapPool } from '../sodp-client.js'
import { enforceBudget } from '../redact-and-trim.js'
import { classifyIoc } from '../ioc-extractor.js'

const MAX_IOCS = 30
const CONCURRENCY = 4

const IOC_TYPE_FOR_INTELLIGENCE = {
  ip: 'ip',
  domain: 'domain',
  url: 'url',
  md5: 'md5',
  sha1: 'sha1',
  sha256: 'sha256',
}

function partialError(stage, error) {
  return { stage, error: error instanceof Error ? error.message : String(error) }
}

function unwrap(result) {
  if (result && typeof result === 'object' && !Array.isArray(result)) {
    return result.data ?? result.result ?? result
  }
  return result
}

/** 判定情报结果的风险桶与置信摘要。 */
function classifyIntelligenceResult(body) {
  const data = unwrap(body)
  if (!data || typeof data !== 'object') return { bucket: 'clean_or_unknown' }
  const found = data.found ?? data.hit ?? data.matched
  if (found !== true && found !== 1) return { bucket: 'clean_or_unknown' }

  const severityRaw = String(data.severity ?? data.level ?? data.risk ?? '').toLowerCase()
  const name = String(data.threat_name ?? data.threat?.name ?? data.family ?? '').toLowerCase()
  const isMalicious = ['critical', 'high', 'malicious', '严重', '高危'].some((w) => severityRaw.includes(w) || name.includes(w))
  return {
    bucket: isMalicious ? 'malicious_hits' : 'suspicious_hits',
    threat_name: data.threat_name ?? data.threat?.name,
    severity: data.severity ?? data.level ?? data.risk,
    family: data.family,
    source: data.source ?? data.source_name,
    confidence: data.confidence,
    tags: data.tags,
    description: typeof data.description === 'string' ? data.description.slice(0, 300) : undefined,
  }
}

function summarizeIpProfile(body) {
  const data = unwrap(body)
  if (!data || typeof data !== 'object') return undefined
  return {
    attack_count: data.attack_count ?? data.attacks,
    first_seen: data.first_seen ?? data.first_attack_time,
    last_seen: data.last_seen ?? data.last_attack_time,
    ports: Array.isArray(data.ports) ? data.ports.slice(0, 5) : data.ports,
    threat_tags: data.threat_tags ?? data.tags,
  }
}

/** FQL 查近 7 天告警命中（check_recent_hits=true）。 */
async function queryRecentHits(client, iocValues, signal) {
  const opts = signal ? { signal } : {}
  const start = new Date(Date.now() - 7 * 24 * 3600 * 1000)
  const startTime = start.toISOString()
  const filter = iocValues
    .slice(0, MAX_IOCS)
    .map((value) => `src_ip = "${value}"`)
    .join(' OR ')
  try {
    const body = await client.executeTool('sodp_fql_query', {
      datasource: 'alarm',
      query: '',
      filter: filter || 'src_ip = ""',
      start_time: startTime,
      page: 1,
      page_size: 10,
    }, opts)
    const items = Array.isArray(body) ? body : body?.items ?? []
    const hitIps = new Set(items.flatMap((item) => [item?.src_ip, item?.dst_ip]).filter(Boolean))
    return { hitIps, error: undefined }
  } catch (error) {
    return { hitIps: new Set(), error: partialError('recent_hits', error) }
  }
}

/**
 * 执行批量 IOC 核查。
 * @param {object} args { iocs: string[] (≤30), include_ip_profile=true, check_recent_hits=false, include_llm_verdict=true }
 * @param {{ client: { executeTool(name,args,opts) }, signal?: AbortSignal, llmVerdict?: Function }} env
 */
export async function runBatchIocCheck(args, env) {
  // 兼容双重编码：部分路由会把数组参数序列化成 JSON 字符串（已知 GLM 路由问题）。
  let iocsInput = args.iocs
  if (typeof iocsInput === 'string' && iocsInput.trim().startsWith('[')) {
    try { iocsInput = JSON.parse(iocsInput) } catch { /* keep raw string, will fail classify */ }
  } else if (typeof iocsInput === 'string' && iocsInput.trim() !== '') {
    // 逗号/空白分隔的宽容输入
    iocsInput = iocsInput.split(/[,\s]+/).filter(Boolean)
  }
  const rawIocs = Array.isArray(iocsInput) ? iocsInput.map((v) => String(v ?? '').trim()).filter(Boolean) : []
  if (rawIocs.length === 0) {
    throw new Error('sodp_batch_ioc_check 失败：iocs 数组不能为空')
  }
  if (rawIocs.length > MAX_IOCS) {
    throw new Error(`sodp_batch_ioc_check 失败：iocs 最多 ${MAX_IOCS} 个（收到 ${rawIocs.length} 个）`)
  }
  const includeIpProfile = args.include_ip_profile !== false
  const checkRecentHits = args.check_recent_hits === true

  const { client, signal } = env
  const opts = signal ? { signal } : {}

  // ---- 判型 + 去重 ----
  const seen = new Set()
  const classified = []
  for (const value of rawIocs) {
    const { value: normalized, type } = classifyIoc(value)
    const key = `${type}:${String(normalized).toLowerCase()}`
    if (seen.has(key)) continue
    seen.add(key)
    classified.push({ value: normalized, type, original: value })
  }

  // ---- 分流：私网跳过；unknown 拒查 ----
  const internalSkipped = classified
    .filter((item) => item.type === 'internal_ip')
    .map((item) => ({ ioc: item.value, type: 'internal_ip', note: '内网地址，跳过情报核查' }))

  const unknownSkipped = classified
    .filter((item) => item.type === 'unknown')
    .map((item) => ({ ioc: item.value, type: 'unknown', note: '无法判型（不是合法 IP/域名/URL/哈希），跳过' }))

  const checkable = classified.filter((item) => IOC_TYPE_FOR_INTELLIGENCE[item.type] !== undefined)

  const partialErrors = []

  // ---- 并发核查（情报 + 可选画像）----
  const enriched = checkable.length > 0
    ? (await mapPool(checkable, CONCURRENCY, async (item) => {
        const iocType = IOC_TYPE_FOR_INTELLIGENCE[item.type]
        const intelligencePromise = client.executeTool('sodp_intelligence_query', { ioc: item.value, ioc_type: iocType }, opts)
        const profilePromise = includeIpProfile && item.type === 'ip'
          ? client.executeTool('sodp_ip_profile', { ip: item.value }, opts)
          : Promise.resolve(undefined)
        const [intelligence, profile] = await Promise.allSettled([intelligencePromise, profilePromise])
        if (intelligence.status === 'rejected') {
          throw new Error(`intelligence:${intelligence.reason instanceof Error ? intelligence.reason.message : String(intelligence.reason)}`)
        }
        return {
          ioc: item.value,
          type: item.type,
          intelligence: classifyIntelligenceResult(intelligence.value),
          ip_profile: profile.status === 'fulfilled' ? summarizeIpProfile(profile.value) : undefined,
          profile_error: profile.status === 'rejected' ? partialError(`ip_profile:${item.value}`, profile.reason).error : undefined,
        }
      })).map((entry, index) => (entry.ok
        ? entry.value
        : (partialErrors.push(partialError(`ioc:${checkable[index].value}`, new Error(entry.error))), null)))
      .filter(Boolean)
    : []

  // ---- 可选近 7 天平台命中 ----
  let recentHits = undefined
  if (checkRecentHits && checkable.length > 0) {
    const { hitIps, error } = await queryRecentHits(client, checkable.map((item) => item.value), signal)
    if (error) partialErrors.push(error)
    if (hitIps.size > 0) {
      recentHits = {
        window: '最近 7 天',
        matched: enriched.filter((item) => hitIps.has(item.ioc)).map((item) => item.ioc),
        hint: '这些 IOC 在本平台近 7 天告警中出现过（FQL src_ip/dst_ip 匹配）',
      }
    } else {
      recentHits = { window: '最近 7 天', matched: [], hint: '这些 IOC 在本平台近 7 天告警中未出现' }
    }
  }

  // ---- 分桶 ----
  const maliciousHits = []
  const suspiciousHits = []
  const cleanOrUnknown = []
  for (const item of enriched) {
    const bucket = item.intelligence?.bucket ?? 'clean_or_unknown'
    const record = {
      ioc: item.ioc,
      type: item.type,
      threat_name: item.intelligence?.threat_name,
      severity: item.intelligence?.severity,
      family: item.intelligence?.family,
      source: item.intelligence?.source,
      confidence: item.intelligence?.confidence,
      ip_profile: item.ip_profile,
    }
    if (item.profile_error) record.ip_profile_error = item.profile_error
    if (bucket === 'malicious_hits') maliciousHits.push(record)
    else if (bucket === 'suspicious_hits') suspiciousHits.push(record)
    else {
      const { threat_name: _t, severity: _s, family: _f, source: _so, confidence: _c, ...slim } = record
      slim.note = '情报库未命中或无可信定性'
      cleanOrUnknown.push(slim)
    }
  }

  // ---- LLM 定性（对整体分桶出结论；skipped 静默、失败记 partial_errors）----
  let conclusion
  let llmSkippedReason
  if (args.include_llm_verdict === false) llmSkippedReason = '已通过 include_llm_verdict=false 关闭'
  else if (typeof env.llmVerdict !== 'function') llmSkippedReason = 'llmVerdict 未注入：host 侧插件模块仍是旧版本（Node ESM 按 URL 缓存，disable→enable 不刷新 lib/，需整体重启 Harness）'
  else {
    const res = await env.llmVerdict({
      kind: '批量 IOC 核查',
      evidence: {
        malicious_hits: maliciousHits,
        suspicious_hits: suspiciousHits,
        clean_or_unknown: cleanOrUnknown,
        internal_skipped: internalSkipped,
        recent_hits: recentHits,
      },
      signal,
    }).catch((error) => ({ ok: false, error: error instanceof Error ? error.message : String(error) }))
    if (res?.ok) conclusion = res.conclusion
    else if (res?.skipped === true) llmSkippedReason = res.reason
    else if (res) partialErrors.push(partialError('llm_verdict', res.error))
    else llmSkippedReason = 'llmVerdict 返回空结果'
  }

  const output = {
    malicious_hits: maliciousHits.length ? maliciousHits : undefined,
    suspicious_hits: suspiciousHits.length ? suspiciousHits : undefined,
    clean_or_unknown: cleanOrUnknown.length ? cleanOrUnknown : undefined,
    internal_skipped: internalSkipped.length ? internalSkipped : undefined,
    unknown_skipped: unknownSkipped.length ? unknownSkipped : undefined,
    recent_hits: recentHits,
    summary: {
      total_input: rawIocs.length,
      deduped: classified.length,
      checked: enriched.length,
      malicious: maliciousHits.length,
      suspicious: suspiciousHits.length,
      internal_skipped: internalSkipped.length,
    },
    conclusion,
    llm_skipped_reason: llmSkippedReason,
    partial_errors: partialErrors.length ? partialErrors : undefined,
    hint: '恶意/可疑命中建议进一步用 sodp_investigate_incident 或 sodp_triage_alarm 关联研判。',
  }

  return enforceBudget(output, { totalMaxKb: 24 })
}
