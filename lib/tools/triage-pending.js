// lib/tools/triage-pending.js — sodp_triage_pending_alarms 待处置告警批量研判。
//
// 一次调用替代「拉告警列表 + 逐个看详情 + 逐个查情报」的 5~10 轮串行：
// 1. 按条件拉未处置告警（disposition_status=pending，时间窗默认今日，可自定义）；
// 2. 按 threat_level / alarm_count 聚合去重（同源同目的同威胁合并）；
// 3. 对公网攻击源 IP 并发情报富化（内网 IP 跳过）；
// 4. 输出「优先研判清单」：高危在前，每条含告警上下文 + 命中情报 + 建议下钻动作。
//
// 语义：
// - 告警搜索失败（核心子查询）→ 工具 isError；
// - 单个 IP 情报失败 → partial_errors 继续（Partial Success）；
// - 输出经 enforceBudget 24KB 预算脱水。

import { mapPool } from '../sodp-client.js'
import { enforceBudget, truncateField, decodePayload } from '../redact-and-trim.js'
import { isPublicIp } from '../ioc-extractor.js'

const DEFAULT_LIMIT = 10
const MAX_LIMIT = 30
const CONCURRENCY = 4
const IOC_TOP = 8

const LEVEL_WEIGHT = { 1: 3, 2: 2, 3: 1, 4: 0 }
const LEVEL_NAMES = { 1: '严重', 2: '高危', 3: '中危', 4: '低危' }

function partialError(stage, error) {
  return { stage, error: error instanceof Error ? error.message : String(error) }
}

function unwrap(result) {
  if (result && typeof result === 'object' && !Array.isArray(result)) {
    return result.data ?? result.result ?? result
  }
  return result
}

function unwrapList(result) {
  const body = unwrap(result)
  if (Array.isArray(body)) return body
  if (body && typeof body === 'object') {
    if (Array.isArray(body.items)) return body.items
    if (Array.isArray(body.data)) return body.data
    if (Array.isArray(body.list)) return body.list
  }
  return []
}

function clampInt(value, min, max, fallback) {
  const numeric = Number(value)
  if (!Number.isFinite(numeric)) return fallback
  return Math.min(max, Math.max(min, Math.round(numeric)))
}

function normalizeLevel(level) {
  const numeric = Number(level)
  if (Number.isInteger(numeric) && LEVEL_WEIGHT[numeric] !== undefined) {
    return { level: numeric, name: LEVEL_NAMES[numeric], weight: LEVEL_WEIGHT[numeric] }
  }
  return { level: undefined, name: String(level ?? '未知'), weight: 0 }
}

function summarizeIntelligence(result) {
  const body = unwrap(result)
  if (!body || typeof body !== 'object') return undefined
  const found = body.found ?? body.hit ?? body.matched
  return {
    found: found === true || found === 1,
    threat_name: body.threat_name ?? body.threat?.name,
    severity: body.severity ?? body.level ?? body.risk,
    source: body.source ?? body.source_name,
    confidence: body.confidence,
  }
}

/** 当日（本地时区）00:00 起，返回 ISO UTC 毫秒格式（平台契约）。 */
function startOfToday() {
  const now = new Date()
  const localMidnight = new Date(now.getFullYear(), now.getMonth(), now.getDate())
  return localMidnight.toISOString()
}

/** 聚合去重键：攻击源 + 目的 + 威胁名。同键合并计数取最新。 */
function groupKey(alarm) {
  return `${alarm?.src_ip ?? ''}|${alarm?.dst_ip ?? ''}|${alarm?.threat_name ?? alarm?.alarm_name ?? ''}`
}

/**
 * 执行待处置告警批量研判。
 * @param {object} args
 *   - disposition_status?: 'pending'|'processing'|...（默认 'pending'）
 *   - start_time?: ISO（默认今日 00:00 本地时区）
 *   - days?: number（向后覆盖天数，与 start_time 二选一，默认 1=今日）
 *   - limit?: number（返回条数，默认 10 ≤30）
 *   - enrich_iocs?: boolean（默认 true）
 *   - threat_levels?: number[]（只看指定等级，如 [1,2]）
 *   - include_llm_verdict?: boolean（默认 true，附 LLM 定性结论）
 * @param {{ client: { executeTool(name,args,opts) }, signal?: AbortSignal, llmVerdict?: Function }} env
 */
export async function runTriagePendingAlarms(args, env) {
  const disposition = ['pending', 'processing', 'ignored', 'resolved'].includes(String(args.disposition_status))
    ? String(args.disposition_status)
    : 'pending'
  const limit = clampInt(args.limit, 1, MAX_LIMIT, DEFAULT_LIMIT)
  const enrichIocs = args.enrich_iocs !== false

  // 时间窗：显式 start_time 优先，否则 days 天前（默认今日）
  let startTime = typeof args.start_time === 'string' && args.start_time.trim() ? args.start_time.trim() : undefined
  if (startTime === undefined) {
    const days = clampInt(args.days, 1, 30, 1)
    if (days === 1) {
      startTime = startOfToday()
    } else {
      startTime = new Date(Date.now() - (days - 1) * 24 * 3600 * 1000).toISOString()
      // 对齐到当天 00:00
      const d = new Date(startTime)
      startTime = new Date(d.getFullYear(), d.getMonth(), d.getDate()).toISOString()
    }
  }
  const endTime = new Date().toISOString()

  const levelsFilter = Array.isArray(args.threat_levels)
    ? args.threat_levels.map((l) => String(l)).filter((l) => ['1', '2', '3', '4'].includes(l))
    : undefined

  const { client, signal } = env
  const opts = signal ? { signal } : {}
  const partialErrors = []

  // ---- Stage 1：拉未处置告警（核心；失败 → isError）----
  const searchArgs = {
    disposition_status: disposition,
    start_time: startTime,
    end_time: endTime,
    page: 1,
    page_size: Math.min(MAX_LIMIT * 2, 50), // 拉宽一页，聚合去重后再截断
    sort_by: 'alarm_time',
    sort_order: 'desc',
    filter_classtype: 1,
  }
  if (levelsFilter !== undefined && levelsFilter.length > 0) searchArgs.threat_levels = levelsFilter

  const alarms = unwrapList(await client.executeTool('sodp_alarm_search', searchArgs, opts))

  // ---- Stage 2：聚合去重 + 排序（高危 > 告警数 > 时间新）----
  const groups = new Map()
  for (const alarm of alarms) {
    if (!alarm || typeof alarm !== 'object') continue
    const key = groupKey(alarm)
    const existing = groups.get(key)
    if (existing === undefined) {
      groups.set(key, {
        alarm,
        merged_count: Number(alarm.alarm_count ?? alarm.event_count ?? 1) || 1,
        group_size: 1,
        alarm_ids: [alarm.alarm_id ?? alarm.id],
      })
    } else {
      existing.merged_count += Number(alarm.alarm_count ?? alarm.event_count ?? 1) || 1
      existing.group_size += 1
      if (alarm.alarm_id !== undefined) existing.alarm_ids.push(alarm.alarm_id)
      const newer = String(alarm.alarm_time ?? '') > String(existing.alarm.alarm_time ?? '')
      if (newer) existing.alarm = alarm
    }
  }

  const ranked = [...groups.values()]
    .map((group) => {
      const level = normalizeLevel(group.alarm.threat_level ?? group.alarm.level)
      return { ...group, level }
    })
    .sort((a, b) =>
      (b.level.weight - a.level.weight)
      || (b.merged_count - a.merged_count)
      || String(b.alarm.alarm_time ?? '').localeCompare(String(a.alarm.alarm_time ?? '')))
    .slice(0, limit)

  // ---- Stage 3：公网攻击源情报富化（并发 4，Top8）----
  const seen = new Set()
  const publicIps = []
  for (const group of ranked) {
    const ip = group.alarm.src_ip
    if (typeof ip !== 'string' || !isPublicIp(ip) || seen.has(ip)) continue
    seen.add(ip)
    publicIps.push(ip)
    if (publicIps.length >= IOC_TOP) break
  }

  let iocIntelligence = undefined
  if (enrichIocs && publicIps.length > 0) {
    const results = await mapPool(publicIps, CONCURRENCY, async (ip) => {
      const intelligence = await client.executeTool('sodp_intelligence_query', { ioc: ip, ioc_type: 'ip' }, opts)
      return { ip, intelligence: summarizeIntelligence(intelligence) }
    })
    iocIntelligence = results
      .map((entry, index) => (entry.ok
        ? entry.value
        : (partialErrors.push(partialError(`intelligence:${publicIps[index]}`, new Error(entry.error))), null)))
      .filter(Boolean)
  }

  // ---- Stage 4：组装优先研判清单 ----
  const intelByIp = new Map((iocIntelligence ?? []).map((item) => [item.ip, item]))
  const items = ranked.map((group) => {
    const a = group.alarm
    const intel = a.src_ip !== undefined ? intelByIp.get(a.src_ip) : undefined
    return {
      alarm_id: a.alarm_id ?? a.id,
      alarm_name: a.alarm_name ?? a.threat_name,
      threat_level: group.level.name,
      alarm_time: a.alarm_time,
      merged_alarm_count: group.merged_count,
      src_ip: a.src_ip,
      dst_ip: a.dst_ip,
      attack_outcome: a.attack_outcome,
      disposition_status: a.disposition_status,
      device_name: a.device_name,
      customer_name: a.customer_name,
      payload: a.payload ? truncateField(decodePayload(a.payload), 800) : undefined,
      src_ip_intelligence: intel,
      next_action: `下钻：sodp_triage_alarm(alarm_id="${a.alarm_id ?? a.id}")`,
    }
  })

  const maliciousIps = (iocIntelligence ?? []).filter((item) => item.intelligence?.found
    && ['critical', 'high', 'malicious', '严重', '高危'].some((w) => String(item.intelligence.severity ?? '').toLowerCase().includes(w)
      || String(item.intelligence.threat_name ?? '').toLowerCase().includes(w)))

  const querySummary = {
    disposition_status: disposition,
    start_time: startTime,
    end_time: endTime,
    fetched: alarms.length,
    after_grouping: groups.size,
    returned: items.length,
    enriched_public_ips: publicIps.length,
  }

  // ---- Stage 5：LLM 定性（env.llmVerdict 可选注入；skipped 记 llm_skipped_reason、失败记 partial_errors）----
  let conclusion
  let llmSkippedReason
  if (args.include_llm_verdict === false) llmSkippedReason = '已通过 include_llm_verdict=false 关闭'
  else if (typeof env.llmVerdict !== 'function') llmSkippedReason = 'llmVerdict 未注入：host 侧插件模块仍是旧版本（Node ESM 按 URL 缓存，disable→enable 不刷新 lib/，需整体重启 Harness）'
  else {
    const res = await env.llmVerdict({
      kind: '待处置告警批量研判',
      evidence: {
        query_summary: querySummary,
        priority_triage_list: items,
        malicious_src_ips: maliciousIps.length ? maliciousIps : undefined,
      },
      signal,
    }).catch((error) => ({ ok: false, error: error instanceof Error ? error.message : String(error) }))
    if (res?.ok) conclusion = res.conclusion
    else if (res?.skipped === true) llmSkippedReason = res.reason
    else if (res) partialErrors.push(partialError('llm_verdict', res.error))
    else llmSkippedReason = 'llmVerdict 返回空结果'
  }

  const output = {
    query_summary: querySummary,
    priority_triage_list: items,
    malicious_src_ips: maliciousIps.length ? maliciousIps : undefined,
    conclusion,
    llm_skipped_reason: llmSkippedReason,
    partial_errors: partialErrors.length ? partialErrors : undefined,
    hint: '高危项按 threat_level+聚合数排序；逐条深钻用 sodp_triage_alarm；写处置需在配置面板开启 writeMode=confirm。',
  }

  return enforceBudget(output, { totalMaxKb: 24 })
}
