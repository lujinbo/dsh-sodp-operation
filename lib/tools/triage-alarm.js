// lib/tools/triage-alarm.js — sodp_triage_alarm 单告警溯源编排工具。
//
// 一次调用完成：告警详情 + 关联原始事件关系 + 平台已有 AI 分析报告 + 原始事件
// 样本（Top N，payload 1500 字截断）+ IDS 规则上下文（有 rule_id/sid 时）+ IOC 富化。
//
// 语义（LOOP_ENGINEERING 卡 2.3）：
// - alarm_detail 失败（404/500）→ 工具 isError；
// - relations / agent_report / raw_event / rules_history / 富化失败 → partial_errors 继续；
// - relations 为空时不报错、raw_events_sample 为空数组。

import { mapPool } from '../sodp-client.js'
import { enforceBudget, truncateField } from '../redact-and-trim.js'
import { isPublicIp } from '../ioc-extractor.js'

const RAW_FIELD_MAX = 1500
const RAW_EVENT_CONCURRENCY = 4
const IOC_TOP = 8
const IOC_CONCURRENCY = 4

function partialError(stage, error) {
  return { stage, error: error instanceof Error ? error.message : String(error) }
}

/** allSettled 单任务包装。 */
async function settle(task) {
  try {
    return { status: 'fulfilled', value: await task() }
  } catch (reason) {
    return { status: 'rejected', reason }
  }
}

function unwrap(result) {
  if (result && typeof result === 'object' && !Array.isArray(result)) {
    return result.data ?? result.result ?? result
  }
  return result
}

function unwrapList(result, listKey) {
  const body = unwrap(result)
  if (Array.isArray(body)) return body
  if (body && typeof body === 'object') {
    for (const key of ['items', 'list', listKey].filter(Boolean)) {
      if (Array.isArray(body[key])) return body[key]
    }
  }
  return []
}

function clampInt(value, min, max, fallback) {
  const numeric = Number(value)
  if (!Number.isFinite(numeric)) return fallback
  return Math.min(max, Math.max(min, Math.round(numeric)))
}

/** 告警详情脱水：保留研判五元组 + 高频字段。 */
function summarizeAlarm(alarm) {
  if (!alarm || typeof alarm !== 'object') return alarm
  const out = {
    alarm_id: alarm.alarm_id ?? alarm.id,
    alarm_name: alarm.alarm_name ?? alarm.threat_name ?? alarm.name,
    alarm_time: alarm.alarm_time ?? alarm.created_at,
    threat_level: alarm.threat_level ?? alarm.level,
    threat_name: alarm.threat_name,
    attack_stage: alarm.attack_stage,
    attack_outcome: alarm.attack_outcome,
    disposition_status: alarm.disposition_status,
    alarm_count: alarm.alarm_count ?? alarm.event_count,
    src_ip: alarm.src_ip ?? alarm.source_ip,
    dst_ip: alarm.dst_ip ?? alarm.target_ip ?? alarm.dest_ip,
    src_port: alarm.src_port,
    dst_port: alarm.dst_port,
    protocol: alarm.protocol,
    device_id: alarm.device_id,
    device_name: alarm.device_name,
    rule_id: alarm.rule_id ?? alarm.sid ?? alarm.rule_sid,
    customer_id: alarm.customer_id,
  }
  if (alarm.description) out.description = truncateField(alarm.description, 800)
  if (alarm.payload) out.payload = truncateField(alarm.payload, RAW_FIELD_MAX)
  return out
}

/** 关联关系 → 取前 N 个 event_id。 */
function extractEventIds(relations, max) {
  const list = unwrapList(relations, 'relations')
  const ids = []
  for (const relation of list) {
    if (ids.length >= max) break
    const id = relation?.event_id ?? relation?.raw_log_id ?? relation?.id
    if (id !== undefined && id !== null && String(id) !== '') ids.push(id)
  }
  return ids
}

/** AI 分析报告脱水（取正文文本，截断）。 */
function summarizeAgentReport(report) {
  const body = unwrap(report)
  if (!body || typeof body !== 'object') return body
  const text = body.content ?? body.text ?? body.report ?? body.markdown ?? body.analysis
  if (typeof text === 'string') return truncateField(text, 2000)
  return body
}

function summarizeRawEvent(event) {
  const body = unwrap(event)
  if (!body || typeof body !== 'object') return body
  const out = {
    event_id: body.event_id ?? body.id,
    event_time: body.event_time ?? body.time ?? body.created_at,
    src_ip: body.src_ip ?? body.source_ip,
    dst_ip: body.dst_ip ?? body.dest_ip,
    src_port: body.src_port,
    dst_port: body.dst_port,
    protocol: body.protocol,
  }
  for (const key of ['payload', 'raw_log', 'content', 'message', 'log']) {
    if (body[key] !== undefined) {
      out.payload = truncateField(typeof body[key] === 'string' ? body[key] : JSON.stringify(body[key]), RAW_FIELD_MAX)
      break
    }
  }
  return out
}

function summarizeRuleHistory(history) {
  const list = Array.isArray(history) ? history : unwrapList(history, 'history')
  return list.slice(0, 10).map((item) => ({
    sid: item?.sid ?? item?.rule_id,
    version: item?.version,
    action: item?.action ?? item?.status,
    updated_at: item?.updated_at ?? item?.create_time,
    content: truncateField(item?.content ?? item?.rule ?? item?.signature, 1000),
  }))
}

/** 从告警 + 原始事件样本提取公网 IP（去重 Top8）。 */
function topPublicIps(alarm, rawEvents) {
  const candidates = [
    alarm?.src_ip, alarm?.dst_ip,
    ...rawEvents.flatMap((event) => [event?.src_ip, event?.dst_ip]),
  ]
  const seen = new Set()
  const out = []
  for (const value of candidates) {
    if (typeof value !== 'string' || !isPublicIp(value)) continue
    if (seen.has(value)) continue
    seen.add(value)
    out.push(value)
    if (out.length >= IOC_TOP) break
  }
  return out
}

function summarizeIntelligence(result) {
  const body = unwrap(result)
  if (!body || typeof body !== 'object') return body
  return {
    found: body.found ?? body.hit ?? body.matched,
    threat_name: body.threat_name ?? body.threat?.name,
    severity: body.severity ?? body.level ?? body.risk,
    family: body.family,
    source: body.source ?? body.source_name,
    confidence: body.confidence,
  }
}

/**
 * 执行单告警溯源编排。
 * @param {object} args { alarm_id, max_raw_events=3(≤10), enrich_iocs=true }
 * @param {{ client: { executeTool(name,args,opts) }, signal?: AbortSignal }} env
 */
export async function runTriageAlarm(args, env) {
  const alarmId = args.alarm_id
  const maxRawEvents = clampInt(args.max_raw_events, 1, 10, 3)
  const enrichIocs = args.enrich_iocs !== false

  const { client, signal } = env
  const opts = signal ? { signal } : {}
  const partialErrors = []

  // ---- Stage 1：告警详情（核心，先行）；关联关系 + AI 报告串行在 detail 后（真机实测
  // 三路并发会触发平台 8103 查询失败——服务端对同告警并发查询有限流）----
  const detailSettled = await settle(() => client.executeTool('sodp_alarm_detail', { alarm_id: String(alarmId) }, opts))
  if (detailSettled.status === 'rejected') throw detailSettled.reason // 告警不存在 → isError

  const relationsSettled = await settle(() => client.executeTool('sodp_alarm_relations', { alarm_id: String(alarmId), page: 1, page_size: maxRawEvents }, opts))
  if (relationsSettled.status === 'rejected') partialErrors.push(partialError('alarm_relations', relationsSettled.reason))

  const reportSettled = await settle(() => client.executeTool('sodp_agent_report', { target_type: 'alarm', target_value: String(alarmId) }, opts))
  if (reportSettled.status === 'rejected') partialErrors.push(partialError('agent_report', reportSettled.reason))

  const alarm = summarizeAlarm(unwrap(detailSettled.value))
  const relations = relationsSettled.status === 'fulfilled' ? relationsSettled.value : undefined
  const aiExistingReport = reportSettled.status === 'fulfilled' ? summarizeAgentReport(reportSettled.value) : undefined
  const hasAiReport = reportSettled.status === 'fulfilled'
    && aiExistingReport !== undefined && aiExistingReport !== null
    && (typeof aiExistingReport !== 'object' || Object.keys(aiExistingReport).length > 0)

  // ---- Stage 2：原始事件样本（取前 N 个 event_id 并发拉）----
  let rawEventsSample = []
  const eventIds = relations !== undefined ? extractEventIds(relations, maxRawEvents) : []
  if (eventIds.length > 0) {
    const results = await mapPool(eventIds, RAW_EVENT_CONCURRENCY, (eventId) =>
      client.executeTool('sodp_alarm_raw_event', { event_id: String(eventId) }, opts))
    rawEventsSample = results
      .map((entry, index) => (entry.ok
        ? summarizeRawEvent(entry.value)
        : (partialErrors.push(partialError(`raw_event:${eventIds[index]}`, entry.error)), null)))
      .filter(Boolean)
  }

  // ---- Stage 3：规则上下文（有 rule_id/sid 时）----
  let ruleContext = undefined
  const relationList = relations !== undefined ? unwrapList(relations, 'relations') : []
  const ruleId = alarm.rule_id ?? relationList.find((r) => r?.rule_id !== undefined && r?.rule_id !== null && String(r.rule_id) !== '')?.rule_id
  if (ruleId !== undefined && ruleId !== null && String(ruleId) !== '') {
    try {
      ruleContext = summarizeRuleHistory(await client.executeTool('sodp_rules_history', { sid: Number(ruleId) }, opts))
    } catch (error) {
      partialErrors.push(partialError('rules_history', error))
    }
  }

  // ---- Stage 4：IOC 富化 ----
  let iocEnrichment = undefined
  const enrichableIps = enrichIocs ? topPublicIps(alarm, rawEventsSample) : []
  if (enrichableIps.length > 0) {
    const results = await mapPool(enrichableIps, IOC_CONCURRENCY, async (ip) => {
      const outcome = await client.executeTool('sodp_intelligence_query', { ioc: ip, ioc_type: 'ip' }, opts)
      return { ip, intelligence: summarizeIntelligence(outcome) }
    })
    iocEnrichment = results
      .map((entry, index) => (entry.ok
        ? entry.value
        : (partialErrors.push(partialError(`intelligence:${enrichableIps[index]}`, entry.error)), null)))
      .filter(Boolean)
  }

  const output = {
    alarm,
    ai_existing_report: hasAiReport ? aiExistingReport : '平台尚未生成该告警的 AI 分析报告',
    raw_events_sample: rawEventsSample,
    rule_context: ruleContext,
    ioc_enrichment: iocEnrichment,
    partial_errors: partialErrors.length ? partialErrors : undefined,
    hint: '完整未截断原始日志用 sodp_alarm_raw_event(event_id)；告警聚合翻页用 sodp_alarm_relations(page+1)。',
  }

  return enforceBudget(output, { totalMaxKb: 24 })
}
