// lib/tools/investigate.js — sodp_investigate_incident 事件全景研判编排工具。
//
// 一次调用并行拉取事件详情/关联告警/研判记录/操作日志/知识库推荐，
// 从攻击者/受害者 IP 与告警五元组提取公网 IOC（Top8）并发查情报 + IP 画像，
// 组装为 incident_summary / alarm_timeline / ioc_intelligence / history /
// recommendations / partial_errors 的脱水结构（enforceBudget 24KB 预算）。
//
// 语义（LOOP_ENGINEERING 卡 2.2）：
// - 核心子查询失败（detail 404/500）→ 整个工具 isError；
// - 非核心失败 → 记入 partial_errors 继续组装（Partial Success）；
// - 内网 IP 不触发情报请求（只保留公网 IOC 富化）；
// - 等级映射 1=严重/2=高危/3=中危/4=低危；注入控制台 web_url 深链接。

import { mapPool } from '../sodp-client.js'
import { enforceBudget, truncateField, webUrl, decodePayload } from '../redact-and-trim.js'
import { isPublicIp } from '../ioc-extractor.js'

const LEVEL_NAMES = { 1: '严重', 2: '高危', 3: '中危', 4: '低危' }

const RAW_FIELD_MAX = 1500
const IOC_TOP = 8
const IOC_CONCURRENCY = 4

/** 从事件/告警数据里挖掘候选 IOC 值（IP 优先，兼顾域名/哈希字符串）。 */
function collectCandidateIocs(incident, alarms) {
  const values = []

  const pushIp = (value) => {
    if (typeof value === 'string' && value.trim()) values.push(value.trim())
  }
  const pushList = (list) => {
    if (Array.isArray(list)) list.forEach((item) => pushIp(typeof item === 'string' ? item : item?.ip ?? item?.value ?? item?.address))
  }

  // 事件五元组字段（兼容各后端字段命名）
  pushList(incident?.attacker_ips ?? incident?.attackerIps)
  pushList(incident?.victim_ips ?? incident?.victimIps)
  if (typeof incident?.src_ip === 'string') pushIp(incident.src_ip)
  if (typeof incident?.dst_ip === 'string') pushIp(incident.dst_ip)
  if (typeof incident?.attack_ip === 'string') pushIp(incident.attack_ip)

  // 告警五元组
  const alarmList = Array.isArray(alarms) ? alarms : alarms?.items ?? alarms?.list ?? []
  for (const alarm of alarmList) {
    if (!alarm || typeof alarm !== 'object') continue
    pushIp(alarm.src_ip)
    pushIp(alarm.dst_ip)
    pushList(alarm.attacker_ips)
    pushList(alarm.victim_ips)
    if (typeof alarm?.source_ip === 'string') pushIp(alarm.source_ip)
    if (typeof alarm?.target_ip === 'string') pushIp(alarm.target_ip)
  }

  return values.filter(Boolean)
}

/** 从告警列表构建时间线（保留研判高频字段 + payload 截断）。 */
function buildAlarmTimeline(alarms) {
  const list = Array.isArray(alarms) ? alarms : alarms?.items ?? alarms?.list ?? []
  return list.slice(0, 30).map((alarm) => {
    if (!alarm || typeof alarm !== 'object') return alarm
    const item = {
      alarm_id: alarm.alarm_id ?? alarm.id,
      alarm_name: alarm.alarm_name ?? alarm.threat_name ?? alarm.name,
      alarm_time: alarm.alarm_time ?? alarm.created_at ?? alarm.event_time,
      threat_level: alarm.threat_level ?? alarm.level,
      attack_stage: alarm.attack_stage,
      attack_outcome: alarm.attack_outcome,
      src_ip: alarm.src_ip ?? alarm.source_ip,
      dst_ip: alarm.dst_ip ?? alarm.target_ip ?? alarm.dest_ip,
      disposition_status: alarm.disposition_status,
      device_name: alarm.device_name,
      event_count: alarm.alarm_count ?? alarm.event_count,
    }
    if (alarm.payload) item.payload = truncateField(decodePayload(alarm.payload), RAW_FIELD_MAX)
    return item
  })
}

/** 等级归一化（1~4 数字或中文/英文标签 → 标准展示）。 */
function normalizeLevel(level) {
  if (level === undefined || level === null || level === '') return undefined
  const numeric = Number(level)
  if (Number.isInteger(numeric) && LEVEL_NAMES[numeric]) {
    return { level: numeric, name: LEVEL_NAMES[numeric] }
  }
  const text = String(level).trim()
  const found = Object.entries(LEVEL_NAMES).find(([, name]) => name === text)
  if (found) return { level: Number(found[0]), name: found[1] }
  return { name: text }
}

function extractNarratives(narratives) {
  const list = Array.isArray(narratives) ? narratives : narratives?.items ?? narratives?.list ?? []
  return list.slice(0, 20).map((item) => ({
    narrative_type: item?.narrative_type ?? item?.type,
    content: truncateField(item?.content ?? item?.narrative, 600),
    operator: item?.operator ?? item?.operator_name,
    created_at: item?.created_at,
  }))
}

function extractOperationLogs(logs) {
  const list = Array.isArray(logs) ? logs : logs?.items ?? logs?.list ?? []
  return list.slice(0, 20).map((item) => ({
    action: item?.action ?? item?.operation,
    detail: truncateField(item?.detail ?? item?.content, 400),
    operator: item?.operator ?? item?.operator_name,
    created_at: item?.created_at,
  }))
}

function summarizeKnowledge(knowledge) {
  const list = Array.isArray(knowledge) ? knowledge : knowledge?.items ?? knowledge?.recommendations ?? []
  return list.slice(0, 10).map((item) => ({
    title: item?.title ?? item?.name,
    summary: truncateField(item?.summary ?? item?.description, 300),
    url: item?.url ?? item?.link,
  }))
}

function partialError(stage, error) {
  return { stage, error: error instanceof Error ? error.message : String(error) }
}

/**
 * 执行事件全景研判编排。
 * @param {object} args { incident_id, max_alarms=10(≤30), enrich_iocs=true, include_knowledge=true, include_llm_verdict=true }
 * @param {{ client: { executeTool(name,args,opts) }, domain: string, signal?: AbortSignal, llmVerdict?: Function }} env
 */
export async function runInvestigateIncident(args, env) {
  const incidentId = args.incident_id
  const maxAlarms = clampInt(args.max_alarms, 1, 30, 10)
  const enrichIocs = args.enrich_iocs !== false
  const includeKnowledge = args.include_knowledge !== false

  const { client, signal } = env
  const opts = signal ? { signal } : {}

  const partialErrors = []

  // ---- Stage 1：并行拉核心 + 非核心数据 ----
  const stage1 = [
    { key: 'detail', tool: 'sodp_incident_detail', toolArgs: { id: Number(incidentId) }, core: true },
    { key: 'alarms', tool: 'sodp_incident_alarms', toolArgs: { id: Number(incidentId), page: 1, page_size: maxAlarms }, core: true },
    { key: 'narratives', tool: 'sodp_incident_narratives', toolArgs: { id: Number(incidentId), page: 1, page_size: 20 }, core: false },
    { key: 'operation_logs', tool: 'sodp_incident_operation_logs', toolArgs: { id: Number(incidentId), page: 1, page_size: 20 }, core: false },
    ...(includeKnowledge
      ? [{ key: 'knowledge', tool: 'sodp_knowledge_recommendations', toolArgs: {}, core: false }]
      : []),
  ]

  const settled = await Promise.allSettled(stage1.map((task) => client.executeTool(task.tool, task.toolArgs, opts)))
  const data = {}
  for (const [index, task] of stage1.entries()) {
    const outcome = settled[index]
    if (outcome.status === 'fulfilled') {
      data[task.key] = outcome.value
    } else {
      const error = outcome.reason
      if (task.core) throw error // 核心子查询失败（如 detail 404/500）→ 整工具 isError
      partialErrors.push(partialError(`stage1:${task.key}`, error))
    }
  }

  const detail = unwrap(data.detail)
  const incident = pickIncidentRecord(detail)
  const alarms = unwrapList(data.alarms)

  // ---- Stage 2：IOC 提取 + 情报富化（并发 4，仅公网 IP）----
  let iocIntelligence = undefined
  const enrichableIps = enrichIocs ? topPublicIps(collectCandidateIocs(incident, alarms)) : []
  if (enrichableIps.length > 0) {
    const results = await mapPool(enrichableIps, IOC_CONCURRENCY, async (ip) => {
      const [intelligence, profile] = await Promise.allSettled([
        client.executeTool('sodp_intelligence_query', { ioc: ip, ioc_type: 'ip' }, opts),
        client.executeTool('sodp_ip_profile', { ip }, opts),
      ])
      return {
        ip,
        intelligence: intelligence.status === 'fulfilled' ? summarizeIntelligence(intelligence.value) : undefined,
        ip_profile: profile.status === 'fulfilled' ? summarizeIpProfile(profile.value) : undefined,
        errors: [
          ...(intelligence.status === 'rejected' ? [partialError(`intelligence:${ip}`, intelligence.reason)] : []),
          ...(profile.status === 'rejected' ? [partialError(`ip_profile:${ip}`, profile.reason)] : []),
        ],
      }
    })
    iocIntelligence = results
      .map((entry) => (entry.ok
        ? entry.value
        : { error: partialError('enrich', entry.error) }))
    for (const entry of iocIntelligence) {
      if (entry.errors) partialErrors.push(...entry.errors)
    }
  }

  // ---- Stage 3：组装 + 预算 ----
  const level = normalizeLevel(incident?.incident_level ?? incident?.level)
  const summary = {
    incident_id: Number(incidentId),
    incident_no: incident?.incident_no,
    incident_name: incident?.incident_name ?? incident?.name,
    level,
    status: incident?.status,
    incident_time: incident?.incident_time ?? incident?.created_at ?? incident?.submit_at,
    updated_at: incident?.updated_at,
    customer_id: incident?.customer_id,
    system_name: incident?.system_name,
    attacker_ips: incident?.attacker_ips,
    victim_ips: incident?.victim_ips,
    alarm_count: incident?.alarm_count ?? (alarms?.total ?? alarms?.length),
    description: truncateField(incident?.description, 800),
    web_url: webUrl(env.domain, 'incident', incidentId),
  }

  const timeline = buildAlarmTimeline(alarms)
  const recommendations = data.knowledge !== undefined ? summarizeKnowledge(unwrap(data.knowledge)) : undefined

  // ---- Stage 4：LLM 定性（env.llmVerdict 可选注入；skipped 记 llm_skipped_reason、失败记 partial_errors）----
  let conclusion
  let llmSkippedReason
  if (args.include_llm_verdict === false) llmSkippedReason = '已通过 include_llm_verdict=false 关闭'
  else if (typeof env.llmVerdict !== 'function') llmSkippedReason = 'llmVerdict 未注入：host 侧插件模块仍是旧版本（Node ESM 按 URL 缓存，disable→enable 不刷新 lib/，需整体重启 Harness）'
  else {
    const res = await env.llmVerdict({
      kind: '事件全景研判',
      evidence: {
        incident_summary: summary,
        alarm_timeline: timeline,
        ioc_intelligence: iocIntelligence,
        recommendations,
      },
      signal,
    }).catch((error) => ({ ok: false, error: error instanceof Error ? error.message : String(error) }))
    if (res?.ok) conclusion = res.conclusion
    else if (res?.skipped === true) llmSkippedReason = res.reason
    else if (res) partialErrors.push(partialError('llm_verdict', res.error))
    else llmSkippedReason = 'llmVerdict 返回空结果'
  }

  const output = {
    incident_summary: summary,
    alarm_timeline: timeline,
    ioc_intelligence: iocIntelligence,
    history: {
      narratives: data.narratives !== undefined ? extractNarratives(unwrap(data.narratives)) : undefined,
      operation_logs: data.operation_logs !== undefined ? extractOperationLogs(unwrap(data.operation_logs)) : undefined,
    },
    recommendations,
    conclusion,
    llm_skipped_reason: llmSkippedReason,
    partial_errors: partialErrors.length ? partialErrors : undefined,
    hint: '下钻：告警详情用 sodp_triage_alarm；完整未截断原始日志用 sodp_alarm_raw_event；翻页用 sodp_incident_alarms(page+1)。',
  }

  return enforceBudget(output, { totalMaxKb: 24 })
}

function clampInt(value, min, max, fallback) {
  const numeric = Number(value)
  if (!Number.isFinite(numeric)) return fallback
  return Math.min(max, Math.max(min, Math.round(numeric)))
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
    if (Array.isArray(body.list)) return body.list
    if (Array.isArray(body.alarms)) return body.alarms
  }
  return []
}

function pickIncidentRecord(detail) {
  const body = unwrap(detail)
  if (body && typeof body === 'object' && !Array.isArray(body)) {
    if (body.incident && typeof body.incident === 'object') return body.incident
    return body
  }
  return {}
}

function topPublicIps(values) {
  const seen = new Set()
  const out = []
  for (const value of values) {
    if (!isPublicIp(value)) continue // 内网 IP 不触发情报请求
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
    tags: body.tags,
    confidence: body.confidence,
  }
}

function summarizeIpProfile(result) {
  const body = unwrap(result)
  if (!body || typeof body !== 'object') return body
  return {
    attack_count: body.attack_count ?? body.attacks ?? body.count,
    first_seen: body.first_seen ?? body.first_attack_time,
    last_seen: body.last_seen ?? body.last_attack_time,
    countries: body.countries ?? body.country,
    ports: Array.isArray(body.ports) ? body.ports.slice(0, 5) : body.ports,
    threat_tags: body.threat_tags ?? body.tags,
  }
}
