// lib/tools/triage-alarm.js — sodp_triage_alarm 单告警溯源编排工具。
//
// 一次调用完成：告警详情 + 关联原始事件关系 + 平台已有 AI 分析报告 + 原始事件
// 样本（Top N，payload 1500 字截断）+ IDS 规则上下文（告警详情/关联关系/原始事件逐级提取 sid）+ IOC 富化
// + LLM 定性结论与七段式研判报告（INCIDENT_CREATE_STANDARD 2026-12-09 增补）。
//
// 语义（LOOP_ENGINEERING 卡 2.3）：
// - alarm_detail 失败（404/500）→ 工具 isError；
// - relations / agent_report / raw_event / rules_history / 富化失败 → partial_errors 继续；
// - relations 为空时不报错、raw_events_sample 为空数组；
// - LLM 定性产出 conclusion.{verdict,summary,advice,risk_level,incident_level,report}；
//   LLM 不可用/未产出 report 时按已聚合证据模板兜底（source=template，不含 verdict）。

import { mapPool } from '../sodp-client.js'
import { enforceBudget, truncateField, decodePayload } from '../redact-and-trim.js'
import { isPublicIp } from '../ioc-extractor.js'

const RAW_FIELD_MAX = 1500
const RAW_EVENT_CONCURRENCY = 4
const IOC_TOP = 8
const IOC_CONCURRENCY = 4
const LLM_FALLBACK_TIMEOUT_MS = 25000 // 七段式失败后的轻量 JSON 定性补判预算（不出报告，~1200 tok）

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

// 告警里规则 id 的候选键名（按采信优先级排序，裸 sid 放最后以避开会话号等歧义字段）。
// 真机 alarm_detail 字段名不固定，且每条告警理论上都带命中规则，故做广度兜底扫描。
const RULE_ID_KEYS = [
  'rule_id', 'ruleId', 'rule_sid', 'rule_signature_id', 'signature_id', 'signatureId',
  'sig_id', 'sigId', 'ids_sid', 'hit_rule_id', 'detection_rule_id', 'sid',
]

/** 仅采信正整数值（IDS sid 语义），过滤告警类型码/会话号等非规则 id。 */
function numericRuleId(value) {
  const text = String(value ?? '').trim()
  return /^\d+$/.test(text) && Number(text) > 0 ? text : undefined
}

/**
 * 递归（≤4 层）扫描对象/数组，返回首个命中的规则 id。
 * 顶层无直写字段时，常见于嵌套 rule/alert/signature/detection 对象内。
 */
function findRuleId(node, depth = 0) {
  if (!node || typeof node !== 'object' || depth > 4) return undefined
  for (const key of RULE_ID_KEYS) {
    const hit = numericRuleId(node[key])
    if (hit !== undefined) return hit
  }
  for (const value of Object.values(node)) {
    if (value && typeof value === 'object') {
      const hit = findRuleId(value, depth + 1)
      if (hit !== undefined) return hit
    }
  }
  return undefined
}

/** 原始事件 payload 文本兜底：eve/raw log 常内嵌 signature_id / sid=xxx 字样。 */
function ruleIdFromText(text) {
  if (typeof text !== 'string') return undefined
  const match = text.match(/(?:signature_?id|sig_?id|rule_?id|\bsid\b)\s*["']?\s*[:=]\s*["']?(\d+)/i)
  return match?.[1]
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
    rule_id: findRuleId(alarm),
    customer_id: alarm.customer_id,
  }
  if (alarm.description) out.description = truncateField(alarm.description, 800)
  if (alarm.payload) out.payload = truncateField(decodePayload(alarm.payload), RAW_FIELD_MAX)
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
      out.payload = truncateField(decodePayload(typeof body[key] === 'string' ? body[key] : JSON.stringify(body[key])), RAW_FIELD_MAX)
      break
    }
  }
  return out
}

function summarizeRuleHistory(history, fallbackSid) {
  const list = Array.isArray(history) ? history : unwrapList(history, 'history')
  return list.slice(0, 10).map((item) => ({
    // 平台按路径参数返回历史，条目不重复 sid——回填查询用的 sid，否则下游 ruleSids 全空
    sid: item?.sid ?? item?.rule_id ?? fallbackSid,
    version: item?.version,
    action: item?.action ?? item?.status,
    updated_at: item?.updated_at ?? item?.create_time,
    content: truncateField(item?.content ?? item?.rule_string ?? item?.rule ?? item?.signature, 1000),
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
 * 七段式研判报告模板兜底（INCIDENT_CREATE_STANDARD 2026-12-09 增补）：
 * LLM 未产出 report 时按已聚合证据组装，取不到的信息写「（待填：…）」不编造。
 * @returns {{ report: string, risk_level: string, incident_level: number }}
 */
function buildSevenSectionReport({ alarm, aiExistingReport, rawEventsSample, ruleContext, iocEnrichment }) {
  const name = alarm?.threat_name ?? alarm?.alarm_name ?? '未知威胁'
  const src = alarm?.src_ip
  const dst = alarm?.dst_ip
  const intel = (iocEnrichment ?? []).filter((entry) => entry?.intelligence)
  const hits = intel.filter((entry) => entry.intelligence.found === true || entry.intelligence.threat_name)
  const outcome = String(alarm?.attack_outcome ?? '').toLowerCase()
  const blocked = ['blocked', 'drop', 'reject', 'reset'].includes(outcome)
  const risk = hits.length && !blocked
    ? { name: '高危', level: 2, why: '公网 IOC 命中威胁情报且攻击未被阻断' }
    : blocked
      ? { name: '中危', level: 3, why: '攻击已被防护阻断' }
      : { name: '暂不确定', level: 0, why: '证据不足以研判定级' }

  const sids = (ruleContext ?? []).map((rule) => rule?.sid).filter(Boolean)
  const times = (rawEventsSample ?? []).map((event) => event?.event_time).filter(Boolean).sort()
  const aiText = typeof aiExistingReport === 'string' && aiExistingReport.trim() ? aiExistingReport.trim() : undefined

  return {
    report: [
      `告警类型：${name}（${alarm?.device_name ?? '未知设备'}检出${Number.isFinite(Number(alarm?.alarm_count)) ? `，聚合 ${alarm.alarm_count} 次` : ''}）`,
      '',
      '告警详情：' + [
        `协议 ${alarm?.protocol ?? '未知'}，目的端口 ${alarm?.dst_port ?? '未知'}，防护动作 ${alarm?.attack_outcome ?? '未记录'}`,
        sids.length ? `命中规则 ${sids.slice(0, 3).join(' / ')}` : '（待填：规则上下文，可按 rule_id 调 sodp_rules_history 反查）',
        `情报富化 ${intel.length} 个公网 IOC、命中 ${hits.length} 个`,
        aiText ? '平台已有 AI 分析报告佐证' : '平台侧无 AI 分析报告（内容引擎/情报证据不足）',
      ].join('；'),
      '',
      `攻击IP：${src ?? '（待填：告警未携带源 IP，可查告警五元组）'}（${isPublicIp(src) ? '公网' : '内网'}）${hits.length ? `，情报命中：${hits.map((hit) => `${hit.ip}=${hit.intelligence.threat_name ?? '命中'}`).join('；')}` : ''}`,
      '',
      `受影响资产：${dst ?? '（待填：告警未携带目的 IP）'}（${isPublicIp(dst) ? '公网' : '内网'}）（待填：所属区域与资产用途，可经 DNS/会话/代理日志反查）`,
      '',
      `风险等级：${risk.name}（${risk.why}）`,
      '',
      '事件概况：' + [
        times.length ? `样本事件窗 ${times[0].slice(0, 16)} ~ ${times[times.length - 1].slice(0, 16)}，抽样 ${rawEventsSample.length} 条` : '无关联原始事件样本',
        `告警聚合 ${alarm?.alarm_count ?? '未知'} 次`,
        hits.length ? `威胁情报命中 ${hits.length} 项` : '威胁情报未命中',
        blocked ? '防护设备已阻断' : '未见阻断动作',
        aiText ? `平台 AI 报告摘录：${aiText.slice(0, 200)}` : '（待填：完整攻击链与伴随行为，需结合原始日志与主机侧排查补全）',
      ].join('；'),
      '',
      '处置指引：',
      `1. 以 ${src ?? '源地址'} 为关键字检索 DNS 日志、防火墙会话与代理日志，定位全部受影响主机与首末次通信时间；`,
      `2. 排查 ${dst ?? '目的主机'} 主机侧痕迹：异常进程、持久化项（crontab/systemd/SSH 公钥）、落地文件，核对告警时间窗内登录与变更；`,
      blocked
        ? '3. 攻击已被阻断，保持观察；频繁出现时评估源地址加黑与策略收紧；'
        : `3. ${hits.length ? '在边界对命中 IOC 阻断（轮换类目标按域名不按 IP）' : '确认恶意后对源地址执行边界阻断'}，并追溯入口完成加固；`,
      '4. 回溯告警时间窗内同类日志，评估影响面并将处置结果上报。',
    ].join('\n'),
    risk_level: risk.name,
    incident_level: risk.level,
  }
}

/**
 * 执行单告警溯源编排。
 * @param {object} args { alarm_id, max_raw_events=3(≤10), enrich_iocs=true, include_llm_verdict=true, include_report=true, evidence? }
 *   evidence：调用方已聚合证据直传 {alarm, ai_existing_report, raw_events_sample, rule_context, ioc_enrichment}，
 *   提供时跳过 Stage 1~4 平台取证只跑 LLM 定性（控制台「重试 LLM 定性」专用，与 ioc-verdict 直传同语义）。
 * @param {{ client: { executeTool(name,args,opts) }, signal?: AbortSignal, llmVerdict?: Function }} env
 */
export async function runTriageAlarm(args, env) {
  const alarmId = args.alarm_id
  const maxRawEvents = clampInt(args.max_raw_events, 1, 10, 3)
  const enrichIocs = args.enrich_iocs !== false

  const { client, signal } = env
  const opts = signal ? { signal } : {}
  const partialErrors = []

  // 证据直传（控制台「重试 LLM 定性」专用路径，与 ioc-verdict 的 evidence 直传同语义）：
  // args.evidence 携带上一轮已聚合证据 → 跳过 Stage 1~4 平台取证，直接进 Stage 5 LLM 定性。
  const prefetched = args.evidence && typeof args.evidence === 'object' && !Array.isArray(args.evidence)
    ? args.evidence
    : undefined

  let alarm
  let aiExistingReport
  let hasAiReport
  let rawEventsSample = []
  let ruleContext
  let iocEnrichment

  if (prefetched !== undefined) {
    alarm = prefetched.alarm
    aiExistingReport = prefetched.ai_existing_report
    hasAiReport = aiExistingReport !== undefined && aiExistingReport !== null
      && (typeof aiExistingReport === 'string'
        ? aiExistingReport.trim() !== '' && !aiExistingReport.includes('平台尚未生成')
        : Object.keys(aiExistingReport).length > 0)
    rawEventsSample = Array.isArray(prefetched.raw_events_sample) ? prefetched.raw_events_sample : []
    ruleContext = prefetched.rule_context
    iocEnrichment = prefetched.ioc_enrichment
  } else {
  // ---- Stage 1：告警详情（核心，先行）；关联关系 + AI 报告串行在 detail 后（真机实测
  // 三路并发会触发平台 8103 查询失败——服务端对同告警并发查询有限流）----
  const detailSettled = await settle(() => client.executeTool('sodp_alarm_detail', { alarm_id: String(alarmId) }, opts))
  if (detailSettled.status === 'rejected') throw detailSettled.reason // 告警不存在 → isError

  const relationsSettled = await settle(() => client.executeTool('sodp_alarm_relations', { alarm_id: String(alarmId), page: 1, page_size: maxRawEvents }, opts))
  if (relationsSettled.status === 'rejected') partialErrors.push(partialError('alarm_relations', relationsSettled.reason))

  const reportSettled = await settle(() => client.executeTool('sodp_agent_report', { target_type: 'alarm', target_value: String(alarmId) }, opts))
  if (reportSettled.status === 'rejected') partialErrors.push(partialError('agent_report', reportSettled.reason))

  alarm = summarizeAlarm(unwrap(detailSettled.value))
  const relations = relationsSettled.status === 'fulfilled' ? relationsSettled.value : undefined
  aiExistingReport = reportSettled.status === 'fulfilled' ? summarizeAgentReport(reportSettled.value) : undefined
  hasAiReport = reportSettled.status === 'fulfilled'
    && aiExistingReport !== undefined && aiExistingReport !== null
    && (typeof aiExistingReport !== 'object' || Object.keys(aiExistingReport).length > 0)

  // ---- Stage 2：原始事件样本（取前 N 个 event_id 并发拉；保留完整报文体供规则 id 兜底扫描）----
  const rawEventBodies = []
  const eventIds = relations !== undefined ? extractEventIds(relations, maxRawEvents) : []
  if (eventIds.length > 0) {
    const results = await mapPool(eventIds, RAW_EVENT_CONCURRENCY, (eventId) =>
      client.executeTool('sodp_alarm_raw_event', { event_id: String(eventId) }, opts))
    rawEventsSample = results
      .map((entry, index) => (entry.ok
        ? (rawEventBodies.push(unwrap(entry.value)), summarizeRawEvent(entry.value))
        : (partialErrors.push(partialError(`raw_event:${eventIds[index]}`, entry.error)), null)))
      .filter(Boolean)
  }

  // ---- Stage 3：规则上下文（每条告警都应有命中规则 id；告警详情 → 关联关系 →
  // 原始事件报文 → payload 文本逐级兜底扫描，均未命中才跳过）----
  const relationList = relations !== undefined ? unwrapList(relations, 'relations') : []
  const ruleId = alarm.rule_id
    ?? findRuleId(relationList)
    ?? ruleIdFromText(alarm?.payload)
    ?? rawEventBodies.map((body) => findRuleId(body)).find(Boolean)
    ?? rawEventsSample.map((event) => ruleIdFromText(event?.payload)).find(Boolean)
  if (ruleId !== undefined) {
    // 规则 id 可能只存在于关联关系/原始报文里：回填进脱水告警，下游（控制台告警详情/
    // 归档记录「命中规则」字段）直接可读
    if (alarm && typeof alarm === 'object' && alarm.rule_id === undefined) alarm.rule_id = ruleId
    try {
      ruleContext = summarizeRuleHistory(await client.executeTool('sodp_rules_history', { sid: Number(ruleId) }, opts), ruleId)
    } catch (error) {
      partialErrors.push(partialError('rules_history', error))
    }
  }

  // ---- Stage 4：IOC 富化 ----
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
  }

  // ---- Stage 5：LLM 定性 + 七段式研判报告（env.llmVerdict 可选注入；skipped 静默、
  // 失败记 partial_errors，下游控制台 extractTriageVerdict 无 verdict 时自动回退
  // 规则推演；LLM 未产出 report 时按已聚合证据模板兜底，见 buildSevenSectionReport）----
  const wantReport = args.include_report !== false
  const evidenceCtx = {
    alarm,
    aiExistingReport: hasAiReport ? aiExistingReport : undefined,
    rawEventsSample,
    ruleContext,
    iocEnrichment,
  }
  /** 结论归一化 + 七段式模板回填：LLM 未产出 report/risk_level 时按已聚合证据补段。 */
  const fillReport = (concl) => {
    const out = concl && typeof concl === 'object' && !Array.isArray(concl) ? { ...concl } : {}
    if (wantReport && typeof out.report !== 'string') {
      for (const [key, value] of Object.entries(buildSevenSectionReport(evidenceCtx))) {
        if (out[key] === undefined) out[key] = value
      }
      if (out.source === undefined) out.source = out.verdict === undefined ? 'template' : 'llm'
    }
    return out
  }
  let conclusion
  let llmSkippedReason
  if (args.include_llm_verdict === false) llmSkippedReason = '已通过 include_llm_verdict=false 关闭'
  else if (typeof env.llmVerdict !== 'function') llmSkippedReason = 'llmVerdict 未注入：host 侧插件模块仍是旧版本（Node ESM 按 URL 缓存，disable→enable 不刷新 lib/，需整体重启 Harness）'
  else {
    const llmInput = {
      kind: '单告警溯源',
      evidence: {
        alarm,
        ai_existing_report: evidenceCtx.aiExistingReport,
        raw_events_sample: rawEventsSample,
        rule_context: ruleContext,
        ioc_enrichment: iocEnrichment,
      },
      reportFormat: wantReport ? 'seven-section' : undefined,
      signal,
    }
    const res = await env.llmVerdict(llmInput)
      .catch((error) => ({ ok: false, error: error instanceof Error ? error.message : String(error) }))
    if (res?.ok) {
      conclusion = fillReport(res.conclusion)
    }
    else if (res?.skipped === true) llmSkippedReason = res.reason
    else if (res) {
      const firstError = res.error
      // 七段式失败（超时/断流无回收）→ 降级补判一次轻量 JSON 定性（不出报告）：
      // 保住 verdict/summary/advice，报告段仍走模板兜底，结论带 degraded 标记供控制台提示。
      const retried = wantReport
        ? await env.llmVerdict({ ...llmInput, kind: '单告警溯源（定性补判）', reportFormat: undefined, timeoutMs: LLM_FALLBACK_TIMEOUT_MS })
            .catch((error) => ({ ok: false, error: error instanceof Error ? error.message : String(error) }))
        : undefined
      if (retried?.ok === true && retried.conclusion && typeof retried.conclusion === 'object'
        && !Array.isArray(retried.conclusion) && retried.conclusion.verdict !== undefined) {
        conclusion = fillReport({ ...retried.conclusion, degraded: true })
      }
      partialErrors.push(partialError('llm_verdict', firstError))
      if (retried !== undefined && retried.ok !== true && retried.skipped !== true) {
        partialErrors.push(partialError('llm_verdict_fallback', retried?.error ?? 'empty'))
      }
    }
    else llmSkippedReason = 'llmVerdict 返回空结果'
  }
  // LLM 不可用/未注入时仍出七段式模板报告（source=template）：不携带 verdict，
  // 避免压制控制台本地证据推演；risk_level/incident_level 供建单切片。
  if (wantReport && conclusion === undefined) {
    conclusion = { source: 'template', ...buildSevenSectionReport(evidenceCtx) }
  }

  const output = {
    alarm,
    ai_existing_report: hasAiReport ? aiExistingReport : '平台尚未生成该告警的 AI 分析报告',
    raw_events_sample: rawEventsSample,
    rule_context: ruleContext,
    ioc_enrichment: iocEnrichment,
    conclusion,
    llm_skipped_reason: llmSkippedReason,
    partial_errors: partialErrors.length ? partialErrors : undefined,
    hint: '完整未截断原始日志用 sodp_alarm_raw_event(event_id)；告警聚合翻页用 sodp_alarm_relations(page+1)。',
  }

  return enforceBudget(output, { totalMaxKb: 24 })
}
