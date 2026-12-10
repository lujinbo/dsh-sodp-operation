// lib/tools/incident-append.js — 「追加到事件」去重追加编排（probe + append 两个 runner）。
//
// 背景：告警→事件唯一绑定（标准强约束 1：10006 重复绑定拒绝）。同租户/同客户/
// 告警名称/源/目的 IP 的重复告警应追加进同一在途事件，而不是另起孤儿事件。
//
// sodp_incident_append_probe（只读，UI 预置动作探测）：
//   按唯一性规则检索最近一条「已处置」（disposition_status=resolved）同键告警，
//   解析其绑定事件；事件 24 小时内且未处于终态（approved 审核通过 / false_positive
//   误报 / ignored 已忽略）→ eligible=true（预置「追加」），否则预置「新建」。
//   探测失败不抛错（best-effort），调用方按 eligible=false 降级为新建。
//
// sodp_incident_append_alarms（写工具，WRITE_TOOLS + confirm 门禁）：
//   POST /api/v1/incidents/{id}/alarms，body {incident_id, alarm_ids, operator_id?}
//   （契约见 docs/INCIDENT_CREATE_STANDARD.md「已有事件补关联」）。业务错误判定与
//   create-incident.js 同语义（HTTP 200 但 body.status>=1000 或空体 → 抛错）。

const APPEND_WINDOW_MS = 24 * 3600 * 1000
const RESOLVED_LOOKBACK_DAYS = 7   // 已处置告警检索窗口（平台数据最长保留 7 天）
const SEARCH_PAGE_SIZE = 50        // 拉宽一页后端侧过滤，足够覆盖「最近一条」语义
const DETAIL_LOOKUP_LIMIT = 5      // 行内无 incident 字段时详情反查上限
const TERMINAL_STATUSES = new Set(['approved', 'false_positive', 'ignored'])

export const INCIDENT_STATUS_LABELS = {
  pending: '待处置', processing: '处置中', reviewing: '审核中', returned: '已退回',
  approved: '审核通过', false_positive: '误报', ignored: '已忽略',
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

function asStringList(value) {
  if (!Array.isArray(value)) return []
  return value.map((item) => String(item ?? '').trim()).filter(Boolean)
}

function strOrEmpty(value) {
  return String(value ?? '').trim()
}

/** 唯一性键归一化：占位符 '-' 视为缺省（该键不参与过滤）。 */
function normKey(value) {
  const s = strOrEmpty(value)
  return s === '-' || s === '—' ? '' : s
}

/**
 * 唯一性匹配：同租户、同客户、告警名称、源/目的 IP。
 * - 调用方（view）缺省的键不参与过滤；行（row）缺该键字段视为不匹配（无法证实唯一性）。
 * - 告警名称宽容取 alarm_name ?? threat_name 双侧比对。
 */
function matchUniqueKeys(row, keys) {
  if (keys.tenant_id !== '') {
    if (row.tenant_id === undefined || row.tenant_id === null) return false
    if (String(row.tenant_id) !== keys.tenant_id) return false
  }
  if (keys.customer_name !== '' && strOrEmpty(row.customer_name ?? row.customer) !== keys.customer_name) return false
  if (keys.alarm_name !== '') {
    const rowName = strOrEmpty(row.alarm_name ?? row.threat_name)
    const rowNameAlt = strOrEmpty(row.threat_name ?? row.alarm_name)
    if (rowName !== keys.alarm_name && rowNameAlt !== keys.alarm_name) return false
  }
  if (keys.src_ip !== '' && strOrEmpty(row.src_ip) !== keys.src_ip) return false
  if (keys.dst_ip !== '' && strOrEmpty(row.dst_ip) !== keys.dst_ip) return false
  return true
}

/** 告警行/详情 → 绑定事件数字 id（字段名宽容；仅认数值 id，incident_no 不能用于 API）。 */
function pickBoundIncidentId(alarm) {
  if (!alarm || typeof alarm !== 'object') return undefined
  const direct = alarm.incident_id ?? alarm.incidentId ?? alarm.related_incident_id ?? alarm.bound_incident_id
  const nested = alarm.incident && typeof alarm.incident === 'object' ? (alarm.incident.id ?? alarm.incident.incident_id) : undefined
  const list = Array.isArray(alarm.incident_ids) ? alarm.incident_ids[0] : undefined
  const value = direct ?? nested ?? list
  if (value === undefined || value === null || value === '') return undefined
  const numeric = Number(value)
  return Number.isFinite(numeric) ? numeric : undefined
}

/** 事件详情返回体 → 归一化摘要（宽容 data 包装与字段别名）。 */
function normalizeIncident(detail) {
  const d = unwrap(detail)
  if (!d || typeof d !== 'object') return null
  const status = strOrEmpty(d.status ?? d.incident_status).toLowerCase()
  const createdAt = d.created_at ?? d.incident_time ?? d.submit_at ?? d.create_time
  return {
    id: d.id ?? d.incident_id,
    incident_no: d.incident_no ?? d.no,
    name: d.incident_name ?? d.name,
    status,
    status_label: INCIDENT_STATUS_LABELS[status] ?? (status || '未知'),
    created_at: createdAt,
    tenant_id: d.tenant_id,
    customer_id: d.customer_id,
  }
}

function incidentTimeMs(incident) {
  const ms = Date.parse(String(incident?.created_at ?? ''))
  return Number.isFinite(ms) ? ms : 0
}

/**
 * 追加目标探测（只读）。
 * @param {object} args
 *   - tenant_id?: number|string     唯一性键：同租户（缺省不参与过滤）
 *   - customer_name?: string        唯一性键：同客户
 *   - alarm_name?: string           唯一性键：告警名称（threat_name 亦可经 threat_name 入参传入）
 *   - threat_name?: string          alarm_name 别名
 *   - src_ip?: string               唯一性键：源 IP
 *   - dst_ip?: string               唯一性键：目的 IP
 *   - exclude_alarm_ids?: string[]  排除告警（当前待创建事件告警组自身）
 *   - days?: number                 已处置告警检索窗口（默认 7 天，≤7）
 * @param {{ client: { executeTool(name,args,opts) }, signal?: AbortSignal }} env
 */
export async function runIncidentAppendProbe(args, env) {
  const { client, signal } = env
  const opts = signal ? { signal } : {}
  const input = args && typeof args === 'object' ? args : {}
  const keys = {
    tenant_id: normKey(input.tenant_id),
    customer_name: normKey(input.customer_name),
    alarm_name: normKey(input.alarm_name ?? input.threat_name),
    src_ip: normKey(input.src_ip),
    dst_ip: normKey(input.dst_ip),
  }
  // 至少要有告警名称 + 一个定位键（客户/租户/IP），否则唯一性规则不成立
  if (keys.alarm_name === '' || (keys.tenant_id === '' && keys.customer_name === '' && keys.src_ip === '' && keys.dst_ip === '')) {
    return { matched: false, eligible: false, reason: 'missing_keys', keys }
  }
  const days = Math.min(RESOLVED_LOOKBACK_DAYS, Math.max(1, Math.round(Number(input.days) || RESOLVED_LOOKBACK_DAYS)))
  const now = Date.now()
  const exclude = new Set(asStringList(input.exclude_alarm_ids))

  const search = await client.executeTool('sodp_alarm_search', {
    disposition_status: 'resolved',
    start_time: new Date(now - days * 24 * 3600 * 1000).toISOString(),
    end_time: new Date(now).toISOString(),
    page: 1,
    page_size: SEARCH_PAGE_SIZE,
    sort_by: 'alarm_time',
    sort_order: 'desc',
    filter_classtype: 1,
  }, opts)
  const candidates = unwrapList(search)
    .filter((row) => row && typeof row === 'object')
    .filter((row) => matchUniqueKeys(row, keys))
    .filter((row) => !exclude.has(strOrEmpty(row.alarm_id ?? row.id)))
    // 防御：即使上游排序异常也按时间倒序取「最近一条」
    .sort((a, b) => String(b.alarm_time ?? '').localeCompare(String(a.alarm_time ?? '')))

  if (candidates.length === 0) {
    return { matched: false, eligible: false, reason: 'no_matching_alarm', keys }
  }

  // 取最近一条已绑定事件的已处置告警；行内无 incident 字段时详情反查（限前 N 条）
  let boundAlarm
  let incidentId
  for (const row of candidates.slice(0, DETAIL_LOOKUP_LIMIT)) {
    let id = pickBoundIncidentId(row)
    if (id === undefined) {
      const alarmId = strOrEmpty(row.alarm_id ?? row.id)
      if (alarmId) {
        const detail = await client.executeTool('sodp_alarm_detail', { alarm_id: alarmId }, opts).catch(() => null)
        id = detail !== null ? pickBoundIncidentId(unwrap(detail)) : undefined
      }
    }
    if (id !== undefined) { boundAlarm = row; incidentId = id; break }
  }
  if (boundAlarm === undefined) {
    return { matched: true, eligible: false, reason: 'no_bound_incident', keys, candidate_count: candidates.length }
  }

  const detail = await client.executeTool('sodp_incident_detail', { id: incidentId }, opts)
  const incident = normalizeIncident(detail)
  if (incident === null || incident.id === undefined) {
    return { matched: true, eligible: false, reason: 'incident_not_found', keys, candidate_alarm_id: strOrEmpty(boundAlarm.alarm_id ?? boundAlarm.id) }
  }
  const createdMs = incidentTimeMs(incident)
  const within24h = createdMs > 0 && now - createdMs <= APPEND_WINDOW_MS
  const terminal = TERMINAL_STATUSES.has(incident.status)
  const eligible = within24h && !terminal
  return {
    matched: true,
    eligible,
    reason: eligible ? 'ok' : (terminal ? 'terminal_status' : 'older_than_24h'),
    keys,
    candidate_alarm_id: strOrEmpty(boundAlarm.alarm_id ?? boundAlarm.id),
    candidate_alarm_time: boundAlarm.alarm_time,
    incident,
    within_24h: within24h,
    terminal,
  }
}

/**
 * 平台业务错误判定（与 create-incident.js bizError 同语义）：
 * HTTP 200 但 body.status>=1000，或空响应体 → 视为平台业务拒绝。
 */
function bizError(body) {
  if (body === null || body === undefined || body === '') {
    return { status: 0, message: '平台返回空响应（追加结果未知，请到平台事件详情确认）' }
  }
  const status = typeof body === 'object' && typeof body.status === 'number' ? body.status : undefined
  if (status === undefined || status === 200 || status < 1000) return null
  return { status, message: typeof body.message === 'string' ? body.message : '平台业务错误' }
}

/**
 * 追加告警到已有事件（写工具）。
 * @param {object} args
 *   - incident_id: number|string    目标事件数字 id（必填）
 *   - alarm_ids: string[]           追加告警 ID 数组（必填，自动去重）
 *   - alarm_id?: string             单告警便捷入参（与 alarm_ids 合并去重）
 *   - operator_id?: number|string   操作人 id（可选透传）
 * @param {{ client: { requestApi: Function }, signal?: AbortSignal }} env
 */
export async function runAppendAlarmsToIncident(args, { client, signal } = {}) {
  if (!client || typeof client.requestApi !== 'function') {
    throw new Error('sodp_incident_append_alarms 需要 client.requestApi 依赖')
  }
  const input = args && typeof args === 'object' ? args : {}
  const incidentId = strOrEmpty(input.incident_id ?? input.id)
  if (!/^\d+$/.test(incidentId)) {
    throw new Error('incident_id 必填且须为平台事件数字 id（如 6881）')
  }
  const alarmIds = [...new Set([...asStringList(input.alarm_ids), ...asStringList([input.alarm_id])])]
  if (alarmIds.length === 0) {
    throw new Error('alarm_ids 必填：追加必须携带要关联的告警')
  }

  const body = { incident_id: Number(incidentId), alarm_ids: alarmIds }
  if (input.operator_id !== undefined && input.operator_id !== null && String(input.operator_id).trim() !== '') {
    body.operator_id = input.operator_id
  }
  const appended = await client.requestApi({
    method: 'POST',
    path: `/api/v1/incidents/${encodeURIComponent(incidentId)}/alarms`,
    body,
    signal,
  })
  const rejected = bizError(appended)
  if (rejected) {
    throw new Error(`追加告警到事件被平台拒绝 status=${rejected.status}：${rejected.message}`)
  }
  return {
    appended: true,
    incident_id: Number(incidentId),
    alarm_ids: alarmIds,
    raw: appended,
  }
}
