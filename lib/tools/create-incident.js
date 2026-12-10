// lib/tools/create-incident.js — sodp_incident_create_from_alarm 告警转事件（创建事件）。
//
// 契约依据 docs/INCIDENT_CREATE_STANDARD.md（v1.0 五条硬性规则）：
// - 端点 POST /api/v1/alarms/{alarm_id}/incident（单数 incident；复数 /incidents 为 404），
//   与 MCP 适配器里简化的 sodp_incident_create（POST /api/v1/incidents, source_type=manual）
//   不同——后者不支持关联告警、会产生孤儿事件，标准明确「勿用」；
// - 必须关联告警（alarm_ids 含主告警去重）、必须带 tenant_id（无租户事件会变孤儿）、
//   等级按研判定级（0=暂不确定/1=严重/2=高危/3=中危/4=低危，误报一律 4）；
// - 可选 final_status（如 'ignored'）：创建成功后追加 POST /api/v1/incidents/{id}/status
//   一步置终态（误报闭环：ignored + 名称第三段「误报」+ 等级 4）。
//
// 业务错误判定（与 client.js platformBizError 同语义）：HTTP 200 但 body.status>=1000，
// 或空响应体 → 视为平台业务拒绝，抛错（msg 含 status 便于 GUI 展示）。
//
// 这是写工具：只经 execTool 白名单（WRITE_TOOLS + confirm 门禁）或 agent 工具入口
// （index.js execute 内再校验 writeMode=confirm）触达，本文件不重复做凭据级门禁。

function asStringList(value) {
  if (!Array.isArray(value)) return []
  return value.map((item) => String(item ?? '').trim()).filter(Boolean)
}

function clampLevel(value) {
  const numeric = Number(value)
  if (!Number.isInteger(numeric) || numeric < 0 || numeric > 4) return undefined
  return numeric
}

/**
 * 平台业务错误判定（HTTP 200 时的业务码/空体）。
 * @returns {{status:number, message:string}|null}
 */
function bizError(body) {
  if (body === null || body === undefined || body === '') {
    return { status: 0, message: '平台返回空响应（创建结果未知，请到平台事件列表确认）' }
  }
  const status = typeof body === 'object' && typeof body.status === 'number' ? body.status : undefined
  if (status === undefined || status === 200 || status < 1000) return null
  return { status, message: typeof body.message === 'string' ? body.message : '平台业务错误' }
}

function pickIncidentRef(body) {
  const data = body && typeof body === 'object' ? (body.data && typeof body.data === 'object' ? body.data : body) : {}
  return {
    incident_id: data.id ?? data.incident_id ?? data.incidentId,
    incident_no: data.incident_no ?? data.incidentNo ?? data.no,
  }
}

/**
 * @param {object} args
 * @param {string[]} args.alarm_ids 关联告警 ID 数组（必填，含主告警；自动去重）
 * @param {string} [args.alarm_id] 单告警便捷入参（与 alarm_ids 合并去重）
 * @param {string} args.incident_name 事件名称（必填，建议「客户|标题|定性」格式 ≤40 字）
 * @param {number} args.incident_level 研判定级 0~4（必填）
 * @param {number|string} args.tenant_id 归属租户（必填，缺失会产生无租户孤儿事件）
 * @param {string} [args.conclusion] 一句话研判结论
 * @param {string} [args.description] 事件描述（写入七段式研判报告全文，首行带关联告警上下文；无报告时 80~180 字摘要）
 * @param {string} [args.suggestion] 处置建议（建议 60~150 字）
 * @param {string} [args.system_name] 源系统/设备名
 * @param {string[]} [args.attacker_ips] 攻击 IP 列表
 * @param {string[]} [args.victim_ips] 受害 IP 列表
 * @param {number} [args.attack_count] 聚合次数
 * @param {Array<number|string>} [args.disposal_operations] 处置操作 id 列表
 * @param {string} [args.final_status] 创建后目标状态（如 'ignored'，经 /incidents/{id}/status 流转）
 * @param {{ client: { requestApi: Function }, signal?: AbortSignal }} env
 */
export async function runCreateIncidentFromAlarm(args, { client, signal } = {}) {
  if (!client || typeof client.requestApi !== 'function') {
    throw new Error('sodp_incident_create_from_alarm 需要 client.requestApi 依赖')
  }
  const input = args && typeof args === 'object' ? args : {}
  const alarmIds = [...new Set([...asStringList(input.alarm_ids), ...asStringList([input.alarm_id])])]
  if (alarmIds.length === 0) {
    throw new Error('alarm_ids 必填：事件创建必须关联告警（事件创建标准硬性规则 1）')
  }
  const name = String(input.incident_name ?? '').trim()
  if (!name) throw new Error('incident_name 必填（建议「客户|事件标题|定性」格式，全名 ≤40 字）')
  const level = clampLevel(input.incident_level)
  if (level === undefined) throw new Error('incident_level 必填且须为 0~4（0=暂不确定/1=严重/2=高危/3=中危/4=低危）')
  const tenantId = input.tenant_id
  if (tenantId === undefined || tenantId === null || String(tenantId).trim() === '') {
    throw new Error('tenant_id 必填：无租户手工事件会变成不可见孤儿事件（标准平台约束 3）')
  }

  const body = {
    alarm_ids: alarmIds,
    incident_name: name,
    source_type: 'alarm',
    tenant_id: tenantId,
    incident_level: level,
  }
  const optionalString = (key) => {
    const value = input[key]
    if (typeof value === 'string' && value.trim()) body[key] = value.trim()
  }
  optionalString('conclusion')
  optionalString('description')
  optionalString('suggestion')
  optionalString('system_name')
  const attackerIps = asStringList(input.attacker_ips)
  const victimIps = asStringList(input.victim_ips)
  if (attackerIps.length > 0) body.attacker_ips = attackerIps
  if (victimIps.length > 0) body.victim_ips = victimIps
  const attackCount = Number(input.attack_count)
  if (Number.isFinite(attackCount) && attackCount > 0) body.attack_count = Math.round(attackCount)
  if (Array.isArray(input.disposal_operations) && input.disposal_operations.length > 0) {
    body.disposal_operations = input.disposal_operations
  }

  const created = await client.requestApi({
    method: 'POST',
    path: `/api/v1/alarms/${encodeURIComponent(alarmIds[0])}/incident`,
    body,
    signal,
  })
  const rejected = bizError(created)
  if (rejected) {
    throw new Error(`创建事件被平台拒绝 status=${rejected.status}：${rejected.message}`)
  }
  const ref = pickIncidentRef(created)
  const warnings = []

  // 可选终态流转（误报 → ignored 一步到位）；失败不否决已创建的事件，记入 warnings。
  let finalStatus
  const wanted = typeof input.final_status === 'string' ? input.final_status.trim() : ''
  if (wanted && ref.incident_id !== undefined && ref.incident_id !== null) {
    const transit = await client.requestApi({
      method: 'POST',
      path: `/api/v1/incidents/${encodeURIComponent(ref.incident_id)}/status`,
      body: { target_status: wanted },
      signal,
    }).catch((error) => ({ __failed: error }))
    if (transit && transit.__failed) {
      warnings.push(`事件已创建但状态流转失败：${transit.__failed instanceof Error ? transit.__failed.message : String(transit.__failed)}`)
    } else {
      const transitRejected = bizError(transit)
      if (transitRejected) {
        warnings.push(`事件已创建但状态流转被拒 status=${transitRejected.status}：${transitRejected.message}`)
      } else {
        finalStatus = wanted
      }
    }
  } else if (wanted) {
    warnings.push('创建响应未返回事件 id，跳过终态流转（请到平台核对）')
  }

  return {
    created: true,
    incident_id: ref.incident_id,
    incident_no: ref.incident_no,
    alarm_ids: alarmIds,
    final_status: finalStatus,
    warnings: warnings.length > 0 ? warnings : undefined,
    raw: created,
  }
}
