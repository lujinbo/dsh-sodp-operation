// lib/tools/export-report.js — sodp_export_incident_report：事件取证报告落盘。
//
// 安全（LOOP_ENGINEERING 卡 3.3）：
// - path.resolve 后必须位于 process.cwd()（工作区）内，拒绝 `..` 越界；
// - 目标已存在且未 overwrite → 报错；
// - isConcurrencySafe = false（写文件，串行执行）。
//
// 复用 investigate 管线，按应急复盘模板渲染六大节：
// 事件概览 / 五元组与资产范围 / 攻击时间线 / IOC 定性 / 已执行处置 / 加固建议。

import { resolve, sep } from 'node:path'
import { writeFile, mkdir } from 'node:fs/promises'
import { dirname } from 'node:path'
import { runInvestigateIncident } from './investigate.js'

const LEVEL_NAMES = { 1: '严重', 2: '高危', 3: '中危', 4: '低危' }

/** 工作区约束：解析后路径必须位于 cwd 内。返回绝对路径或抛错。 */
export function resolveWorkspacePath(outputPath, cwd = process.cwd()) {
  const workspaceRoot = resolve(cwd)
  const target = resolve(workspaceRoot, String(outputPath ?? '').trim())
  if (target !== workspaceRoot && !target.startsWith(workspaceRoot + sep)) {
    throw new Error(`sodp_export_incident_report 安全拒绝：output_path 必须位于当前工作区内（${workspaceRoot}），不得越界`)
  }
  if (target === workspaceRoot) {
    throw new Error('sodp_export_incident_report 安全拒绝：output_path 不能是工作区根目录本身')
  }
  return target
}

function levelName(level) {
  if (level && typeof level === 'object') return `${level.level ?? '?'}（${level.name ?? '未知'}）`
  if (LEVEL_NAMES[Number(level)]) return `${level}（${LEVEL_NAMES[Number(level)]}）`
  return String(level ?? '未知')
}

function fmtTime(value) {
  return value === undefined || value === null || value === '' ? '未记录' : String(value)
}

/** 渲染 Markdown 应急复盘报告（六大节）。 */
export function renderMarkdownReport(data) {
  const s = data.incident_summary ?? {}
  const timeline = data.alarm_timeline ?? []
  const iocs = data.ioc_intelligence ?? []
  const narratives = data.history?.narratives ?? []
  const ops = data.history?.operation_logs ?? []
  const recs = data.recommendations ?? []

  const lines = []
  lines.push(`# 事件取证报告：${s.incident_name ?? s.incident_no ?? s.incident_id}`)
  lines.push('')
  lines.push(`> 生成时间：${new Date().toISOString()}　|　事件 ID：${s.incident_id}${s.incident_no ? `　|　事件编号：${s.incident_no}` : ''}`)
  lines.push('')

  // 一、事件概览
  lines.push('## 一、事件概览')
  lines.push('')
  lines.push(`- **等级**：${levelName(s.level)}`)
  lines.push(`- **状态**：${s.status ?? '未记录'}`)
  lines.push(`- **发生时间**：${fmtTime(s.incident_time)}`)
  lines.push(`- **最近更新**：${fmtTime(s.updated_at)}`)
  lines.push(`- **关联告警数**：${s.alarm_count ?? '未记录'}`)
  if (s.system_name) lines.push(`- **影响系统**：${s.system_name}`)
  if (s.web_url) lines.push(`- **控制台**：${s.web_url}`)
  if (s.description) lines.push(`- **描述**：${String(s.description).slice(0, 600)}`)
  lines.push('')

  // 二、五元组与资产范围
  lines.push('## 二、五元组与资产范围')
  lines.push('')
  const attackers = Array.isArray(s.attacker_ips) ? s.attacker_ips : []
  const victims = Array.isArray(s.victim_ips) ? s.victim_ips : []
  lines.push(`- **攻击源 IP**：${attackers.length ? attackers.join('、') : '未记录'}`)
  lines.push(`- **受害 IP**：${victims.length ? victims.join('、') : '未记录'}`)
  const timelineIps = [...new Set(timeline.flatMap((a) => [a?.src_ip, a?.dst_ip]).filter(Boolean))]
  if (timelineIps.length) lines.push(`- **时间线涉及 IP**：${timelineIps.join('、')}`)
  if (s.customer_id !== undefined) lines.push(`- **租户/客户**：${s.customer_id}`)
  lines.push('')

  // 三、攻击时间线
  lines.push('## 三、攻击时间线')
  lines.push('')
  if (timeline.length === 0) {
    lines.push('（无关联告警记录）')
  } else {
    lines.push('| 时间 | 告警 | 威胁等级 | 攻击阶段 | 结果 | 源 IP | 目的 IP | 处置 |')
    lines.push('| --- | --- | --- | --- | --- | --- | --- | --- |')
    for (const a of timeline) {
      lines.push(`| ${fmtTime(a?.alarm_time)} | ${a?.alarm_name ?? '-'} | ${levelName(a?.threat_level)} | ${a?.attack_stage ?? '-'} | ${a?.attack_outcome ?? '-'} | ${a?.src_ip ?? '-'} | ${a?.dst_ip ?? '-'} | ${a?.disposition_status ?? '-'} |`)
    }
  }
  lines.push('')

  // 四、IOC 定性
  lines.push('## 四、IOC 定性')
  lines.push('')
  if (!iocs.length) {
    lines.push('（本次研判未提取到可富化的公网 IOC）')
  } else {
    for (const entry of iocs) {
      const intel = entry.intelligence
      const verdict = intel?.found
        ? `**命中**：${intel.threat_name ?? '未知威胁'}（severity=${intel.severity ?? '?'}${intel.source ? `, source=${intel.source}` : ''}）`
        : '情报库未命中'
      lines.push(`- \`${entry.ip}\`：${verdict}`)
      if (entry.ip_profile) {
        lines.push(`  - 画像：攻击次数=${entry.ip_profile.attack_count ?? '?'}，首次=${fmtTime(entry.ip_profile.first_seen)}，最近=${fmtTime(entry.ip_profile.last_seen)}`)
      }
    }
  }
  lines.push('')

  // 五、已执行处置
  lines.push('## 五、已执行处置')
  lines.push('')
  if (ops.length === 0 && narratives.length === 0) {
    lines.push('（事件无操作日志与研判记录）')
  } else {
    if (narratives.length) {
      lines.push('### 研判记录')
      for (const n of narratives) lines.push(`- [${n.narrative_type ?? '记录'}] ${fmtTime(n.created_at)} ${n.operator ? `(${n.operator})` : ''}：${n.content}`)
      lines.push('')
    }
    if (ops.length) {
      lines.push('### 操作日志')
      for (const o of ops) lines.push(`- ${fmtTime(o.created_at)} ${o.operator ? `(${o.operator})` : ''} ${o.action ?? '操作'}：${o.detail}`)
      lines.push('')
    }
  }

  // 六、加固建议
  lines.push('## 六、加固建议')
  lines.push('')
  if (recs.length) {
    for (const r of recs) lines.push(`- **${r.title ?? '建议'}**：${r.summary ?? ''}${r.url ? `（${r.url}）` : ''}`)
  } else {
    lines.push('（知识库未返回针对性建议；可参考：封锁恶意攻击源、对受害主机取证排查、修补对应攻击面的规则与策略）')
  }
  if (data.partial_errors?.length) {
    lines.push('')
    lines.push('---')
    lines.push(`> 注：本次研判有 ${data.partial_errors.length} 个子查询失败（${data.partial_errors.map((e) => e.stage).join('、')}），以上内容可能不完整。`)
  }
  lines.push('')
  return lines.join('\n')
}

/**
 * 卡 3.3：sodp_export_incident_report。
 * @param {object} args { incident_id, output_path, format?='markdown'|'json', overwrite?=false }
 * @param {{ client, domain, signal?, cwd? }} env
 */
export async function runExportIncidentReport(args, env) {
  const incidentId = args.incident_id
  if (incidentId === undefined || incidentId === null || incidentId === '') {
    throw new Error('sodp_export_incident_report 失败：incident_id 必填')
  }
  const outputPath = String(args.output_path ?? '').trim()
  if (!outputPath) throw new Error('sodp_export_incident_report 失败：output_path 必填')
  const format = ['markdown', 'json'].includes(String(args.format)) ? String(args.format) : 'markdown'
  // 宽容布尔解析（部分路由把 boolean 参数序列化成字符串 "true"/"1"）
  const overwriteRaw = args.overwrite
  const overwrite = overwriteRaw === true
    || (typeof overwriteRaw === 'string' && ['true', '1', 'yes'].includes(overwriteRaw.trim().toLowerCase()))

  const target = resolveWorkspacePath(outputPath, env.cwd)

  // 已存在且未 overwrite → 报错
  if (!overwrite) {
    try {
      const { stat } = await import('node:fs/promises')
      const info = await stat(target)
      if (info.isFile()) {
        throw new Error(`sodp_export_incident_report 失败：目标已存在 ${target}（如需覆盖请传 overwrite=true）`)
      }
    } catch (error) {
      if (error instanceof Error && error.message.includes('目标已存在')) throw error
      // ENOENT = 不存在 → 继续正常写
    }
  }

  // 复用 investigate 管线
  const data = await runInvestigateIncident({ incident_id: incidentId }, { client: env.client, domain: env.domain, signal: env.signal })

  let content
  let suggestedName
  if (format === 'json') {
    content = JSON.stringify(data, null, 2)
    suggestedName = `incident-${incidentId}-report.json`
  } else {
    content = renderMarkdownReport(data)
    suggestedName = `incident-${incidentId}-report.md`
  }

  await mkdir(dirname(target), { recursive: true })
  await writeFile(target, content, 'utf8')

  return {
    written: target,
    format,
    bytes: Buffer.byteLength(content, 'utf8'),
    sections: format === 'markdown'
      ? ['事件概览', '五元组与资产范围', '攻击时间线', 'IOC 定性', '已执行处置', '加固建议']
      : undefined,
    partial_errors: data.partial_errors,
    suggested_name: suggestedName,
  }
}
