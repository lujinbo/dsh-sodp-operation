// lib/write-policy.js — 护栏语义单一来源（MCP 子进程与 Host 插件共用同一份语义）。
//
// 词法值铁律：所有经 ${credential:REF} 注入的值必须是纯字母词法值，
// 严禁 'true'/'false'/'1'/'0'（凭据库 YAML 序列化丢引号 → 裸值解析成布尔/整数 →
// Host 端 must be a string 校验失败）。安全词法值：'readonly'/'confirm'、
// 'enabled'/'disabled'、'core'/'full'/逗号分隔域名列表。

/** 词法开关是否处于启用态（兼容历史值 'true'/'1'；仅用于读取，写入一律用 enabled/disabled）。 */
export function isEnabledLexical(value) {
  return ['enabled', 'true', '1'].includes(String(value ?? '').trim().toLowerCase())
}

/** 写模式枚举（GUI 下拉与凭据词法值共用）。 */
export const WRITE_MODES = ['readonly', 'confirm']

/** 领域预设。'full' 表示全部领域（无域过滤）。 */
export const PRESETS = ['core', 'full']

/**
 * 域定义：工具名前缀 → 领域。
 * 显式逐名覆盖优先于前缀匹配（见 overrideDomains）。
 */
export const DOMAIN_MAP = {
  core: [
    'sodp_alarm_',
    'sodp_incident_',
    'sodp_fql_',
    'sodp_intelligence_',
    'sodp_ip_profile',
    'sodp_ioc_',
    'sodp_agent_report',
    'sodp_disposal_operations',
    'sodp_knowledge_recommendations',
    'sodp_alarm_types',
    'sodp_tenant_list',
    'sodp_customer_list',
    // IDS 规则只读速查（sodp_rules_list / sodp_rules_history，均为 GET）：研判链路与
    // 控制台「检测规则」弹窗依赖，归入 core 保证默认配置可用；写工具仍受 writeMode 门禁。
    'sodp_rules_',
  ],
  asset_log: [
    'sodp_customer_',
    'sodp_tenant_',
    'sodp_device_',
    'sodp_log_source_',
    'sodp_model_',
    'sodp_parser_rule_',
  ],
  ids_rule: [
    'sodp_rule_categories',
    'sodp_lua_scripts',
  ],
  bi_report_ops: [
    'sodp_bi_',
    'sodp_report_',
    'sodp_worker_',
    'sodp_monitor_',
  ],
}

/** 领域标签（可 JSON 序列化，供 GUI 下拉透传；client 无法 import lib 时也直接拷贝同语义）。 */
export const DOMAIN_LABELS = {
  core: '核心研判（告警 / 事件 / FQL / 情报）',
  asset_log: '资产与日志源（客户 / 租户 / 设备 / 日志源 / 模型 / 解析规则）',
  ids_rule: 'IDS 规则（规则库 / 分类 / Lua 脚本）',
  bi_report_ops: 'BI 报表与运维（图表 / 报告 / worker / 监控）',
}

/** 逐名覆盖：显式工具名 → 领域（优先级高于前缀匹配）。 */
const overrideDomains = {
  // core 前缀 sodp_incident_ / sodp_alarm_ 已覆盖；
  // asset_log 的 sodp_customer_ / sodp_tenant_ 前缀更具体，
  // 但 sodp_customer_list / sodp_tenant_list 被规划为 core（研判高频清单类），
  // 且 core 前缀 'sodp_alarm_' 与 asset_log 无冲突。此处仅列真正需要逐名仲裁的：
  'sodp_customer_list': 'core',
  'sodp_tenant_list': 'core',
  'sodp_ip_profile': 'core',
  'sodp_agent_report': 'core',
  'sodp_disposal_operations': 'core',
  'sodp_knowledge_recommendations': 'core',
  'sodp_alarm_types': 'core',
}

/**
 * 解析逗号分隔的域配置串 → 有效域集合。
 * - 'full'（单独出现）→ 全部领域；
 * - 未知词忽略（返回告警列表，便于调用方记录）；
 * - 空/非法输入 → 默认 ['core']。
 * @param {string|undefined} raw 配置串，如 'core' / 'full' / 'core,ids_rule'
 * @returns {{ domains: string[], warnings: string[] }}
 */
export function resolveDomains(raw) {
  const warnings = []
  const text = String(raw ?? '').trim().toLowerCase()
  if (!text) return { domains: ['core'], warnings }

  const words = text.split(',').map((w) => w.trim()).filter(Boolean)
  if (words.includes('full')) return { domains: ['full'], warnings }

  const valid = words.filter((w) => {
    if (w === 'core' || Object.prototype.hasOwnProperty.call(DOMAIN_MAP, w)) return true
    warnings.push(`unknown domain word ignored: ${w}`)
    return false
  })

  if (valid.length === 0) return { domains: ['core'], warnings }
  return { domains: valid, warnings }
}

/** 写操作远端工具名清单（本插件本地新增的写工具也在其中）。 */
export const WRITE_TOOLS = [
  'sodp_incident_append_narrative',
  'sodp_incident_change_name',
  'sodp_incident_change_level',
  'sodp_incident_update_disposal_operations',
  'sodp_incident_update_status',
  'sodp_alarm_update_status',
  // 本地工具（直调平台 REST，不经网关执行器）：
  'sodp_incident_create',
  'sodp_incident_create_from_alarm',
  'sodp_incident_append_alarms',
]

/** 判断是否写操作工具。 */
export function isWriteTool(name) {
  return WRITE_TOOLS.includes(name)
}

/** 判定工具所属领域；未匹配任何前缀/覆盖时返回 undefined。 */
export function domainOfTool(name) {
  const n = String(name ?? '')
  if (Object.prototype.hasOwnProperty.call(overrideDomains, n)) return overrideDomains[n]
  for (const [domain, prefixes] of Object.entries(DOMAIN_MAP)) {
    for (const prefix of prefixes) {
      if (n.startsWith(prefix)) return domain
    }
  }
  return undefined
}

/**
 * 工具是否在当前策略下暴露。
 * - 域过滤：domains 含 'full' → 放行所有已知域与未知域（透传未归类工具，
 *   保持远端目录动态下发优势）；否则只放行命中所选域的工具；
 * - 写门禁：writeMode !== 'confirm' 时写工具一律不暴露。
 * @param {string} name 工具名
 * @param {{ writeMode?: string, domains?: string[] }} policy
 */
export function isToolExposed(name, { writeMode, domains } = {}) {
  const mode = String(writeMode ?? 'readonly').trim().toLowerCase()
  if (isWriteTool(name) && mode !== 'confirm') return false

  const selected = Array.isArray(domains) ? domains.map((d) => String(d).trim().toLowerCase()) : ['core']
  if (selected.includes('full')) return true

  const domain = domainOfTool(name)
  if (domain === undefined) return false
  return selected.includes(domain)
}
