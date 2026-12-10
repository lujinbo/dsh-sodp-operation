// lib/redact-and-trim.js — 响应脱水器：字段截断 / 总输出预算 / 控制台深链接。
//
// 目的：编排工具（investigate / triage 等）把 5~8 次远端调用的结果合并为一次输出，
// 必须防止超大字段（如 raw_event payload）撑爆上下文。

const TRUNCATE_NOTE = (n) => `[truncated, original_length=${n}, use sodp_alarm_raw_event for full payload]`

/**
 * 截断长文本字段：保留前缀 + 明确的截断标记（含原始长度与取全文的替代工具提示）。
 * 非字符串输入原样返回（不处理）。
 */
export function truncateField(text, max = 1500) {
  if (typeof text !== 'string' || text.length <= max) return text
  return `${text.slice(0, max)}${TRUNCATE_NOTE(text.length)}`
}

/**
 * 平台 payload/raw_log 字段为 base64 编码：解码为 UTF-8 明文后再截断/展示。
 * 保守策略——形似 base64 且解码结果几乎全为可打印字符时才返回明文，
 * 否则原样返回（避免把本已是明文或二进制载荷的字段解码成乱码）。
 */
export function decodePayload(text) {
  if (typeof text !== 'string') return text
  const compact = text.trim().replace(/\s+/g, '')
  if (compact.length < 8 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(compact)) return text
  const body = compact.replace(/=+$/, '').replace(/-/g, '+').replace(/_/g, '/')
  if (body.length % 4 === 1) return text
  const padded = body + '='.repeat((4 - (body.length % 4)) % 4)
  let decoded
  try {
    decoded = Buffer.from(padded, 'base64').toString('utf8')
  } catch {
    return text
  }
  if (!decoded || decoded.includes('�')) return text
  let bad = 0
  for (const ch of decoded) {
    const code = ch.codePointAt(0)
    if (code < 0x20 && ch !== '\n' && ch !== '\r' && ch !== '\t') bad += 1
  }
  return bad / decoded.length <= 0.05 ? decoded : text
}

/**
 * 强制总输出预算：JSON 序列化超限时按「数组尾部项 → 次级字段」顺序裁剪，
 * 并附 pagination_hint 告知用户如何取更完整数据。
 *
 * 裁剪策略（保守、可预测）：
 * 1. 依次把对象里的数组截到 head 若干项（从长到短逐个动刀，直到入预算）；
 * 2. 仍超限则丢弃值最大的字符串次级字段（保留 key，值替换为占位说明）；
 * 3. 最终兜底：返回 { truncated: true, summary, pagination_hint } 骨架。
 *
 * @param {object} obj 待输出对象
 * @param {{ totalMaxKb?: number, keepArrayHead?: number }} options
 */
export function enforceBudget(obj, { totalMaxKb = 24 } = {}) {
  const totalMax = totalMaxKb * 1024
  const sizeOf = (value) => JSON.stringify(value)?.length ?? 0
  if (sizeOf(obj) <= totalMax) return obj

  let working = structuredClone(obj)

  // 阶段 1：数组截尾（按数组长度降序处理，砍到入预算为止）
  let guard = 0
  while (sizeOf(working) > totalMax && guard < 50) {
    guard += 1
    const arrays = collectArrays(working).sort((a, b) => b.length - a.length)
    const target = arrays[0]
    if (!target || target.length === 0) break
    target.length = Math.max(0, Math.floor(target.length / 2))
  }

  // 阶段 2：值最大的字符串次级字段替换为占位
  guard = 0
  while (sizeOf(working) > totalMax && guard < 50) {
    guard += 1
    const fields = collectStringFields(working).sort((a, b) => b.length - a.length)
    const target = fields[0]
    if (!target) break
    target.obj[target.key] = TRUNCATE_NOTE(target.length)
  }

  if (sizeOf(working) <= totalMax) {
    return { ...working, pagination_hint: `输出已按 ${totalMaxKb}KB 预算裁剪：可用更精确的过滤条件重查或调用单目工具取完整数据` }
  }

  // 阶段 3：兜底骨架
  return {
    truncated: true,
    summary: `结果超出 ${totalMaxKb}KB 预算，已整体折叠`,
    keys: Object.keys(obj ?? {}),
    pagination_hint: '请缩小查询范围（精确 FQL 过滤 / 更小 page_size / 分页翻页）后重试',
  }
}

function collectArrays(value, out = []) {
  if (Array.isArray(value)) {
    out.push(value)
    value.slice(0, 5).forEach((item) => collectArrays(item, out))
  } else if (value && typeof value === 'object') {
    for (const key of Object.keys(value)) collectArrays(value[key], out)
  }
  return out
}

function collectStringFields(value, out = []) {
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    for (const key of Object.keys(value)) {
      const child = value[key]
      if (typeof child === 'string' && child.length > 300) {
        out.push({ obj: value, key, length: child.length })
      } else {
        collectStringFields(child, out)
      }
    }
  } else if (Array.isArray(value)) {
    value.forEach((item) => collectStringFields(item, out))
  }
  return out
}

/**
 * 事件/告警控制台深链接。
 * 平台前端路由未实测确认前，以 hash 占位形态输出（docs/DETAIL.md 标注 TODO，卡 4.4 真机核对）。
 * @param {string} host 平台域名（无尾斜杠）
 * @param {'incident'|'alarm'} kind
 * @param {string|number} id
 */
export function webUrl(host, kind, id) {
  const base = String(host ?? '').replace(/\/+$/, '')
  const route = kind === 'alarm' ? '/#/alarm/' : '/#/incident/'
  return `${base}${route}${encodeURIComponent(String(id))}`
}
