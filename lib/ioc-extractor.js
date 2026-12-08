// lib/ioc-extractor.js — IOC 提取与判型。
// IPv4/IPv6、域名、URL、MD5/SHA1/SHA256；剔除私网/回环/链路本地/组播地址。

const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g
const IPV6_RE = /\b(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{1,4}\b|\b(?:[A-Fa-f0-0]{1,4}:){1,7}:(?::[A-Fa-f0-9]{1,4}){1,6}\b|\b::(?:[A-Fa-f0-9]{1,4}:){0,5}[A-Fa-f0-9]{1,4}\b|\b::1\b|\b::\b/g
const DOMAIN_RE = /\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{2,59})\b/g
const URL_RE = /\bhttps?:\/\/[^\s"'<>()\[\]]+/gi
const MD5_RE = /\b[a-fA-F0-9]{32}\b/g
const SHA1_RE = /\b[a-fA-F0-9]{40}\b/g
const SHA256_RE = /\b[a-fA-F0-9]{64}\b/g

/** 判定 IPv4 是否公网（剔 RFC1918/回环/链路本地/组播/保留/广播）。 */
export function isPublicIp(ip) {
  if (typeof ip !== 'string') return false
  const match = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/)
  if (!match) return isPublicIpv6(ip)
  const parts = match.slice(1, 5).map(Number)
  if (parts.some((p) => p > 255)) return false
  const [a, b] = parts
  if (a === 10) return false                     // RFC1918
  if (a === 172 && b >= 16 && b <= 31) return false // RFC1918
  if (a === 192 && b === 168) return false       // RFC1918
  if (a === 127) return false                    // loopback
  if (a === 169 && b === 254) return false       // link-local
  if (a >= 224) return false                     // multicast/reserved/broadcast (224-255)
  if (a === 0) return false                      // this-network
  if (a === 100 && b >= 64 && b <= 127) return false // CGNAT
  if (a === 198 && (b === 18 || b === 19)) return false // benchmark
  return true
}

function isPublicIpv6(ip) {
  const value = String(ip).toLowerCase()
  if (!/^[0-9a-f:]+$/.test(value)) return false
  if (value === '::' || value === '::1') return false             // unspecified / loopback
  if (value.startsWith('fe80:')) return false                     // link-local
  if (value.startsWith('fc') || value.startsWith('fd')) return false // ULA
  if (value.startsWith('ff')) return false                        // multicast
  if (value.startsWith('2') || value.startsWith('3')) return true // global unicast (2000::/3)
  return false                                                    // 其余（含 v4-mapped 等）保守不提取
}

/** 单一值判型：ip / domain / url / md5 / sha1 / sha256 / internal_ip / unknown。 */
export function classifyIoc(value) {
  const text = String(value ?? '').trim()
  if (!text) return { value: text, type: 'unknown' }
  if (/^https?:\/\//i.test(text)) return { value: text, type: 'url' }
  if (IPV4_RE.test(text) && text.match(/^(\d{1,3}\.){3}\d{1,3}$/)) {
    IPV4_RE.lastIndex = 0
    return { value: text, type: isPublicIp(text) ? 'ip' : 'internal_ip' }
  }
  IPV4_RE.lastIndex = 0
  if (isIpv6Literal(text)) return { value: text, type: isPublicIpv6(text) ? 'ip' : 'internal_ip' }
  if (/^[a-fA-F0-9]{64}$/.test(text)) return { value: text.toLowerCase(), type: 'sha256' }
  if (/^[a-fA-F0-9]{40}$/.test(text)) return { value: text.toLowerCase(), type: 'sha1' }
  if (/^[a-fA-F0-9]{32}$/.test(text)) return { value: text.toLowerCase(), type: 'md5' }
  if (isDomainLiteral(text)) return { value: text.toLowerCase(), type: 'domain' }
  return { value: text, type: 'unknown' }
}

function isIpv6Literal(text) {
  if (!/^[0-9a-fA-F:]+$/.test(text) || !text.includes(':')) return false
  const hexGroups = text.split(':')
  // 纯「数字:数字」形态（HH:MM:SS 时间戳、比例值）不是 IPv6：IPv6 全称形态
  // 至少 3 组且非全纯数字，或压缩形态（::）。
  if (!text.includes('::')) {
    if (hexGroups.length < 3) return false
    if (hexGroups.every((g) => /^\d*$/.test(g))) return false
  }
  return text.replace(/:/g, '').length >= 2
}

function isDomainLiteral(text) {
  return /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{2,59})$/.test(text)
}

/**
 * 从文本提取 IOC。
 * @param {string} text 输入文本（日志/告警 payload/事件描述）
 * @param {{ max?: number, publicOnly?: boolean }} options
 *   - max：最多提取条数（先到先得，IP 优先级最高）；
 *   - publicOnly：true 时私网 IP 标为 internal_ip 且默认保留在结果尾部（供排查参考）。
 * @returns {Array<{ value: string, type: string }>} 去重结果
 */
export function extractIocs(text, { max = 30, publicOnly = true } = {}) {
  const input = String(text ?? '')
  const seen = new Set()
  const out = []

  const push = (value, type) => {
    if (out.length >= max) return
    const key = `${type}:${value.toLowerCase()}`
    if (seen.has(key)) return
    seen.add(key)
    out.push({ value, type })
  }

  // 顺序：URL（含 host，避免拆出重复 IP/域名）→ IPv6 → IPv4 → 域名 → 哈希
  const urls = input.match(URL_RE) ?? []
  for (const url of urls) push(url.replace(/[.,;:]+$/, ''), 'url')

  const ipv6s = input.match(IPV6_RE) ?? []
  for (const ip of ipv6s) {
    if (!isIpv6Literal(ip)) continue // 时间戳 HH:MM:SS 等伪匹配剔除
    const type = isPublicIpv6(ip) ? 'ip' : 'internal_ip'
    if (type === 'internal_ip' && publicOnly) push(ip.toLowerCase(), 'internal_ip')
    else if (type === 'ip') push(ip.toLowerCase(), 'ip')
  }

  const ipv4s = input.match(IPV4_RE) ?? []
  for (const ip of ipv4s) {
    const type = isPublicIp(ip) ? 'ip' : 'internal_ip'
    if (type === 'ip') push(ip, 'ip')
    else if (publicOnly) push(ip, 'internal_ip')
  }

  const domains = input.match(DOMAIN_RE) ?? []
  for (const domain of domains) {
    const lower = domain.toLowerCase()
    // URL 已覆盖的 host 不重复提取
    if (urls.some((u) => u.toLowerCase().includes(lower))) continue
    push(lower, 'domain')
  }

  for (const hash of input.match(SHA256_RE) ?? []) push(hash.toLowerCase(), 'sha256')
  for (const hash of input.match(SHA1_RE) ?? []) push(hash.toLowerCase(), 'sha1')
  for (const hash of input.match(MD5_RE) ?? []) push(hash.toLowerCase(), 'md5')

  return out
}
