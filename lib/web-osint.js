// lib/web-osint.js — osint_lookup 模型工具执行器（免 Key 公开 OSINT）。
//
// generateLlmVerdict 的 agentic 循环里模型经 tool-call 调用本模块联网查证。
// 真正免认证端点（2024 后 abuse.ch API 需免费 Auth-Key，保留为可选注入）：
//   - ip     → Shodan InternetDB(端口/漏洞/标签) + ipinfo(归属/ASN) + BGPView(前缀)
//              + RDAP(注册归属) + Robtex(passiveDNS/ASN) + Tor 出口表
//              + URLhaus/ThreatFox（有 auth_key 时启用）
//   - domain → DoH(A/NS/TXT) + crt.sh + CertSpotter(证书透明度) + bufferover(passiveDNS)
//              + URLhaus/ThreatFox（可选）
//   - url    → URLhaus(urlinfo，可选 auth_key) + DoH(host A)
//   - hash   → MalwareBazaar/ThreatFox（可选 auth_key）+ CIRCL hashlookup + Cymru DoH-TXT
//   - dns    → dns.google/resolve 任意类型（含 Cymru 反查）
// 每个查询 ~10s 超时，整批并发；结果脱水 ≤4KB 喂回模型；源失败不抛。
// abuse.ch 端点：env.abuseKey 非空时附带 Auth-Key 头查询，否则跳过（401 不记错）。

const PER_QUERY_TIMEOUT_MS = 10000
const RESULT_MAX_CHARS = 3800

const OSINT_UA = { 'User-Agent': 'dsh-sodp-osint/1.0' }

function qsignal(signal) {
  return signal ? AbortSignal.any([signal, AbortSignal.timeout(PER_QUERY_TIMEOUT_MS)])
                : AbortSignal.timeout(PER_QUERY_TIMEOUT_MS)
}

async function getJson(fetchImpl, url, signal, extraHeaders) {
  const r = await fetchImpl(url, { signal: qsignal(signal), headers: { ...OSINT_UA, ...extraHeaders } })
  if (!r.ok) throw new Error(`HTTP ${r.status}`)
  const text = await r.text()
  try { return JSON.parse(text) } catch { return { raw: text.slice(0, 300) } }
}

async function getText(fetchImpl, url, signal) {
  const r = await fetchImpl(url, { signal: qsignal(signal), headers: OSINT_UA })
  if (!r.ok) throw new Error(`HTTP ${r.status}`)
  return r.text()
}

async function postJson(fetchImpl, url, body, signal, extraHeaders) {
  const r = await fetchImpl(url, {
    method: 'POST',
    signal: qsignal(signal),
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...OSINT_UA, ...extraHeaders },
    body,
  })
  if (!r.ok) throw new Error(`HTTP ${r.status}`)
  return r.json()
}

const pick = (r, fn) => r.status === 'fulfilled' ? fn(r.value) : undefined
const rejections = (rs) => rs.filter(r => r.status === 'rejected').map(r => String(r.reason).slice(0, 80))

// ---- 各数据源归一化（只留定性有用字段） ----

function shrinkIpInfo(d) {
  if (!d || typeof d !== 'object') return undefined
  if (d.error) return { error: d.error.message ?? d.error.title ?? 'ipinfo hata' }
  const out = {}
  for (const k of ['country', 'region', 'city', 'org', 'hostname', 'loc', 'timezone', 'anycast', 'bogon']) {
    if (d[k] !== undefined) out[k] = d[k]
  }
  return Object.keys(out).length ? out : undefined
}

function shrinkInternetdb(d) {
  if (!d || typeof d !== 'object' || d.detail === 'No information available') return undefined
  const out = {}
  if (d.ip) out.ip = d.ip
  if (Array.isArray(d.ports) && d.ports.length) out.ports = d.ports.slice(0, 20)
  if (Array.isArray(d.vulns) && d.vulns.length) out.vulns = d.vulns.slice(0, 10)
  if (Array.isArray(d.tags) && d.tags.length) out.tags = d.tags
  if (Array.isArray(d.hostnames) && d.hostnames.length) out.hostnames = d.hostnames.slice(0, 10)
  if (Array.isArray(d.cpes) && d.cpes.length) out.cpes = d.cpes.slice(0, 10)
  return Object.keys(out).length ? out : undefined
}

function shrinkBgp(d) {
  const data = d?.data
  if (!data) return undefined
  const out = {}
  if (data.asn) out.asn = { number: data.asn.number, name: data.asn.name, country: data.asn.country_short }
  if (data.prefix) out.prefix = { prefix: data.prefix.prefix, name: data.prefix.name, desc: data.prefix.description }
  if (data.rir_allocation) out.rir = { rir: data.rir_allocation.rir_name, ip: data.rir_allocation.ip }
  return Object.keys(out).length ? out : undefined
}

function shrinkRdap(d) {
  if (!d || typeof d !== 'object' || d.errorCode) return undefined
  const out = {}
  if (d.name) out.name = d.name
  if (d.country) out.country = d.country
  if (d.handle) out.handle = d.handle
  if (d.startAddress && d.endAddress) out.range = `${d.startAddress}-${d.endAddress}`
  if (Array.isArray(d.entities)) {
    const ent = d.entities[0]
    if (ent?.vcardArray?.[1]) {
      const fn = ent.vcardArray[1].find(v => v[0] === 'fn')
      if (fn) out.entity = fn[3]
    }
    if (!out.entity && ent?.handle) out.entity = ent.handle
  }
  if (Array.isArray(d.events)) {
    const reg = d.events.find(e => e.eventAction === 'registration')
    if (reg) out.registered = reg.eventDate
  }
  return Object.keys(out).length ? out : undefined
}

function shrinkRobtex(d) {
  if (!d || typeof d !== 'object') return undefined
  const out = {}
  if (d.status === 'ok' || d.as) {
    if (d.as) out.asn = { number: d.as, name: d.asname }
    if (d.bgproute) out.route = d.bgproute
    if (d.routedesc) out.route_desc = d.routedesc
    if (d.country) out.country = d.country
    if (d.city) out.city = d.city
    if (d.whoisdesc) out.whois = String(d.whoisdesc).slice(0, 200)
    if (Array.isArray(d.pdns) && d.pdns.length) out.pdns = d.pdns.slice(0, 10)
    if (Array.isArray(d.act) && d.act.length) out.active_dns = d.act.slice(0, 10).map(x => x.o ?? x)
  }
  return Object.keys(out).length ? out : undefined
}

function shrinkTorList(text, ip) {
  if (typeof text !== 'string' || !text.trim()) return undefined
  return { is_tor_exit: text.split('\n').some(l => l.trim() === ip) }
}

function shrinkUrlhausHost(d) {
  if (!d || d.query_status !== 'ok') return undefined
  const out = { query_status: d.query_status, url_count: d.url_count }
  if (d.blacklists) out.blacklists = d.blacklists
  if (d.tags) out.tags = d.tags
  if (Array.isArray(d.urls)) {
    out.urls = d.urls.slice(0, 5).map(u => ({
      url: String(u.url ?? '').slice(0, 120),
      status: u.url_status,
      threat: u.threat,
      tags: u.tags,
      date_added: u.date_added,
    }))
  }
  return out
}

function shrinkUrlhausUrl(d) {
  if (!d || d.query_status !== 'ok') return undefined
  return {
    query_status: d.query_status, url_status: d.url_status, threat: d.threat,
    host: d.host, date_added: d.date_added, last_online: d.last_online,
    tags: d.tags, payload_status: d.payload_status, reporter: d.reporter,
    blacklists: d.blacklists,
  }
}

function shrinkThreatfox(d) {
  if (!d || d.query_status !== 'ok' || !Array.isArray(d.data)) return undefined
  return {
    query_status: d.query_status,
    hits: d.data.slice(0, 5).map(h => ({
      ioc: h.ioc, ioc_type: h.ioc_type, threat_type: h.threat_type,
      malware: h.malware, malware_alias: h.malware_alias,
      confidence: h.confidence_level, first_seen: h.first_seen, last_seen: h.last_seen,
      tags: h.tags, reporter: h.reporter,
    })),
    hit_count: d.data.length,
  }
}

function shrinkMb(d) {
  if (!d || d.query_status !== 'ok' || !Array.isArray(d.data) || !d.data.length) return undefined
  const h = d.data[0]
  return {
    query_status: d.query_status,
    sha256: h.sha256_hash, file_name: h.file_name, file_type: h.file_type,
    signature: h.signature, first_seen: h.first_seen, last_seen: h.last_seen,
    tags: h.tags, delivery_method: h.delivery_method, origin_country: h.origin_country,
    intelligence: h.intelligence,
  }
}

function shrinkHashlookup(d) {
  if (!d || typeof d !== 'object' || /^Non existing/.test(String(d.message ?? ''))) return undefined
  const out = {}
  for (const k of ['FileName', 'FileSize', 'MD5', 'SHA-1', 'SHA-256', 'KnownMalicious', 'source', 'trust', 'OS', 'mimetype']) {
    if (d[k] !== undefined) out[k] = d[k]
  }
  if (d['RDS:package']) out.rds_package = d['RDS:package']
  if (d.children) out.children_count = d.children.length
  if (d.parents) out.parents_count = d.parents.length
  return Object.keys(out).length ? out : undefined
}

function shrinkDoh(d) {
  if (!d || typeof d !== 'object') return undefined
  const out = { status: d.Status, ad: d.AD }
  if (Array.isArray(d.Answer)) {
    out.answers = d.Answer.slice(0, 8).map(a => ({ name: a.name, type: a.type, ttl: a.TTL, data: String(a.data ?? '').slice(0, 120) }))
  }
  if (Array.isArray(d.Authority)) {
    out.authority = d.Authority.slice(0, 3).map(a => ({ type: a.type, data: String(a.data ?? '').slice(0, 80) }))
  }
  return out
}

function shrinkCrtSh(d) {
  if (!Array.isArray(d) || !d.length) return undefined
  const names = new Set()
  for (const c of d.slice(0, 60)) {
    for (const n of String(c.name_value ?? '').split('\n')) if (n) names.add(n)
  }
  const list = [...names].filter(n => !n.startsWith('*')).slice(0, 15)
  return { cert_count: d.length, subdomains: list }
}

function shrinkCertspotter(d) {
  if (!Array.isArray(d) || !d.length) return undefined
  const names = new Set()
  for (const c of d.slice(0, 80)) {
    if (Array.isArray(c.dns_names)) for (const n of c.dns_names) names.add(n)
  }
  return { cert_count: d.length, subdomains: [...names].slice(0, 15) }
}

function shrinkBufferover(d) {
  const fdns = d?.FDNS_A
  if (!Array.isArray(fdns) || !fdns.length) return undefined
  return {
    fdns_count: fdns.length,
    records: fdns.slice(0, 10).map(r => String(r).slice(0, 100)),
  }
}

function isPrivateIp(ip) {
  return /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|169\.254\.|0\.|255\.|::1$|f[cd])/.test(ip)
}

// ---- kind 分发：并发批查询，全 allSettled（单源失败不拖垮整批） ----

async function lookupIp(fetchImpl, ip, signal, abuseKey) {
  if (isPrivateIp(ip)) return { note: '内网/保留地址，外部 OSINT 不适用' }
  const jobs = [
    getJson(fetchImpl, `https://internetdb.shodan.io/${encodeURIComponent(ip)}`, signal),
    getJson(fetchImpl, `https://ipinfo.io/${encodeURIComponent(ip)}/json`, signal),
    getJson(fetchImpl, `https://api.bgpview.io/ip/${encodeURIComponent(ip)}`, signal),
    getJson(fetchImpl, `https://rdap.arin.net/registry/ip/${encodeURIComponent(ip)}`, signal),
    getJson(fetchImpl, `https://freeapi.robtex.com/ipquery/${encodeURIComponent(ip)}`, signal),
    getText(fetchImpl, 'https://check.torproject.org/torbulkexitlist', signal),
  ]
  if (abuseKey) {
    const hdr = { 'Auth-Key': abuseKey }
    jobs.push(
      postJson(fetchImpl, 'https://urlhaus-api.abuse.ch/v1/host/', `host=${encodeURIComponent(ip)}`, signal, hdr),
      postJson(fetchImpl, 'https://threatfox-api.abuse.ch/api/v1/', JSON.stringify({ query: 'search_ioc', search_term: ip }), signal, { 'Content-Type': 'application/json', ...hdr }),
    )
  }
  const [idbs, ipinfo, bgp, rdap, robtex, tor, urlhaus, threatfox] = await Promise.allSettled(jobs)
  const out = {
    internetdb: pick(idbs, shrinkInternetdb),
    ipinfo: pick(ipinfo, shrinkIpInfo),
    bgpview: pick(bgp, shrinkBgp),
    rdap: pick(rdap, shrinkRdap),
    robtex: pick(robtex, shrinkRobtex),
    tor: pick(tor, (t) => shrinkTorList(t, ip)),
  }
  if (abuseKey) {
    out.urlhaus_host = pick(urlhaus, shrinkUrlhausHost)
    out.threatfox = pick(threatfox, shrinkThreatfox)
  }
  const errs = rejections([idbs, ipinfo, bgp, rdap, robtex, tor])
  if (errs.length) out.source_errors = errs
  return out
}

async function lookupDomain(fetchImpl, domain, signal, abuseKey) {
  const d = encodeURIComponent(domain)
  const jobs = [
    getJson(fetchImpl, `https://dns.google/resolve?name=${d}&type=A`, signal),
    getJson(fetchImpl, `https://dns.google/resolve?name=${d}&type=NS`, signal),
    getJson(fetchImpl, `https://dns.google/resolve?name=${d}&type=TXT`, signal),
    getJson(fetchImpl, `https://crt.sh/?q=${d}&output=json`, signal),
    getJson(fetchImpl, `https://api.certspotter.com/v1/issuances?domain=${d}&include_subdomains=true&expand=dns_names`, signal),
    getJson(fetchImpl, `https://dns.bufferover.run/dns?q=${d}`, signal),
  ]
  if (abuseKey) {
    const hdr = { 'Auth-Key': abuseKey }
    jobs.push(
      postJson(fetchImpl, 'https://urlhaus-api.abuse.ch/v1/host/', `host=${d}`, signal, hdr),
      postJson(fetchImpl, 'https://threatfox-api.abuse.ch/api/v1/', JSON.stringify({ query: 'search_ioc', search_term: domain }), signal, { 'Content-Type': 'application/json', ...hdr }),
    )
  }
  const [dnsA, dnsNs, dnsTxt, crtsh, certsp, bov, urlhaus, threatfox] = await Promise.allSettled(jobs)
  const out = {
    dns_a: pick(dnsA, shrinkDoh),
    dns_ns: pick(dnsNs, shrinkDoh),
    dns_txt: pick(dnsTxt, shrinkDoh),
    crt_sh: pick(crtsh, shrinkCrtSh),
    certspotter: pick(certsp, shrinkCertspotter),
    passive_dns: pick(bov, shrinkBufferover),
  }
  if (abuseKey) {
    out.urlhaus_host = pick(urlhaus, shrinkUrlhausHost)
    out.threatfox = pick(threatfox, shrinkThreatfox)
  }
  const errs = rejections([dnsA, dnsNs, dnsTxt, crtsh, certsp, bov])
  if (errs.length) out.source_errors = errs
  return out
}

async function lookupUrl(fetchImpl, url, signal, abuseKey) {
  const host = (() => { try { return new URL(url).hostname } catch { return undefined } })()
  const jobs = []
  if (abuseKey) {
    const hdr = { 'Auth-Key': abuseKey }
    jobs.push(
      postJson(fetchImpl, 'https://urlhaus-api.abuse.ch/v1/url/', `url=${encodeURIComponent(url)}`, signal, hdr),
      postJson(fetchImpl, 'https://threatfox-api.abuse.ch/api/v1/', JSON.stringify({ query: 'search_ioc', search_term: url }), signal, { 'Content-Type': 'application/json', ...hdr }),
    )
  }
  if (host) {
    jobs.push(getJson(fetchImpl, `https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`, signal))
  }
  const [urlhaus, threatfox, dnsHost] = await Promise.allSettled(jobs)
  const out = {}
  if (abuseKey) {
    out.urlhaus_url = pick(urlhaus, shrinkUrlhausUrl)
    out.threatfox = pick(threatfox, shrinkThreatfox)
  }
  if (host) {
    out.host = host
    out.host_dns = pick(dnsHost, shrinkDoh)
  }
  const errs = rejections(jobs)
  if (errs.length) out.source_errors = errs
  return out
}

const HASH_ALGOS = { 32: 'md5', 40: 'sha1', 64: 'sha256' }

function shrinkCymru(d) {
  const answers = d?.Answer
  if (!Array.isArray(answers) || !answers.length) return undefined
  const txt = answers.map(a => String(a.data ?? '').replace(/"/g, '')).join(' | ')
  // Team Cymru 格式：epoch | detection% | 已知名称
  const parts = txt.split('|').map(s => s.trim())
  const out = { raw: txt.slice(0, 200) }
  if (parts.length >= 2) out.detection = parts[1]
  if (parts.length >= 3) out.names = parts.slice(2).join(' | ')
  return out
}

async function lookupHash(fetchImpl, hash, signal, abuseKey) {
  const h = hash.toLowerCase()
  const algo = HASH_ALGOS[h.length] ?? 'sha256'
  const jobs = [
    getJson(fetchImpl, `https://hashlookup.circl.lu/lookup/${algo}/${encodeURIComponent(h)}`, signal),
    getJson(fetchImpl, `https://dns.google/resolve?name=${encodeURIComponent(h)}.${algo}.malware.hash.cymru.com&type=TXT`, signal),
  ]
  if (abuseKey) {
    const hdr = { 'Auth-Key': abuseKey }
    jobs.push(
      postJson(fetchImpl, 'https://mb-api.abuse.ch/api/v1/', `query=get_info&hash=${encodeURIComponent(h)}`, signal, hdr),
      postJson(fetchImpl, 'https://threatfox-api.abuse.ch/api/v1/', JSON.stringify({ query: 'search_hash', hash: h }), signal, { 'Content-Type': 'application/json', ...hdr }),
    )
  }
  const [hashlookup, cymru, mb, threatfox] = await Promise.allSettled(jobs)
  const out = {
    hashlookup: pick(hashlookup, shrinkHashlookup),
    cymru_mhr: pick(cymru, shrinkCymru),
  }
  if (abuseKey) {
    out.malware_bazaar = pick(mb, shrinkMb)
    out.threatfox = pick(threatfox, shrinkThreatfox)
  }
  const errs = rejections([hashlookup, cymru])
  if (errs.length) out.source_errors = errs
  return out
}

async function lookupDns(fetchImpl, name, rtype, signal) {
  const d = await getJson(fetchImpl, `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(rtype || 'A')}`, signal)
  return { dns: shrinkDoh(d) }
}

/**
 * generateLlmVerdict 的 tools.execute 回调：模型 tool-call → 联网 OSINT 查询 → 文本结果。
 * @param {string} name 工具名（osint_lookup）
 * @param {object} args 模型给出的参数 {kind, value, name?, type?}
 * @param {{ signal?: AbortSignal, fetchImpl?: typeof fetch, abuseKey?: string }} env
 *   abuseKey：abuse.ch 免费 Auth-Key（可选）；注入则启用 URLhaus/ThreatFox/MalwareBazaar。
 * @returns {Promise<{ text: string, isError?: boolean }>}
 */
export async function osintExecute(name, args, { signal, fetchImpl, abuseKey } = {}) {
  const fx = fetchImpl ?? fetch
  const kind = String(args?.kind ?? '').toLowerCase()
  const value = String(args?.value ?? args?.ioc ?? args?.name ?? '').trim()
  if (!value) return { text: JSON.stringify({ error: 'value 参数为空' }), isError: true }
  try {
    let data
    if (kind === 'ip') data = await lookupIp(fx, value, signal, abuseKey)
    else if (kind === 'domain') data = await lookupDomain(fx, value, signal, abuseKey)
    else if (kind === 'url') data = await lookupUrl(fx, value, signal, abuseKey)
    else if (kind === 'hash') data = await lookupHash(fx, value, signal, abuseKey)
    else if (kind === 'dns') data = await lookupDns(fx, value, args?.type ?? args?.record_type, signal)
    else return { text: JSON.stringify({ error: `bilinmeyen kind: ${kind}（ip/domain/url/hash/dns）` }), isError: true }
    let text = JSON.stringify(data)
    if (text.length > RESULT_MAX_CHARS) text = text.slice(0, RESULT_MAX_CHARS) + '…[截断]'
    return { text }
  } catch (error) {
    return { text: JSON.stringify({ error: `OSINT 查询失败: ${error instanceof Error ? error.message : String(error)}` }), isError: true }
  }
}

/** 模型侧看到的工具声明（function schema，适配器映射到 provider tools）。 */
export const OSINT_TOOL_SCHEMA = {
  name: 'osint_lookup',
  description:
    '联网查询公开免认证 OSINT 数据源补充 IOC 证据：' +
    'kind=ip → Shodan InternetDB(端口/漏洞/标签) + ipinfo(归属/ASN) + BGPView(前缀) + RDAP(注册归属) + Robtex(passiveDNS) + Tor 出口；' +
    'kind=domain → DNS 解析(A/NS/TXT) + crt.sh/CertSpotter 证书透明度(子域名) + bufferover passiveDNS；' +
    'kind=url → host DNS 解析（+可选 URLhaus）；' +
    'kind=hash → CIRCL hashlookup + Cymru 恶意哈希注册（+可选 MalwareBazaar/ThreatFox）；' +
    'kind=dns → 任意 DNS 记录（value=域名, type=A/NS/MX/TXT/CNAME/PTR）。' +
    '当平台情报未命中或证据不足时调用查证；内网/保留地址除外。',
  parameters: {
    type: 'object',
    properties: {
      kind: { type: 'string', enum: ['ip', 'domain', 'url', 'hash', 'dns'], description: '查询类型' },
      value: { type: 'string', description: '查询目标（IP/域名/URL/hash；dns 时为域名）' },
      type: { type: 'string', description: '仅 kind=dns：记录类型（A/NS/MX/TXT/CNAME/PTR），默认 A' },
    },
    required: ['kind', 'value'],
  },
}
