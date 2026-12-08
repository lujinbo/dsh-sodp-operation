// lib/tools/local-forensics.js — 端云联动：本地文件 Hash 撞情报 / 本地日志 IOC 批量核查。
//
// 铁律（LOOP_ENGINEERING 卡 3.1）：请求体只含 Hash 摘要，绝不上传文件内容。
// 流式读取（createReadStream）并行计算 md5/sha1/sha256 + size，内存只过哈希管线。

import { createReadStream } from 'node:fs'
import { stat } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { extractIocs, classifyIoc, isPublicIp } from '../ioc-extractor.js'
import { mapPool } from '../sodp-client.js'
import { enforceBudget, truncateField } from '../redact-and-trim.js'

const CONCURRENCY = 3 // 三种哈希并行
const IOC_CONCURRENCY = 4

function partialError(stage, error) {
  return { stage, error: error instanceof Error ? error.message : String(error) }
}

function unwrap(result) {
  if (result && typeof result === 'object' && !Array.isArray(result)) {
    return result.data ?? result.result ?? result
  }
  return result
}

/**
 * 流式计算文件三哈希与大小。绝不让文件字节进入请求体。
 * @param {string} filePath 绝对路径
 * @returns {Promise<{ sizeBytes: number, md5: string, sha1: string, sha256: string }>}
 */
export function hashFileStreaming(filePath) {
  return new Promise((resolve, reject) => {
    const hashes = { md5: createHash('md5'), sha1: createHash('sha1'), sha256: createHash('sha256') }
    let sizeBytes = 0
    const stream = createReadStream(filePath)
    stream.on('data', (chunk) => {
      sizeBytes += chunk.length
      for (const hash of Object.values(hashes)) hash.update(chunk)
    })
    stream.on('error', reject)
    stream.on('end', () => {
      resolve({
        sizeBytes,
        md5: hashes.md5.digest('hex'),
        sha1: hashes.sha1.digest('hex'),
        sha256: hashes.sha256.digest('hex'),
      })
    })
  })
}

function summarizeIntelligence(result, ioc, iocType) {
  const body = unwrap(result)
  if (!body || typeof body !== 'object') {
    return { ioc, ioc_type: iocType, found: false, note: '情报库无返回' }
  }
  const found = body.found ?? body.hit ?? body.matched
  return {
    ioc,
    ioc_type: iocType,
    found: found === true || found === 1,
    threat_name: body.threat_name ?? body.threat?.name,
    severity: body.severity ?? body.level ?? body.risk,
    family: body.family,
    source: body.source ?? body.source_name,
    confidence: body.confidence,
    tags: body.tags,
    description: typeof body.description === 'string' ? truncateField(body.description, 300) : undefined,
  }
}

/**
 * 卡 3.1：sodp_check_local_file。
 * @param {object} args { file_path: string, check_platform_alarms?: boolean }
 * @param {{ client?: { executeTool(name,args,opts) }, signal?: AbortSignal }} env
 *   client 可缺省（只算哈希不联网的场景，便于纯本地单测）。
 */
export async function runCheckLocalFile(args, env) {
  const filePath = String(args.file_path ?? '').trim()
  if (!filePath) throw new Error('sodp_check_local_file 失败：file_path 必填')
  const checkPlatformAlarms = args.check_platform_alarms === true

  let fileInfo
  try {
    fileInfo = await stat(filePath)
  } catch (error) {
    throw new Error(`sodp_check_local_file 失败：无法读取文件 ${filePath}（${error instanceof Error ? error.message : String(error)}）`)
  }
  if (!fileInfo.isFile()) {
    throw new Error(`sodp_check_local_file 失败：${filePath} 不是常规文件`)
  }

  const hashes = await hashFileStreaming(filePath)
  const digestList = [
    { algo: 'md5', value: hashes.md5 },
    { algo: 'sha1', value: hashes.sha1 },
    { algo: 'sha256', value: hashes.sha256 },
  ]

  const partialErrors = []
  let intelligence = undefined
  let platformAlarmHits = undefined

  if (env.client !== undefined) {
    // 情报核查：三个哈希各自查（并发 3；请求体只含哈希摘要）
    const results = await mapPool(digestList, CONCURRENCY, async (digest) => {
      const outcome = await env.client.executeTool('sodp_intelligence_query', { ioc: digest.value, ioc_type: digest.algo }, env.signal ? { signal: env.signal } : {})
      return summarizeIntelligence(outcome, digest.value, digest.algo)
    })
    intelligence = results.map((entry, index) => (entry.ok
      ? entry.value
      : (partialErrors.push(partialError(`intelligence:${digestList[index].algo}`, entry.error)), null)))
      .filter(Boolean)

    // 可选：FQL 查平台近 7 天同 Hash 告警（请求体同样只含哈希摘要）
    if (checkPlatformAlarms) {
      const startTime = new Date(Date.now() - 7 * 24 * 3600 * 1000).toISOString()
      const filter = digestList
        .map((digest) => `raw_alarm_type = "${digest.value}"`)
        .join(' OR ')
      try {
        const body = await env.client.executeTool('sodp_fql_query', {
          datasource: 'alarm',
          query: '',
          filter,
          start_time: startTime,
          page: 1,
          page_size: 10,
        }, env.signal ? { signal: env.signal } : {})
        const items = Array.isArray(body) ? body : body?.items ?? []
        platformAlarmHits = {
          window: '最近 7 天',
          matched: items.slice(0, 10).map((item) => ({
            alarm_id: item?.alarm_id,
            alarm_name: item?.alarm_name ?? item?.threat_name,
            alarm_time: item?.alarm_time,
          })),
          hint: items.length > 0 ? '该文件哈希在本平台近 7 天告警中出现' : '该文件哈希在本平台近 7 天告警中未出现',
        }
      } catch (error) {
        partialErrors.push(partialError('platform_alarms', error))
      }
    }
  }

  const malicious = (intelligence ?? []).filter((item) => item.found && ['critical', 'high', 'malicious', '严重', '高危'].some((w) => String(item.severity ?? '').toLowerCase().includes(String(w).toLowerCase()) || String(item.threat_name ?? '').toLowerCase().includes(String(w).toLowerCase())))
  const output = {
    file: {
      path: filePath,
      size_bytes: hashes.sizeBytes,
      md5: hashes.md5,
      sha1: hashes.sha1,
      sha256: hashes.sha256,
      note: '仅上传哈希摘要，文件内容未离开本机',
    },
    intelligence,
    malicious_hits: malicious.length ? malicious : undefined,
    platform_alarm_hits: platformAlarmHits,
    partial_errors: partialErrors.length ? partialErrors : undefined,
    hint: '疑似恶意样本请隔离处置；需要日志 IOC 批量核查用 sodp_scan_local_iocs。',
  }
  return enforceBudget(output, { totalMaxKb: 24 })
}

/**
 * 卡 3.2：sodp_scan_local_iocs。
 * 读本地文本/日志/CSV → extractIocs → 复用 batch-ioc 管线富化 → 风险核查表。
 * @param {object} args { file_path: string, max_bytes?=2MB, max_iocs?=30 }
 */
export async function runScanLocalIocs(args, env) {
  const filePath = String(args.file_path ?? '').trim()
  if (!filePath) throw new Error('sodp_scan_local_iocs 失败：file_path 必填')
  const maxBytes = Math.max(1, Math.min(Number(args.max_bytes) || 2 * 1024 * 1024, 16 * 1024 * 1024))
  const maxIocs = Math.max(1, Math.min(Number(args.max_iocs) || 30, 100))

  let fileInfo
  try {
    fileInfo = await stat(filePath)
  } catch (error) {
    throw new Error(`sodp_scan_local_iocs 失败：无法读取文件 ${filePath}（${error instanceof Error ? error.message : String(error)}）`)
  }
  if (!fileInfo.isFile()) throw new Error(`sodp_scan_local_iocs 失败：${filePath} 不是常规文件`)

  // 截取前 maxBytes 字节按 utf8 读文本（日志扫描用途；二进制文件会得到乱码但不会撑爆内存）
  const { open } = await import('node:fs/promises')
  const handle = await open(filePath, 'r')
  let text
  try {
    const buffer = Buffer.alloc(Math.min(fileInfo.size, maxBytes))
    await handle.read(buffer, 0, buffer.length, 0)
    text = buffer.toString('utf8')
  } finally {
    await handle.close()
  }

  const iocs = extractIocs(text, { max: maxIocs, publicOnly: true })
  const publicIocs = iocs.filter((item) => item.type !== 'internal_ip')
  const internalIocs = iocs.filter((item) => item.type === 'internal_ip')

  const partialErrors = []
  const checked = []
  if (env.client !== undefined && publicIocs.length > 0) {
    const results = await mapPool(publicIocs, IOC_CONCURRENCY, async (item) => {
      const iocType = item.type === 'ip' ? 'ip' : item.type
      const outcome = await env.client.executeTool('sodp_intelligence_query', { ioc: item.value, ioc_type: iocType }, env.signal ? { signal: env.signal } : {})
      return summarizeIntelligence(outcome, item.value, iocType)
    })
    for (const [index, entry] of results.entries()) {
      if (entry.ok) checked.push(entry.value)
      else partialErrors.push(partialError(`ioc:${publicIocs[index].value}`, entry.error))
    }
  }

  const maliciousHits = checked.filter((item) => item.found && ['critical', 'high', 'malicious', '严重', '高危'].some((w) => String(item.severity ?? '').toLowerCase().includes(String(w).toLowerCase()) || String(item.threat_name ?? '').toLowerCase().includes(String(w).toLowerCase())))
  const suspiciousHits = checked.filter((item) => item.found && !maliciousHits.includes(item))
  const cleanOrUnknown = checked.filter((item) => !item.found).map((item) => ({ ioc: item.ioc, type: item.ioc_type, note: '情报库未命中' }))

  const output = {
    file: { path: filePath, scanned_bytes: Math.min(fileInfo.size, maxBytes), total_bytes: fileInfo.size },
    extracted: {
      total: iocs.length,
      public_iocs: publicIocs,
      internal_skipped: internalIocs.length ? internalIocs.map((item) => item.value) : undefined,
    },
    malicious_hits: maliciousHits.length ? maliciousHits : undefined,
    suspicious_hits: suspiciousHits.length ? suspiciousHits : undefined,
    clean_or_unknown: cleanOrUnknown.length ? cleanOrUnknown : undefined,
    partial_errors: partialErrors.length ? partialErrors : undefined,
    summary: {
      extracted: iocs.length,
      checked: checked.length,
      malicious: maliciousHits.length,
      suspicious: suspiciousHits.length,
    },
    hint: '高危命中建议结合告警上下文研判（sodp_investigate_incident / sodp_triage_alarm）。',
  }
  return enforceBudget(output, { totalMaxKb: 24 })
}
