// lib/history-store.js — 卡 U1.2：本地研判历史档案（JSONL 追加写，7 天保留）。
//
// 设计（LOOP_UI_CONSOLE 卡 U1.2 + §5.1 实测结论）：
// - 落盘 Host 侧 `$DSH_HOME/sodp/history.jsonl`（缺省 `~/.dsh`）：本版 DSH 客户端
//   没有 ctx.storage（§5.1 已核实），历史数据只能 Host 侧落盘，经 Remote RPC
//   historyAppend/historyList 读写。
// - append 一行一条 JSON 追加写，补 id/ts；多余字段保留不裁剪。
// - list 读取前先 prune（读取即治理：过期顺带清理），按 ts 倒序 + 过滤 + limit。
// - prune 剔除 ts < now-7d 的行，先写临时文件再 rename（原子重写）；文件不存在
//   返回 { removed: 0 }。
// - 体积护栏：时间清理后单文件仍超 2MB 时，保留最新 1000 条。
//
// 记录结构对齐 mockup（卡 U1.2）：
// { id, ts, title, severity, verdict, source: 'agent'|'platform', targetType,
//   targetId, sessionId?, summary, evidence, toolCalls }

import { appendFileSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs'
import { randomUUID } from 'node:crypto'
import { join, dirname } from 'node:path'

/** 保留窗口：7 天。 */
const RETENTION_MS = 7 * 24 * 60 * 60 * 1000
/** 单文件体积护栏：2MB。 */
const MAX_FILE_BYTES = 2 * 1024 * 1024
/** 体积护栏触发后保留的最新记录条数。 */
const MAX_KEEP_RECORDS = 1000

/**
 * 默认落盘路径：`$DSH_HOME/sodp/history.jsonl`（缺省 `~/.dsh`）。
 * 每次调用即时读取环境（测试可注入 DSH_HOME）。
 */
export function defaultStorePath() {
  const home = process.env.DSH_HOME || join(process.env.HOME ?? '', '.dsh')
  return join(home, 'sodp', 'history.jsonl')
}

/**
 * 创建历史档案存储。
 * @param {{ filePath?: string }} [options] filePath 缺省用 defaultStorePath()。
 * @returns {{ append(record: object): object, update(id: string, patch: object): object|null, list(filters?: object): object[], prune(now?: number): { removed: number, kept: number } }}
 */
export function createHistoryStore({ filePath } = {}) {
  const path = filePath ?? defaultStorePath()

  function ensureDir() {
    mkdirSync(dirname(path), { recursive: true })
  }

  /** 读取全部记录；坏行（非 JSON）跳过，文件不存在返回空数组。 */
  function readRecords() {
    let raw
    try {
      raw = readFileSync(path, 'utf8')
    } catch {
      return []
    }
    const records = []
    for (const line of raw.split('\n')) {
      const text = line.trim()
      if (!text) continue
      try {
        const parsed = JSON.parse(text)
        if (parsed && typeof parsed === 'object') records.push(parsed)
      } catch {
        // 坏行跳过（不抛给调用方；下次 prune 重写时自然消失）
      }
    }
    return records
  }

  /** 原子重写：先写临时文件再 rename。 */
  function writeAll(records) {
    ensureDir()
    const tmp = `${path}.tmp-${process.pid}-${Date.now()}`
    const body = records.map((record) => JSON.stringify(record)).join('\n')
    writeFileSync(tmp, records.length > 0 ? `${body}\n` : '', 'utf8')
    renameSync(tmp, path)
  }

  /**
   * 过期清理：剔除 ts < now-7d 的行（无效 ts 视为过期数据一并剔除）；
   * 时间清理后仍超 2MB 时保留最新 1000 条。
   * @param {number} [nowMs] 缺省 Date.now()（测试可注入时钟）
   * @returns {{ removed: number, kept: number }} 文件不存在时 removed=0
   */
  function prune(nowMs = Date.now()) {
    let existed = true
    try {
      statSync(path)
    } catch {
      existed = false
    }
    if (!existed) return { removed: 0, kept: 0 }

    const records = readRecords()
    const horizon = nowMs - RETENTION_MS
    let kept = records.filter((record) => {
      const ts = Number(record?.ts)
      return Number.isFinite(ts) && ts >= horizon
    })

    // 体积护栏：时间清理后仍超限时保留最新 1000 条（按 ts 降序取头部）。
    try {
      if (statSync(path).size > MAX_FILE_BYTES && kept.length > MAX_KEEP_RECORDS) {
        kept = [...kept]
          .sort((a, b) => Number(b.ts) - Number(a.ts))
          .slice(0, MAX_KEEP_RECORDS)
      }
    } catch {
      return { removed: 0, kept: 0 }
    }

    const removed = records.length - kept.length
    if (removed > 0) {
      kept.sort((a, b) => Number(a.ts) - Number(b.ts))
      writeAll(kept)
    }
    return { removed, kept: kept.length }
  }

  /**
   * 追加一条记录：补 id（缺省 randomUUID）与 ts（缺省 Date.now()），多余字段保留。
   * @param {object} record
   * @returns {object} 写入的完整记录（含 id/ts）
   */
  function append(record = {}) {
    const input = record && typeof record === 'object' && !Array.isArray(record) ? record : {}
    const ts = Number(input.ts)
    const full = {
      ...input,
      id: typeof input.id === 'string' && input.id ? input.id : randomUUID(),
      ts: Number.isFinite(ts) ? ts : Date.now(),
    }
    ensureDir()
    appendFileSync(path, `${JSON.stringify(full)}\n`, 'utf8')
    return full
  }

  /**
   * 按 id 局部更新一条记录（浅合并 patch；U3.4：对话溯源回写 sessionId 用）。
   * 读-改-原子重写；不存在返回 null；patch 非对象视为无效。
   * @param {string} id
   * @param {object} patch
   * @returns {object|null} 更新后的完整记录；未找到返回 null
   */
  function update(id, patch) {
    if (typeof id !== 'string' || !id) return null
    if (!patch || typeof patch !== 'object' || Array.isArray(patch)) return null
    const records = readRecords()
    let updated = null
    const next = records.map((record) => {
      if (updated === null && record && record.id === id) {
        updated = { ...record, ...patch, id: record.id }
        return updated
      }
      return record
    })
    if (updated === null) return null
    writeAll(next)
    return updated
  }

  /**
   * 查询历史：先 prune 再读。
   * @param {{ keyword?: string, severity?: string|number, verdict?: string, source?: string, targetType?: string, writtenBack?: string, limit?: number, sinceTs?: number }} [filters]
   * keyword 对 title/summary/targetId 子串不区分大小写；limit 默认 100；按 ts 倒序。
   * writtenBack：'written' 仅已回写平台（writtenBackAt 非空）；'pending' 仅未回写；其他值不筛选。
   * @returns {object[]}
   */
  function list(filters = {}) {
    prune()
    const records = readRecords()
    const f = filters && typeof filters === 'object' ? filters : {}

    const keyword = typeof f.keyword === 'string' ? f.keyword.trim().toLowerCase() : ''
    const matchText = (record) => {
      const hay = `${record.title ?? ''}\n${record.summary ?? ''}\n${record.targetId ?? ''}\n${record.attacker ?? ''}\n${record.victim ?? ''}\n${record.tenant ?? ''}\n${(record.toolCalls ?? []).join(' ')}`.toLowerCase()
      return hay.includes(keyword)
    }

    let out = records.filter((record) => record && typeof record === 'object')
    if (keyword) out = out.filter(matchText)
    if (f.severity !== undefined && f.severity !== null && String(f.severity) !== '') {
      out = out.filter((record) => String(record.severity) === String(f.severity))
    }
    if (f.verdict !== undefined && f.verdict !== null && String(f.verdict) !== '') {
      out = out.filter((record) => String(record.verdict) === String(f.verdict))
    }
    if (f.source !== undefined && f.source !== null && String(f.source) !== '') {
      out = out.filter((record) => String(record.source) === String(f.source))
    }
    if (f.targetType !== undefined && f.targetType !== null && String(f.targetType) !== '') {
      out = out.filter((record) => String(record.targetType) === String(f.targetType))
    }
    if (f.writtenBack === 'written' || f.writtenBack === 'pending') {
      const want = f.writtenBack === 'written'
      out = out.filter((record) => Boolean(record?.writtenBackAt) === want)
    }
    const sinceTs = Number(f.sinceTs)
    if (Number.isFinite(sinceTs) && sinceTs > 0) {
      out = out.filter((record) => Number(record.ts) >= sinceTs)
    }

    out.sort((a, b) => Number(b.ts) - Number(a.ts))
    const limitRaw = Number(f.limit)
    const limit = Number.isFinite(limitRaw) && limitRaw > 0 ? Math.floor(limitRaw) : 100
    return out.slice(0, limit)
  }

  return { append, update, list, prune }
}
