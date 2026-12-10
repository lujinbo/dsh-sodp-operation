// lib/llm-verdict.js — 编排工具 LLM 定性步骤（dsh-llm provider 中立流式调用）。
//
// 模型路由：ctx.agentDefaultModel.currentSelection()（Harness 部署默认模型，
// 即工作台「设置 → 模型」里选定的 provider/model，插件无需额外配置）。
// llm / agentDefaultModel 服务缺失 → { skipped:true }（非失败，调用方不记
// partial_errors，下游回退规则推演）；调用/超时/解析失败 → { ok:false, error }。
//
// 返回的 conclusion 形状刻意对齐控制台 extractTriageVerdict 的容器扫描：
// conclusion.{verdict,verdict_label,summary,advice} —— verdict 取值
// threat|blocked|fp|ignored|unknown 与 U23_VERDICT_LABELS / HISTORY_VERDICT_LABELS 同表。
//
// 定性口径（2026-12-10 明确）：
// - fp（误报）仅限检测规则本身写错（规则缺陷）：特征过宽/协议字段错配/
//   正常业务语法被当作攻击特征，payload 证实命中内容为正常业务语法/行为
//   且能指出规则的具体缺陷点才可判 fp（如静态资源误触 SQL 特征、编辑器
//   保存误触 XSS 特征）；规则正常工作的命中不属于误报。
// - ignored（可忽略）= 运营侧降噪：规则无缺陷、命中真实，但业务上下文判定
//   为可接受噪声（授权扫描/运维测试/内部业务惯例流量等），须经 payload 确认
//   无攻击意图；无法证明规则缺陷的良性命中归此或 unknown，不得滥用 fp。
// - 内网 IP 不是定性依据：不得仅凭源/目的为内网地址判 fp 或 ignored；
//   内网间非授权攻击行为（横向移动、非授权扫描）仍应判 threat。
//
// 并发治理（2026-12-10）：llm.stream 调用经模块级单通道闸门串行化——
// 多条告警同时研判时证据聚合可并行，但 LLM 定性逐个执行，消除同 provider
// 并发流互相拖慢/饿死（真机实测 2 条并发七段式必有一条 70s 触顶）。
// 排队等待不计入单次生成超时：AbortSignal.timeout 在出队开跑时才创建。

const LLM_TIMEOUT_MS = 30000 // 须小于控制台 U23_TRIAGE_TIMEOUT(250s) 减去证据聚合与排队耗时
const LLM_REPORT_TIMEOUT_MS = 180000 // 七段式报告生成更长（2600 tok ≈ 50-80s，慢模型/长证据链放宽至 180s）；从出队开跑计时
const LLM_AGENTIC_TIMEOUT_MS = 80000 // 联网查证模式：多轮 tool-call + 生成（共享 deadline，从出队开跑计时）
const LLM_QUEUE_WAIT_MS = 150000 // 闸门排队等待上限（七段式单条已放宽至 180s，排队者获通道时剩余外层预算通常只够走降级补判/模板兜底）；超限直接失败
const LLM_MAX_TOKENS = 1200
const LLM_REPORT_MAX_TOKENS = 2600
const LLM_AGENTIC_MAX_TOKENS = 2600 // 工具轮次模型可能先写推理文本再结论
const EVIDENCE_MAX_CHARS = 16000
const TOOL_RESULT_MAX_CHARS = 4000
const AGENTIC_DEFAULT_MAX_CALLS = 4 // 模型联网查证预算：最多 4 次 osint 调用后必须出结论

const VERDICT_KEYS = new Set(['threat', 'blocked', 'fp', 'ignored', 'unknown'])
const VERDICT_LABELS = { threat: '真实威胁', blocked: '已拦截', fp: '误报', ignored: '已忽略', unknown: '待人工研判' }

// 七段式研判报告（INCIDENT_CREATE_STANDARD 2026-12-09 增补）：段标题与顺序固定。
// 输出契约：第一行单行 JSON 结论，随后 REPORT_MARKER 独占行，之后为 Markdown 报告
// 正文——JSON 保持单行可解析，报告为自由文本，规避长报告嵌进 JSON 字符串的解析风险。
export const REPORT_MARKER = '===REPORT==='
export const SEVEN_SECTION_NAMES = ['告警类型', '告警详情', '攻击IP', '受影响资产', '风险等级', '事件概况', '处置指引']

// 风险等级 → incident_level（标准规则3：0=暂不确定/1=严重/2=高危/3=中危/4=低危，误报一律 4）
const RISK_LEVELS = { '严重': 1, '高危': 2, '中危': 3, '低危': 4, '暂不确定': 0 }

const VERDICT_SPEC =
  'verdict 取值：threat=真实威胁（攻击成功或高置信恶意）、blocked=攻击真实但已被防护阻断、' +
  'fp=误报（仅限检测规则本身写错/有缺陷：特征过宽、匹配逻辑错误等导致正常业务内容被误命中，判 fp 必须能指出规则的具体缺陷点；规则正常命中的不算误报）、' +
  'ignored=可忽略（规则无缺陷、命中真实，但属运营可容忍噪声：授权扫描/运维测试/内部业务惯例流量等，须经 payload 与业务上下文确认无攻击意图；无法证明规则缺陷的良性命中归此或 unknown，不得判 fp）、' +
  'unknown=证据不足以定性；' +
  '注意：源/目的为内网 IP 本身不是定性依据——不得仅凭内网地址判 fp 或 ignored，须由 payload 内容证明；' +
  '内网间非授权攻击行为（横向移动、非授权扫描）仍应判 threat；' +
  'summary 不超过 160 字写关键证据链（威胁名、防护动作、情报命中、网络路径）；' +
  'advice 不超过 160 字写可执行处置建议（封禁/排查范围/升级动作）。'

const SYSTEM_PROMPT = '你是 SODP 安全运营平台的资深研判分析师，只基于给定证据 JSON 输出定性结论。' +
  '严格只输出一个 JSON 对象（不要 markdown 代码块、不要前后解释文字）：' +
  '{"verdict":"threat|blocked|fp|ignored|unknown","summary":"...","advice":"..."}；' + VERDICT_SPEC

// 联网查证模式（agentic）：tools 传入时 system 追加工具使用说明
const TOOLS_SUFFIX =
  ' 如需补充外部证据可调用声明的工具联网查证（免认证公开 OSINT：' +
  'ThreatFox/URLhaus/ipinfo/BGPView/DNS/crt.sh/MalwareBazaar/hashlookup）；' +
  '平台情报未命中、IOC 归属/信誉不明或证据不足以定性时应先查证再结论；' +
  '工具结果回来后仍须按原契约输出最终 JSON 结论。'

const SYSTEM_PROMPT_SEVEN_SECTION = '你是 SODP 安全运营平台的资深研判分析师，只基于给定证据 JSON 输出定性结论与研判报告。' +
  '第一行输出单行 JSON 对象（不折行、不要 markdown 代码块、不要前后解释文字）：' +
  '{"verdict":"threat|blocked|fp|ignored|unknown","summary":"...","advice":"...","risk_level":"严重|高危|中危|低危|暂不确定"}；' +
  VERDICT_SPEC +
  'risk_level 按研判真实风险/影响/证据强度定级，不得照抄告警等级，误报与可忽略一律"低危"。' +
  `第二行起独占一行输出标记 ${REPORT_MARKER}，再输出七段式研判报告（Markdown，段标题与顺序固定，不得增删）：` +
  '告警类型 → 告警详情 → 攻击IP → 受影响资产 → 风险等级 → 事件概况 → 处置指引。' +
  '各段要求——告警类型：威胁名+类别注解，一句话点明场景；' +
  '告警详情：触发机制、协议与端口、平台侧证据缺失原因（无 HTTP 响应/文件/SHA256 时须解释）、定性依据来源与检出数量；' +
  '攻击IP：域名或 IP，轮换类目标（矿池/CDN/动态解析）注明「不建议按 IP 封禁」；' +
  '受影响资产：内网主机 IP、所属区域、资产用途；' +
  '风险等级：严重/高危/中危/低危，与 risk_level 字段一致；' +
  '事件概况：情报收录与末次分析时间、检出数量、定性依据链、核心风险指向、常见伴随行为（持久化/横向扩散/资源盗用/共存后门）；' +
  '处置指引：约 6 条编号列表，按序——日志定位受害面→主机排查项→清除与口令更换→入口追溯加固→边界拦截（按域名不按 IP）→时间窗回溯与影响面评估、结果上报。' +
  '信息取不到的段写「（待填：…）」并注明反查途径，不得编造。'

/**
 * 服务解析双通道：先试 ctx.get(name)（isolate store 直查），再试 ctx[name]
 * 属性访问（cordis internal/get waterfall 沿 fiber 链上溯，committed impls
 * 不受 isolate key 限制）——后者能覆盖服务被提供在隔离作用域的场景；
 * 未注入时该路径会抛 "without inject"，捕获降级为 undefined。
 */
function getService(ctx, name) {
  try {
    const viaGet = ctx?.get?.(name)
    if (viaGet !== undefined) return viaGet
  } catch { /* ctx.get 作用域解析异常 → 继续走属性路径 */ }
  try { return ctx?.[name] } catch { return undefined }
}

/**
 * LLM 路由诊断（SODP_status 用）：llm 服务是否可达 + 部署默认模型选择。
 * @returns {{ llmAvailable: boolean, routeReady: boolean, provider?: string, model?: string, reasoningEffort?: string, skippedReason?: string }}
 */
export function describeLlmRoute(ctx) {
  const llm = getService(ctx, 'llm')
  // 非严格探测：区分「从未 provide」与「已 provide 但 fiber 未激活」
  const llmPresent = llm !== undefined || (() => { try { return ctx?.get?.('llm', false) !== undefined } catch { return false } })()
  let selection
  try { selection = getService(ctx, 'agentDefaultModel')?.currentSelection?.() } catch { selection = undefined }
  const llmAvailable = typeof llm?.stream === 'function'
  const routeReady = typeof selection?.provider === 'string' && selection.provider.length > 0
    && typeof selection?.model === 'string' && selection.model.length > 0
  let skippedReason
  if (!llmAvailable) skippedReason = llmPresent
    ? 'llm 服务已提供但 fiber 未激活或缺 stream 方法'
    : 'llm 服务在当前插件作用域不可见（ctx.get/ctx.llm 均拿不到）'
  else if (!routeReady) skippedReason = 'agentDefaultModel 未配置 provider/model 路由'
  return {
    llmAvailable,
    llmPresent,
    routeReady,
    provider: selection?.provider,
    model: selection?.model,
    reasoningEffort: selection?.reasoningEffort,
    skippedReason,
  }
}

/** 解析 LLM 路由：llm 服务 + 部署默认模型；任一缺失返回 { skippedReason }。 */
function resolveRoute(ctx) {
  const info = describeLlmRoute(ctx)
  if (info.skippedReason !== undefined) return info
  return { llm: getService(ctx, 'llm'), provider: info.provider, model: info.model, reasoningEffort: info.reasoningEffort }
}

/** 模块级 LLM 通道尾链：所有 llm.stream 调用经 enqueueLlmCall 串行执行。 */
let llmGateTail = Promise.resolve()

/**
 * LLM 单通道闸门：任务入队后按 FIFO 顺序执行；排队期间外层 signal 取消即提前返回
 *（占位槽位轮到时检测 signal.aborted 直接跳过，不再发起流式调用）。
 * @param {() => Promise<object>} task 出队后才执行的流式任务（内部自管生成超时）
 * @param {{ signal?: AbortSignal }} [options]
 * @returns {Promise<object>} task 结果；排队取消 → {skipped}；等待超限 → {ok:false}
 */
function enqueueLlmCall(task, { signal } = {}) {
  const waitStart = Date.now()
  let started = false
  const turn = llmGateTail.then(() => {
    if (signal?.aborted) {
      return { skipped: true, reason: 'LLM 排队期间外层已取消（总超时或手动中止）' }
    }
    const waitedMs = Date.now() - waitStart
    if (waitedMs > LLM_QUEUE_WAIT_MS) {
      return { ok: false, error: `LLM 排队超时（等待 ${(waitedMs / 1000).toFixed(1)}s 未获通道，上限 ${Math.round(LLM_QUEUE_WAIT_MS / 1000)}s）` }
    }
    started = true
    return task()
  })
  llmGateTail = turn.then(() => {}, () => {})
  return new Promise((resolve) => {
    let done = false
    const finish = (value) => {
      if (done) return
      done = true
      clearTimeout(waitTimer)
      resolve(value)
    }
    // 排队等待到上限即主动失败——不等前序任务结束才检查（真机出现过等 137.9s 才报排队超时）
    const waitTimer = setTimeout(() => {
      if (!started) finish({ ok: false, error: `LLM 排队超时（等待超过 ${Math.round(LLM_QUEUE_WAIT_MS / 1000)}s 未获通道）` })
    }, LLM_QUEUE_WAIT_MS)
    const onAbort = () => {
      // 已开跑的流由任务内部合并 signal 自行中止并按因果归因返回（describeAbort）；
      // 仍排在队列里的才在此提前短路，避免占着外层超时干等前序任务。
      if (!started) finish({ ok: false, error: 'LLM 排队期间外层已取消（总超时或手动中止）' })
    }
    turn.then(finish, (err) => finish({ ok: false, error: `LLM 执行异常：${err instanceof Error ? err.message : String(err)}` }))
    if (signal?.aborted) onAbort()
    else signal?.addEventListener('abort', onAbort, { once: true })
  })
}

function truncateJson(evidence) {
  let text
  try { text = JSON.stringify(evidence) } catch { text = String(evidence) }
  if (text === undefined || text.length <= EVIDENCE_MAX_CHARS) return text ?? ''
  return `${text.slice(0, EVIDENCE_MAX_CHARS)}\n…[证据截断，原始 ${text.length} 字符]`
}

function normalizeVerdict(value) {
  const v = String(value ?? '').trim().toLowerCase()
  if (VERDICT_KEYS.has(v)) return v
  if (/误报|false[-_ ]?positive|白名单/.test(v)) return 'fp'
  if (/忽略|ignored|降噪/.test(v)) return 'ignored'
  if (/阻断|拦截|blocked/.test(v)) return 'blocked'
  if (/真实|威胁|成功|恶意|threat|malicious/.test(v)) return 'threat'
  return 'unknown'
}

/** 宽容提取首个 JSON 对象文本并解析。 */
function tryParseFirstJson(text) {
  const brace = String(text ?? '').match(/\{[\s\S]*\}/)
  if (!brace) return undefined
  try { return JSON.parse(brace[0]) } catch { return undefined }
}

/** 宽容解析模型输出：提取首个 JSON 对象；解析失败时原文作 summary、verdict=unknown。 */
function parseVerdictText(text) {
  const raw = String(text ?? '').trim()
  const data = tryParseFirstJson(raw)
  if (!data || typeof data !== 'object') {
    return {
      verdict: 'unknown',
      verdict_label: VERDICT_LABELS.unknown,
      summary: raw.slice(0, 600) || 'LLM 未返回有效结论',
      advice: '',
    }
  }
  const verdict = normalizeVerdict(data.verdict ?? data.classification ?? data['定性'])
  return {
    verdict,
    verdict_label: VERDICT_LABELS[verdict],
    summary: String(data.summary ?? data['研判依据'] ?? '').slice(0, 600),
    advice: String(data.advice ?? data.suggestion ?? data['处置建议'] ?? '').slice(0, 600),
  }
}

/** JSON 内取报告：report 字段优先；模型把七段当顶层字段输出时按固定顺序拼装。 */
function extractReportFromData(data) {
  const direct = data?.report ?? data?.['研判报告']
  if (typeof direct === 'string' && direct.trim()) return direct.trim()
  const parts = SEVEN_SECTION_NAMES
    .filter((name) => typeof data?.[name] === 'string' && data[name].trim())
    .map((name) => `${name}：${data[name].trim()}`)
  return parts.length ? parts.join('\n\n') : undefined
}

/** 报告正文清洗：去 markdown 代码栅栏与首尾空白；空则 undefined。 */
function cleanReport(text) {
  const report = String(text ?? '')
    .trim()
    .replace(/^```[a-zA-Z]*\s*\n?/, '')
    .replace(/\n?```\s*$/, '')
    .trim()
  return report || undefined
}

function normalizeRiskLevel(value) {
  const text = String(value ?? '').trim()
  if (!text) return undefined
  for (const name of Object.keys(RISK_LEVELS)) if (text.includes(name)) return name
  if (/不确定|待定|暂无法/.test(text)) return '暂不确定'
  return undefined
}

/** 报告正文「风险等级」段反查（risk_level 字段缺失时兜底）。 */
function riskFromReport(report) {
  const match = String(report ?? '').match(/风险等级[：:]\s*([^\n（(]+)/)
  return match ? normalizeRiskLevel(match[1]) : undefined
}

/**
 * 七段式载荷解析：REPORT_MARKER 前为单行 JSON 结论（含 risk_level），
 * 之后为 Markdown 报告正文。结构化 risk_level → incident_level（标准规则3：
 * 误报一律 4/低危，可忽略同按非威胁噪声归低危），供建单直接切片。
 */
function parseSevenSectionPayload(text) {
  const raw = String(text ?? '')
  const lineMatch = raw.match(/^[ \t]*===REPORT===[ \t]*$/m)
  const markerIndex = lineMatch?.index ?? raw.indexOf(REPORT_MARKER)
  const head = markerIndex >= 0 ? raw.slice(0, markerIndex) : raw
  const parsed = parseVerdictText(head)
  const data = tryParseFirstJson(head)

  let report = markerIndex >= 0 ? cleanReport(raw.slice(markerIndex + REPORT_MARKER.length)) : undefined
  if (!report && data) report = extractReportFromData(data)

  let riskLevel = normalizeRiskLevel(data?.risk_level ?? data?.riskLevel ?? data?.['风险等级'])
    ?? riskFromReport(report)
  if (parsed.verdict === 'fp' || parsed.verdict === 'ignored') riskLevel = '低危'

  return {
    ...parsed,
    ...(riskLevel !== undefined ? { risk_level: riskLevel, incident_level: RISK_LEVELS[riskLevel] } : {}),
    ...(report !== undefined ? { report } : {}),
  }
}

/**
 * 一次 LLM 定性调用。
 * @param {object} ctx 插件宿主上下文（懒读 ctx.get('llm') / ctx.get('agentDefaultModel')）。
 * @param {{ kind: string, evidence: unknown, signal?: AbortSignal, timeoutMs?: number,
 *           reportFormat?: 'seven-section',
 *           tools?: { schemas: object[], execute: (name,args,env)=>Promise<{text:string,isError?:boolean}|string>, maxCalls?: number } }} input
 *   kind 为研判对象类型标签（写进 prompt，如「单告警溯源」）；
 *   reportFormat='seven-section' 时按七段式契约产出 conclusion.{risk_level,incident_level,report}，
 *   超时与 maxTokens 自动放宽（180s / 2600 tokens；超时从闸门出队开跑计时）。
 *   tools 传入时进入 agentic 模式：GenerateOptions.tools 声明经适配器映射到 provider
 *   function-calling（dsh-llm 流通道支持 tool-call-delta）；模型发起 tool-call →
 *   execute 执行（默认 maxCalls=4 预算）→ 结果以 tool 角色消息喂回 → 模型续写，
 *   直至输出最终结论。超时默认放宽到 80s；调用日志写入 conclusion.searches。
 * @returns {Promise<{ok:true, conclusion:object} | {ok:false, error:string} | {skipped:true, reason:string}>}
 */
export async function generateLlmVerdict(ctx, { kind, evidence, signal, timeoutMs, reportFormat, tools } = {}) {
  const wantReport = reportFormat === 'seven-section'
  const agentic = !!(tools && Array.isArray(tools.schemas) && tools.schemas.length && typeof tools.execute === 'function')
  const effectiveTimeout = timeoutMs ?? (agentic ? LLM_AGENTIC_TIMEOUT_MS : wantReport ? LLM_REPORT_TIMEOUT_MS : LLM_TIMEOUT_MS)
  let route
  try { route = resolveRoute(ctx) } catch (error) {
    return { skipped: true, reason: `路由探测异常：${error instanceof Error ? error.message : String(error)}` }
  }
  if (route.llm === undefined) return { skipped: true, reason: route.skippedReason ?? 'llm 服务或部署默认模型路由不可用' }

  // 闸门内任务：出队开跑才创建生成超时计时与流式 options（排队等待不计入）。
  const streamTask = async () => {
  const timeoutSignal = AbortSignal.timeout(effectiveTimeout)
  const signals = [timeoutSignal]
  if (signal !== undefined) signals.push(signal)
  const mergedSignal = AbortSignal.any(signals)

  const startedAt = Date.now()
  /** aborted/异常归因（含已耗时）：区分自身 deadline / 调用方取消（总超时或手动中止）/ provider 侧断流。 */
  const elapsedS = () => `${((Date.now() - startedAt) / 1000).toFixed(1)}s`
  const describeAbort = (fallback) => timeoutSignal.aborted
    ? `LLM 超时（${elapsedS()} 触顶 ${Math.round(effectiveTimeout / 1000)}s）`
    : signal?.aborted === true
      ? `LLM 请求被外层取消（${elapsedS()}，总超时或手动中止）`
      : `LLM 服务端断流（${elapsedS()}，非本地超时）：${fallback}`

  const system = (wantReport ? SYSTEM_PROMPT_SEVEN_SECTION : SYSTEM_PROMPT) + (agentic ? TOOLS_SUFFIX : '')
  const messages = [{ role: 'user', content: [{ type: 'text', text: `研判对象类型：${kind}\n证据 JSON：\n${truncateJson(evidence)}` }] }]
  const searches = []
  const maxCalls = Math.min(Math.max(tools?.maxCalls ?? AGENTIC_DEFAULT_MAX_CALLS, 1), 8)
  let callsMade = 0
  let msgSeq = 0

  /** 单轮流式：文本 + tool-call 增量收集（index 分组，block-end 优先）。 */
  const runRound = async (withTools) => {
    const options = {
      provider: route.provider,
      model: route.model,
      ...(route.reasoningEffort !== undefined ? { reasoningEffort: route.reasoningEffort } : {}),
      system,
      messages,
      maxTokens: agentic ? LLM_AGENTIC_MAX_TOKENS : wantReport ? LLM_REPORT_MAX_TOKENS : LLM_MAX_TOKENS,
      signal: mergedSignal,
      ...(withTools ? { tools: tools.schemas } : {}),
    }
    let text = ''
    let finish
    let streamError
    const callParts = new Map() // index -> {id,name,args}
    try {
      for await (const chunk of route.llm.stream(options)) {
        if (chunk.type === 'text-delta') text += chunk.text
        else if (chunk.type === 'tool-call-delta') {
          const p = callParts.get(chunk.index) ?? { id: chunk.id, name: '', args: '' }
          if (chunk.id !== undefined) p.id = chunk.id
          if (chunk.name) p.name = chunk.name
          p.args += chunk.argumentsDelta ?? ''
          callParts.set(chunk.index, p)
        }
        else if (chunk.type === 'block-end' && chunk.block?.type === 'tool-call') {
          callParts.set(chunk.index, { id: chunk.block.id, name: chunk.block.name, args: chunk.block.arguments ?? '' })
        }
        else if (chunk.type === 'finish') finish = chunk
      }
    } catch (error) {
      streamError = error
    }
    return { text, calls: [...callParts.values()], finish, error: streamError }
  }

  let finalText = ''
  let finalFinish
  let roundError
  let roundFinishBad
  for (let round = 0; round < 10; round++) {
    const withTools = agentic && callsMade < maxCalls
    const r = await runRound(withTools)
    const finishKind = r.finish?.reason?.kind
    if (r.error !== undefined || finishKind === 'error' || finishKind === 'aborted') {
      finalText = r.text
      finalFinish = r.finish
      roundError = r.error
      roundFinishBad = finishKind
      break
    }
    if (r.calls.length && withTools) {
      // 模型请求工具调用：assistant 消息保留调用块，tool 结果紧邻喂回
      //（DeepSeek 序列化校验：tool_result 必须紧跟 tool_use，本结构即此序）。
      const blocks = []
      if (r.text.trim() !== '') blocks.push({ type: 'text', text: r.text })
      for (const c of r.calls) {
        blocks.push({ type: 'tool-call', id: c.id ?? `call-${round}-${blocks.length}`, name: c.name, arguments: c.args })
      }
      messages.push({
        role: 'assistant', id: `va-${msgSeq++}`,
        content: blocks,
        source: { kind: 'model', provider: route.provider, model: route.model },
      })
      const results = await Promise.all(r.calls.map(async (call) => {
        const t0 = Date.now()
        let parsed
        try { parsed = JSON.parse(call.args || '{}') } catch { parsed = { raw: call.args } }
        let out
        try { out = await tools.execute(call.name, parsed, { signal: mergedSignal }) }
        catch (error) { out = { text: JSON.stringify({ error: `tool exec: ${error instanceof Error ? error.message : String(error)}` }), isError: true } }
        const res = typeof out === 'string' ? { text: out } : (out ?? { text: 'null', isError: true })
        searches.push({ tool: call.name, args: parsed, ok: res.isError !== true, ms: Date.now() - t0 })
        return { call, res }
      }))
      for (const { call, res } of results) {
        let text = String(res.text ?? '')
        if (text.length > TOOL_RESULT_MAX_CHARS) text = `${text.slice(0, TOOL_RESULT_MAX_CHARS)}\n…[截断]`
        messages.push({
          role: 'tool', id: `vt-${msgSeq++}`,
          toolCallId: call.id ?? 'call',
          isError: res.isError === true,
          content: [{ type: 'text', text }],
          source: { kind: 'tool', callId: call.id ?? 'call' },
        })
      }
      callsMade += r.calls.length
      continue
    }
    if (r.text.trim() === '') {
      finalText = ''
      finalFinish = r.finish
      break
    }
    finalText = r.text
    finalFinish = r.finish
    break
  }

  const finishKind = finalFinish?.reason?.kind
  if (roundError !== undefined || roundFinishBad === 'error' || roundFinishBad === 'aborted') {
    const detail = roundError !== undefined
      ? (roundError instanceof Error ? roundError.message : String(roundError))
      : `LLM ${roundFinishBad}（${finalFinish.reason.failure?.code ?? 'unknown'}）：${finalFinish.reason.failure?.message ?? '无详情'}`
    // 断流/异常前已吐出的部分输出尽力回收：结论 JSON 位于报文首行，通常早已送达
    if (finalText.trim() !== '') {
      const salvaged = wantReport ? parseSevenSectionPayload(finalText) : parseVerdictText(finalText)
      if (tryParseFirstJson(finalText) !== undefined || salvaged.report !== undefined) {
        return {
          ok: true,
          conclusion: {
            source: 'llm',
            partial: true,
            ...salvaged,
            ...(searches.length ? { searches } : {}),
            model: `${route.provider}/${route.model}`,
          },
        }
      }
    }
    return { ok: false, error: describeAbort(detail) }
  }
  if (finalText.trim() === '') return { ok: false, error: `LLM 返回空内容（finish=${finishKind ?? 'none'}${searches.length ? `，已联网 ${searches.length} 次` : ''}）` }

  return {
    ok: true,
    conclusion: {
      source: 'llm',
      ...(wantReport ? parseSevenSectionPayload(finalText) : parseVerdictText(finalText)),
      ...(searches.length ? { searches } : {}),
      model: `${route.provider}/${route.model}`,
    },
  }
  }

  return enqueueLlmCall(streamTask, { signal })
}
