# LOOP_TESTING.md — `@local/sodp-operation` 全功能点深度测试引擎

> **用途**：本文件是测试 Loop 的执行规格（给 AI agent / 人类工程师直接消费）。自包含：不依赖其他文档即可开工。
> 与 `LOOP_ENGINEERING.md`（后端能力线）、`LOOP_UI_CONSOLE.md`（控制台 UI 线）并行，本文件只管**测试验证线**。
> **每轮 Loop 纪律**：一轮只做一个任务卡（TC-xx）→ 按卡内方法执行 → 全绿 → 在结果文件记录 → 下一轮。禁止跨卡、禁止跳过验收。
> **最终产出**：`docs/TEST_REPORT.md` 测试报告（由 `test/loop-engine.mjs` 执行器汇总生成 + 人工分析章节）。

---

## 0. 被测对象与范围

| 模块 | 路径 | 行数(约) | 说明 |
| --- | --- | --- | --- |
| Host 插件入口 | `index.js` | 558 | Config 契约、凭据同步、8 个原生编排工具注册 |
| 统一 HTTP 客户端 | `lib/sodp-client.js` | 139 | snapshotAuth / executeTool / MCP content 解包 / mapPool |
| 护栏语义 | `lib/write-policy.js` | 154 | 词法值铁律 / 域定义 / 写工具清单 / isToolExposed |
| Remote 服务 | `lib/remote-service.js` | 481 | typert marker / ctx.plugin 注册 / 5 方法 / execTool 门禁 |
| 历史档案 | `lib/history-store.js` | 182 | JSONL 追加 / 7 天 prune / 过滤 / 体积护栏 |
| 脱敏裁剪 | `lib/redact-and-trim.js` | 106 | enforceBudget / 密钥脱敏 |
| IOC 提取 | `lib/ioc-extractor.js` | 130 | 文本 IOC 提取与判型 |
| 编排工具 ×6 | `lib/tools/*.js` | 1485 | investigate / triage-alarm / batch-ioc / local-forensics / export-report / triage-pending |
| MCP 适配器 | `mcp/newpi-mcp-server.mjs` | 428 | 53 工具转发 + LOCAL_TOOLS 门控 + 域/写过滤 |
| 控制台 UI | `client.js` | 3317 | 5 Tab + 数据通道 + 写护栏 + 降级 |
| E2E 自测 | `test/e2e-selftest.mjs` | ~400 | React-stub 深渲染 + 程序化点击 + 真实网关 |
| 冒烟回归 | `test/smoke-test.mjs` | 760 | Mock NewPi + MCP stdio + 契约断言 |

**不在范围**：DeepSeek Harness 本体、SODP 平台服务端（blackbox，只测契约）、`@local/bigsoc-operation`。

---

## 1. 测试分层模型（Loop Engine 的执行顺序铁律）

| 层 | 名称 | 手段 | 网络 | 副作用 | 执行器 |
| --- | --- | --- | --- | --- | --- |
| L0 | 静态护栏 | `node --check` + 源码正则断言（密钥明文/写按钮门禁/files 覆盖/enum+type） | 无 | 无 | loop-engine L0 |
| L1 | 单元/纯函数 | 直接 import 纯模块 + client.js 工厂求值提取闭包纯函数 | 无 | 临时目录 | loop-engine L1 |
| L2 | Mock 集成 | `test/smoke-test.mjs`（mock NewPi + MCP stdio + Config 契约） | 无 | 无 | loop-engine L2（spawn） |
| L3 | 真实回放 | 真实网关当日 payload → 逐 Tab 渲染路径断言 | 只读 | 无 | loop-engine L3 |
| L4 | E2E 渲染+点击 | React-stub 深渲染 + 程序化 onClick + 真实 Host RPC 实现 + 隔离临时目录 | 真实 | 隔离临时目录 | loop-engine L4（spawn e2e-selftest） |
| L5 | 生产只读/零副作用 | 真实网关只读工具 + 写路径负样本（不存在 id → 404） | 真实 | 零生产副作用 | loop-engine L5 |

**顺序铁律**：L0 → L1 → L2 → L3 → L4 → L5。上层失败时不急于归因下层——先看本层错误信息，再用下层复现最小样本。
**网络抖动纪律**：真实网关层（L3/L4/L5）单次失败先重试 ≤3 次；连续 3 轮 524/超时按「平台容量降级」记录为 WARN 而非 FAIL（值班台错误占位+重试本身是被测行为）。

---

## 2. 功能点 × 测试用例矩阵（FP → TC）

> 每个 FP 至少映射一个 TC；TC 标注所在层与断言要点。执行器按 TC 顺序跑，输出结构化结果。

### 2.1 Host 护栏与配置（index.js / lib/write-policy.js）

| FP | 功能点 | TC | 层 | 断言要点 |
| --- | --- | --- | --- | --- |
| H1 | Config 全字段 volatile | TC-H1-1 | L2 | 6 字段正则断言 `.volatile()`（smoke 用例 1） |
| H1 | apiKey role secret | TC-H1-2 | L2 | `role('secret')` 存在 |
| H2 | 凭据写入词法值铁律 | TC-H2-1 | L2 | 无裸 true/false/1/0 写入；enabled/disabled、readonly/confirm（smoke 用例 1c/1d） |
| H2 | syncFromConfig 幂等 | TC-H2-2 | L1 | mock credentials：两次 sync 第二次全 unchanged；值变更才 stored |
| H3 | resetCredentials 清除 | TC-H3-1 | L1 | reset=true → unset 两引用 + 表单复位 patch |
| H4 | 工具 schema 编译兜底 | TC-H4-1 | L2 | compileParameters 产物为合法 JSON Schema（smoke 用例 1e） |
| H4 | 8 原生工具注册清单 | TC-H4-2 | L2 | MCP tools/list 含 SODP_status + 6 编排工具（mock 网关） |
| H5 | isToolExposed 域+写门禁 | TC-H5-1 | L1 | core 域白名单、full 放行、readonly 拒写、confirm 放写；override 逐名仲裁 |
| H5 | resolveDomains 词法解析 | TC-H5-2 | L1 | 'full'/'core'/组合/未知词告警/空默认 core |
| H9 | probeConnection 双头鉴权 | TC-H9-1 | L2 | mock 网关收到 X-API-Key + Bearer（smoke 用例「双头鉴权」） |
| H9 | probe 错误语义 | TC-H9-2 | L1 | 401/403 → Key 无效提示；超时 → 超时提示；524 → UPSTREAM_HTTP_524 |

### 2.2 Remote RPC（lib/remote-service.js）

| FP | 功能点 | TC | 层 | 断言要点 |
| --- | --- | --- | --- | --- |
| H6a | marker 契约 version+invocation | TC-H6a-1 | L1 | 描述符 {version:1, methods[{method, invocation:{kind:'direct'}}]} 自校验通过；坏形状放弃注册 |
| H6b | ctx.plugin 注册路径 | TC-H6b-1 | L4 | Electron/真机分支断言（smoke 在 app runtime 100/100 含注册成功用例） |
| H6c | execTool 白名单 | TC-H6c-1 | L1/L2 | 非 sodp_ 前缀拒绝；readonly 拒写工具（零网关请求）；core 域外拒绝 |
| H6c | execTool 执行与超时 | TC-H6c-2 | L2 | mock 网关 200 → {ok,data}；SodpHttpError → UPSTREAM_HTTP_<status>；超时 → EXEC_FAILED |
| H6c | 结果体积护栏 | TC-H6c-3 | L1 | clampExecResult：>200KB 逐级截断附 truncated；不可序列化折叠 |
| H6c | 宽容入参解码 | TC-H6c-4 | L1 | coerceObjectArg：JSON 字符串双重编码兼容；非对象 → INVALID_ARGS |
| H6d | health 只读策略回显 | TC-H6d-1 | L5 | 真实 health 返回 writeMode/domainConfigured/exposedToolCount 且无明文 |
| H6e | 历史方法透传 | TC-H6e-1 | L4 | historyAppend 落盘 + historyList 读回（隔离目录） |

### 2.3 历史档案（lib/history-store.js）

| FP | 功能点 | TC | 层 | 断言要点 |
| --- | --- | --- | --- | --- |
| H7a | append 补 id/ts | TC-H7a-1 | L1 | 多余字段保留；自动建目录 |
| H7b | list 先 prune + 过滤 | TC-H7b-1 | L1 | 8 天前记录被剔除且文件重写；keyword/severity/verdict/source/targetType/sinceTs/limit/ts 倒序 |
| H7c | prune 幂等与护栏 | TC-H7c-1 | L1 | 二次 prune removed=0；文件不存在 removed=0；2MB 超限保留最新 1000 |
| H7d | 跨进程持久 | TC-H7d-1 | L4 | 新进程读同一 JSONL（e2e E2E-6） |

### 2.4 编排工具（lib/tools/*.js）

| FP | 功能点 | TC | 层 | 断言要点 |
| --- | --- | --- | --- | --- |
| H8a | investigate 全景管线 | TC-H8a-1 | L2 | 内网 IP 不触发情报；partial_errors；20KB 截断；<24KB；detail 404 抛错（smoke 用例 3） |
| H8b | triage-alarm 输出结构 | TC-H8b-1 | L2 | alarm_summary/alarm_detail/IOC 富化/partial_errors（mock 网关） |
| H8c | batch-ioc 分桶 | TC-H8c-1 | L2 | malicious/suspicious/clean/internal_skipped；判型去重 |
| H8d | local-forensics 零文件字节 | TC-H8d-1 | L2 | Hash 精确 + 请求体无文件字节；../../ 越界拒绝 |
| H8e | export-report 路径安全 | TC-H8e-1 | L2 | 绝对路径越界拒绝；markdown 渲染落盘 |
| H8f | triage-pending 聚合 | TC-H8f-1 | L2 | 同源同威胁合并、等级排序、富化、下钻建议（smoke 用例 3b） |

### 2.5 MCP 适配器（mcp/newpi-mcp-server.mjs）

| FP | 功能点 | TC | 层 | 断言要点 |
| --- | --- | --- | --- | --- |
| H8-2a | 53 工具目录转发 | TC-H8-2a-1 | L2/L5 | tools/list 数量与真机一致；L5 直接对照 /v1/agent/tools |
| H8-2b | readonly+core 护栏 | TC-H8-2b-1 | L2 | 无 readOnly:false 工具；写工具 tools/call isError；bi/worker 过滤（smoke 用例 2） |
| H8-2c | confirm+full 放行 | TC-H8-2c-1 | L2 | 写工具出现且可透传 |
| H8-2d | incident_create 门控 | TC-H8-2d-1 | L2 | enableIncidentCreate=enabled 且 confirm 才出现；词法值门控通道 |
| H8-2e | enum+type schema | TC-H8-2e-1 | L0 | 适配器与本地工具 schema 的 enum 节点均带 type（激活坑） |

### 2.6 控制台 UI（client.js）

| FP | 功能点 | TC | 层 | 断言要点 |
| --- | --- | --- | --- | --- |
| C1 | 槽位注册 | TC-C1-1 | L4 | sidebar.panellist + main keyed（e2e E2E-0） |
| C2 | callSodp 信封 | TC-C2-1 | L1 | RPC {ok,value} 双层解包 → {ok,data,errorHint}；RPC 不可用降级；超时 30s |
| C3 | useConsoleHealth 降级链 | TC-C3-1 | L4 | RPC health → 凭据 describe → unknown；徽标文案三态 |
| C4 | 5 Tab 骨架切换 | TC-C4-1 | L4 | 每 Tab 渲染无异常 + 文本节点 >0（渲染探针） |
| C5 | 态势页真实数据 | TC-C5-1 | L3 | 真实 pending 数、攻击类型 TopN、热力矩阵、KPI 口径 |
| C5 | 态势页重试恢复 | TC-C5-2 | L4 | 加载/失败占位 → 点重试 → 数据渲染（e2e E2E-4b） |
| C6 | 值班台聚合 | TC-C6-1 | L3/L4 | 真实聚合组渲染；汇总 Tag 采样+total |
| C6 | 值班台降级 | TC-C6-2 | L4 | 524 时错误占位 + 重试按钮 + 点击重拉（e2e E2E-2a） |
| C6 | 一键研判单行 | TC-C6-3 | L4 | 点击 → running → 结论卡（定性/依据/建议）→ 真实归档落盘 |
| C6 | extractTriageVerdict | TC-C6-4 | L1 | threat/blocked/fp/unknown 分类链；原始 JSON 兜底 |
| C6 | triageResultToRecord | TC-C6-5 | L1 | history-store 结构齐全 + 展示字段（sevKey/intelTag） |
| C7 | 历史双源合并 | TC-C7-1 | L3/L4 | 本地在前平台在后；单源失败不掩盖（partial）；refreshKey 重拉 |
| C7 | historyRecordToView | TC-C7-2 | L1 | sevKey 优先、时间格式、evidence 直通/数组、writtenBack |
| C7 | platformReportToView | TC-C7-3 | L1 | RPT-id、type 映射、时间窗口摘要 |
| C8 | detectIocType | TC-C8-1 | L1 | IPv4/IPv6(含 v4-mapped)/domain/url/sha256/sha1/md5/hash；空 → null |
| C8 | FQL validate→query | TC-C8-2 | L4 | 校验失败不拦截执行（黄色提示）；结果表 5 列；total 命中数 |
| C8 | ip_profile 全零处理 | TC-C8-3 | L1 | 0001-01-01 / 0 值 → '-' |
| C9 | 设备状态判定 | TC-C9-1 | L1 | disabled→offline；<15min 心跳在线；CPU>85 → warn（仅在线）；metrics 宽容 |
| C9 | 客户名映射 | TC-C9-2 | L3/L4 | 真实 customer_list 命中显示名称；失败回退 客户{id} |
| C10 | readonly 写护栏 | TC-C10-1 | L4 | 无 remote/readonly 时全部写入口不渲染（探针文本断言） |
| C10 | confirm 弹窗 Diff | TC-C10-2 | L4 | 弹窗标题+原值/拟写+事件 ID 校验 |
| C10 | 取消零 RPC | TC-C10-3 | L4 | 取消关闭弹窗且写调用计数不变 |
| C10 | 确认执行全链路 | TC-C10-4 | L4/L5 | 404 负样本：RPC 到达平台 → 错误提示 → 不归档；成功路径不测（零生产副作用铁律） |
| C11 | 对话溯源降级 | TC-C11-1 | L4 | uiWorkspace 缺失 → 提示不崩溃；存在 → startSession 调用 |
| C12 | 归档链路 | TC-C12-1 | L4 | appendHistory 落盘 + HistoryTab refreshKey 重拉可见 |
| C12 | 跨进程持久 | TC-C12-2 | L4 | e2e E2E-6 |
| C13 | 真实回放全 Tab | TC-C13-1 | L3 | 真实 payload 驱动 5 Tab 关键内容（real-replay 等价集） |

### 2.7 平台契约（blackbox，只测契约不变性）

| FP | 功能点 | TC | 层 | 断言要点 |
| --- | --- | --- | --- | --- |
| P1 | 工具目录 53 个 | TC-P1-1 | L5 | GET /v1/agent/tools 数量稳定；incident_create 不在目录（写路径走 MCP 本地） |
| P2 | alarm_search 分页 | TC-P2-1 | L5 | ps=50 → 200 + data 数组 + pagination.total |
| P3 | incident_stats 七态 | TC-P3-1 | L5 | 七键齐全且数值非负 |
| P4 | 情报 1002 语义 | TC-P4-1 | L5 | 未命中 status=1002（中性） |
| P5 | 写路径 404 负样本 | TC-P5-1 | L5 | append_narrative id=99999999 → 404 类（零副作用） |
| P6 | 峰值容量 | TC-P6-1 | L5 | 记录 pending 检索耗时样本；>15s 记 WARN（CF 524 容量问题，非插件缺陷） |

---

## 3. 执行器（test/loop-engine.mjs）

- 单文件 ESM，ASCII-only；按 §1 顺序跑 L0→L5；每层输出 `{layer, tc, pass, detail}` 结构化结果到 `docs/TEST_REPORT.md` 的数据源 JSON（`docs/.test-results.json`）。
- L2/L4 以 spawn 子进程运行既有资产并解析汇总行（`ALL GREEN: x/x`），解析每条 `PASS/FAIL` 明细。
- 失败即收集，不中断后续层；最终汇总 exit code = 失败 TC 数。
- 重试纪律（L3/L4/L5）：单 TC 失败重试 ≤2 次；仍失败记 FAIL 并附最后错误。

## 4. 缺陷分级（报告用）

| 级别 | 定义 |
| --- | --- |
| S1 | 功能不可用/数据错误/护栏失效 |
| S2 | 功能可用但降级路径缺失或体验受损 |
| S3 | 文案/口径/边缘提示问题 |
| OBS | 观察项（平台容量、外部依赖） |

## 5. 已知基线（执行前必读）

- 平台 pending 检索（36 万级）晚间峰值源站 >15s → CF 524：**平台容量问题**，控制台降级设计（错误占位+重试）为被测正确行为。
- `sodp_incident_create` 不在远程网关目录（写事件走 MCP 本地工具或平台页面）。
- 情报未命中 status=1002 为中性结果。
- macOS 本机 Electron runtime 冒烟多 1 条注册分支断言（100/100 vs 99/99）为预期差异。

## 6. 本轮新增测试实现清单（执行前逐项落地）

1. TC-H2-2/H3-1/H5-x/H9-2/H6c-x/H7x/C2-1/C6-4/C6-5/C7-2/C7-3/C8-1/C8-3/C9-1 → `test/loop-engine.mjs` L1 内联断言（直接 import 纯模块 + client.js 工厂求值提取闭包纯函数）。
2. TC-C13-1 → L3 真实回放（复用 e2e harness 的 renderTab + REAL execTool 回放 5 Tab 关键内容断言）。
3. TC-C10-x/C12-1/C6-2/C5-2 → 已由 `test/e2e-selftest.mjs` 覆盖（L4 spawn 解析）。
4. TC-P1~P6 → L5 直接网关断言（只读 + 404 负样本）。
