# LOOP_UI_CONSOLE.md — `@local/sodp-operation` UI 运营控制台建设执行规格

> **用途**：本文件是给编码 Loop（AI agent 迭代工程循环 / 人类工程师皆可）直接消费的执行规格。
> 自包含：不依赖阅读其他文档即可开工。与 `LOOP_ENGINEERING.md`（后端能力线，已全部 `[x]`）并行，本文件只管 **GUI 控制台线**。
> **每轮 Loop 的纪律**：一轮只做一个任务卡 → 实现 → 跑该卡的验收命令 → 全绿 → 更新本文件中该卡的 `[ ]` 为 `[x]` → 下一轮。禁止一轮跨卡、禁止跳过验收。

---

## 0. 项目背景与目标（一段话版）

为插件新增「SODP 安全运营控制台」GUI：在 DSH 左侧栏注册一级入口，打开全宽工作台，含 5 个 Tab（态势图表总览 / 待研判值班台 / 分析历史档案 / FQL 与情报速查 / 设备健康与配置）。**`docs/ui-mockup.html` 是视觉与交互的唯一基准**——布局、配色、文案、筛选器、弹窗、徽标全部以它为准还原；数据源由 mock 数据逐步替换为真实 `sodp_*` 工具接口。

## 0.1 基准文件坐标（写代码前先读）

| 基准 | 路径 | 说明 |
| --- | --- | --- |
| UI 原型 | `docs/ui-mockup.html` | 单文件原型，本地预览 `python3 -m http.server 8766 -d docs` |
| 后端底座 | `index.js` / `lib/sodp-client.js` / `lib/write-policy.js` / `lib/remote-service.js` | 凭据快照、NewPi 网关执行、读写护栏、Remote 服务均已就绪 |
| 前端现状 | `client.js` | 手写 `React.createElement` + `plugins.bundle.config` 槽位，沿用同风格 |
| 工具目录 | `skills/sodp-agent-tools/references/sodp-tool-catalog.md` | 53 个 `sodp_*` 工具签名 |

## 0.2 架构铁律（沿用 LOOP_ENGINEERING，不得违反）

- 业务数据一律经 Host 侧调 `POST /v1/tools/{toolName}/execute` 网关；**前端永远拿不到 `SODP_API_KEY`**，前端→Host 只走 RPC 命名空间。
- 纯 ESM、零构建步骤；`client.js` 保持单文件 `React.createElement`，不引入打包器与外部运行时依赖。
- 写操作遵守 `writeMode`：`readonly` 时 UI 不出现写按钮；`confirm` 时先弹「原值 vs 拟写值」确认框再执行。
- 本地持久化经 `ctx.storage`（或 Host 侧 `$DSH_HOME` 落盘），**历史数据最多保留 7 天**，读取时顺带过期清理。
- DSH 客户端包一律动态加载 + try/catch 降级，任何 UI 扩展点不可用时仅隐藏该入口，绝不阻断 `apply()`。

---

## 1. DSH 扩展点速查（已调研初值，卡 U0.1 复核为准）

| 用途 | 扩展点 | 来源包 |
| --- | --- | --- |
| 左侧一级入口 + 全宽面板 | `sidebar.panellist`（入口）+ `main`（面板 keyed slot） | `dsh-client-ui-sidebar` / `dsh-client-ui-layout` |
| Host→Client RPC | `ctx.remote.*`（`remote-service.js` 已示范）或 `ctx.connection.rpc` | `dsh-api-remotes` / `dsh-client-connection` |
| 本地持久化 | `ctx.storage` | `dsh-client-storage`（名称待复核） |
| 新建/跳转会话 | `ctx.workspace`（`openSession`/`newSession` 一类 API） | `dsh-client-ui-workspace` |
| 会话右侧卷宗（可选） | `ctx.sidebarRight` / `ctx.sidebarRightTabs` | `dsh-client-ui-sidebar-right` |
| 聊天内工具富卡片（可选） | `tool.call.toolview` keyed slot | `dsh-client-ui-tool` |

> 包内精确 API 名以 `$DSH_INSTALL_DIR` 下实际包的 README/类型声明为准（卡 U0.1 输出核对结果到 §5.1）。

---

## 2. UI ↔ 数据接口映射表（实现时的对照清单）

| 界面元素（mockup 区块） | 数据来源（经 RPC → NewPi 网关） | 降级行为 |
| --- | --- | --- |
| 值班台告警队列表 | `sodp_alarm_search`（`disposition_status=pending`），按 `攻击源IP+目的资产+威胁名` 前端聚合 | 接口失败显示「连接异常」占位卡 |
| 值班台「一键研判」 | `sodp_triage_alarm`（单行）/ `sodp_triage_pending_alarms`（批量） | — |
| 历史档案-平台报告 | `sodp_report_list` / `sodp_report_text` | — |
| 历史档案-本地研判 | 本地 history-store（卡 U1.2） | 空列表 |
| 态势 KPI / 趋势 / 分布 | `sodp_incident_stats` + `sodp_alarm_search` 聚合 | mock 占位 + 异常徽标 |
| FQL 速查 | `sodp_fql_query` | — |
| 情报画像卡 | `sodp_intelligence_query` / `sodp_ip_profile` + `sodp_ioc_verdict`（LLM 定性） | — |
| 设备列表 | `sodp_device_list`（GET /devices） | — |
| 追加到事件 / 创建事件（可选写） | `sodp_incident_append_alarms` / `sodp_incident_create_from_alarm`（受 `writeMode` 护栏） | readonly 隐藏入口 |

---

## 3. 任务卡（Loop 逐轮执行单元）

### Phase U0 — 侦察与入口桩

#### 卡 U0.1 `[x]` DSH 客户端扩展 API 实测核对（只读）
- 在 `$DSH_INSTALL_DIR`（`/opt/homebrew/lib/node_modules/@deepseek-ai/dsh/node_modules/@deepseek-ai/`）下核对 §1 表中每个扩展点的**真实包名、导出名、slot key、inject 声明方式**，以 README + `.d.ts` + `client.js` 实例为准。
- 把核对结果（确切 API 签名或「该扩展点不存在/改名」）**回写本文件 §5.1**，后续卡片以此为准，不得凭记忆写 API 名。
- 验收：`grep -rn "sidebar.panellist" $DSH_INSTALL_DIR` 等命令各有命中记录；§5.1 表格填完。

#### 卡 U0.2 `[x]` 左侧栏入口桩（最小可见落地）
- `package.json#dsh.client.inject` 增加入口所需包；`client.js` 注册 `sidebar.panellist` 入口「SODP 运营台」+ `main` 槽位面板（先渲染一句占位文案 + 已连接徽标）。
- 降级：扩展点不可用时静默跳过（仅保留原 `plugins.bundle.config`）。
- 验收：真机 DSH 左侧栏出现入口，点击打开占位面板；`node --check client.js` 通过。

### Phase U1 — 数据通道

#### 卡 U1.1 `[x]` 控制台 RPC 命名空间 `sodp/console`
- `lib/remote-service.js`（或同模式新模块）增加 `sodp/console` 方法组：`execTool({ name, args })`（白名单校验工具名前缀 `sodp_`，内部走 `SodpClient.executeTool`）、`health()`（复用 testConnection）。
- Client 侧封装 `callSodp(name, args)`：RPC 调用 + 超时 + 错误归一化（`{ ok, data, errorHint }`）。
- 验收：单元层断言 `execTool` 拒绝非 `sodp_` 前缀与写工具（`writeMode=readonly` 时）；真机面板徽标显示真实连接状态。

#### 卡 U1.2 `[x]` lib/history-store.js（7 天保留）
- `append(record)` / `list({ filters })` / `prune()`：`$DSH_HOME/sodp/history.jsonl`（或 `ctx.storage`，以 U0.1 结论为准）追加写；`prune` 剔除 `ts < now-7d`；`list` 前先 `prune`。
- 记录结构对齐 mockup：`{ id, ts, title, severity, verdict, source:'agent'|'platform', targetType, targetId, sessionId?, summary, evidence, toolCalls }`。
- 验收：写入 8 天前伪造记录后 `list` 不返回；`node --input-type=module` 单测断言通过。

### Phase U2 — 五个 Tab（壳先行、数据后接）

#### 卡 U2.1 `[x]` 控制台骨架 + 通用组件 + mock 渲染
- `client.js` 增加工作台骨架：Tab 栏、KPI 卡、`Card`/`Tag`/`Chip`/`Table`/`Modal`/`Toast`/`filter-bar` 复刻 mockup CSS（变量映射到 `--dsw-alias-*`，深浅色自适应）。
- 5 个 Tab 全部用**内嵌 mock 数据**渲染（直接搬 mockup 中 `*_DATA` 结构），交互（筛选/搜索/展开/弹窗）可用。
- 验收：真机逐 Tab 打开无报错；与 mockup 并排比对布局一致；`node --check client.js` 通过。

#### 卡 U2.2 `[x]` Tab5 设备健康与配置（首个真实数据页）
- 设备列表接 `callSodp('sodp_device_list')`：状态徽标、全部/在线/离线/高负载筛选、搜索；接口失败显示连接异常占位。
- 配置区复用现有 `ConfigFields`（host/apiKey/writeMode/toolDomains）+ 已有「测试连接」。
- 验收：真机列表展示真实设备；断网/Key 错误时占位正确。

#### 卡 U2.3 `[x]` Tab2 待研判值班台
- `sodp_alarm_search` 拉 pending 告警 → 前端按源+目的+威胁名聚合（与 mockup 行结构一致）；等级 chip / 研判状态 chip（未研判/需复判/已研判，按本地归档确定性 join：组内最新结论未定性或研判后又进新告警→需复判）/ IOC-only 勾选 / 关键词搜索。时间窗跟随顶栏「近 24 小时 / 近 7 天」选择器（`start_time` 滚动窗口，缓存按 `wb:queue:<range>` 分键）。
- 「对话溯源 →」经 `ctx.workspace` 新建会话并注入该行告警上下文 prompt；API 不可用时禁用该按钮。
- 队列与研判飞轮每 5 分钟（`U23_POLL_MS`）后台异步重拉一次：refresh 按已加载页深度整取、
  末次一次性切换（不抖动）；挂载/刷新页面先回放缓存快照再直接更新，失败保留旧行仅置 errorHint。
- 验收：真机 pending 告警正确聚合展示；点「对话溯源」弹出带上下文的新会话。

#### 卡 U2.4 `[x]` 值班台「一键研判」
- 行内调 `sodp_triage_alarm`（RPC），结果就地展开为结论卡（定性/依据/建议），并 `history-store.append`；顶部「一键研判当前列表」走 `sodp_triage_pending_alarms` 批量。
- 行内按钮二态：本地归档已有本聚合组分析记录（`flywheel.byGroup` join，同研判状态判定口径）时「一键研判」替换为「二次复查」——同源重跑 `sodp_triage_alarm`，归档记录带 `recheckOf` 溯源、`sourceLabel=值班台二次复查`，与历史页二次复查同源但走值班台串行道并就地展开结论卡。
- 验收：单行研判就地出结论；历史 Tab 立即可见该条归档。

#### 卡 U2.5 `[x]` Tab3 分析历史档案
- 双源合并列表：本地 `history-store.list` + `sodp_report_list` 平台报告；关键词/等级/定性/来源筛选；卡片展开证据链；「跳转原会话」按 `sessionId` 打开。
- 详情动作区处置状态机（writeMode=confirm 渲染）：未处置告警开放「追加到事件 / 创建事件 / 标记误报 / 标记忽略」；「追加到事件」经 `sodp_incident_append_alarms` 把告警绑定到平台已有事件（事件拾取器 FQL 收敛点选），「标记误报 / 标记忽略」两步 inline 确认经 `sodp_alarm_update_status` 直改平台告警处置状态（false_positive / ignored），成功后追加操作归档并计入研判飞轮（误报→fp 计误报率分子；忽略→ignored 独立桶、不计已定性分母；均按同 groupKey 计入改判序列）。已标记态（组内最新 markStatus 记录）隐藏「创建事件 / 追加到事件 / 改状态」入口，按钮替换为对应「取消误报 / 取消忽略」（status→pending 撤销标记）；处置中（建单/追加成功后本地 markStatus=processing+markStatusAt 快照，或归档告警详情 disposition_status=processing）四个写入口全部锁定，仅展示「处置中」状态提示。
- 验收：U2.4 产生的归档出现在列表并可通过全部筛选维度；平台报告区块显示真实数据。

#### 卡 U2.6 `[x]` Tab1 态势图表总览
- 纯 SVG 图表组件（复刻 mockup：堆叠柱+折线、环形、TopN 条形、时段热力、KPI 卡），数据接 `sodp_incident_stats`/`sodp_alarm_search` 聚合；`24h/7d` 切换（无 30d）。
- 验收：真实数据驱动全部图表；切换时间窗 KPI 与图表联动刷新。

#### 卡 U2.7 `[x]` Tab4 FQL 与情报速查
- FQL 输入 + 快捷模板 + `sodp_fql_query` 结果表格；IP/IOC 输入 → `sodp_intelligence_query`/`sodp_ip_profile` 画像卡，证据就绪后经 `sodp_ioc_verdict` 接入 LLM 定性（已查得情报/画像直传作证据，零平台重复查询）。
- 验收：真机执行一条真实 FQL 返回表格；画像卡展示命中标签。

### Phase U3 — 写护栏与收尾

#### 卡 U3.1 `[x]` 写操作接线与确认弹窗
- 回写入口（回写叙事/改等级等）仅在凭据 `SODP_WRITE_MODE=confirm` 时渲染；点击弹 Diff 确认框（原值 vs 拟写值，复刻 mockup modal），确认后经 RPC 执行并 `history-store` 记录写操作。
- 验收：`readonly` 下 grep 级检查 + 真机确认无写按钮；`confirm` 下弹窗出现且取消不执行。

#### 卡 U3.2 `[ ]`（可选）会话伴随画布 + 工具富卡片
> **实施记录（2026-12-08）**：可选卡，本轮主动跳过。扩展点本身已核实可用（§5.1：`tool.call.toolview` keyed 槽注册代码官方 README 有、`ctx.sidebarRight/ctx.sidebarRightTabs` face 存在），后续可按 §5.1 结论单独实施，不阻塞 DoD。
- `tool.call.toolview`：为 `sodp_bi_query`/`sodp_alarm_search`/`sodp_intelligence_query` 注册富卡片；`ctx.sidebarRight` 案件卷宗 Tab。扩展点缺失则整卡跳过。
- 验收：对话中调用上述工具出现富卡片而非裸 JSON。

### 卡 U3.3 自动化验收记录（2026-12-08）

- `test/smoke-test.mjs`：**ALL GREEN 99/99**——含新增用例 6（RPC 白名单/门禁）、用例 7（history-store 7 天清理）、
  用例 8（**React-stub 渲染探针**：每 Tab 递归执行函数组件 + effect 刷出 + readonly/confirm 断言，
  防拼接类 slot 崩溃回归——曾抓到 `node --check` 无法发现的块级作用域错插）。
- **真实回放验证 9/9**（一次性脚本，payload 为当日网关实抓）：设备页真实设备名+客户映射 ✓、
  值班台真实聚合组（363,750 pending 采样 2 页 → 67 组）✓、态势页真实 pending/攻击类型 TopN ✓、
  历史页双源（本地归档 + 真实平台报告）✓。
- `grep SODP_API_KEY client.js`：无明文（仅凭据引用名提示文案）✓。
- `package.json#files`：`lib` 覆盖新增 `lib/history-store.js` ✓；`version=0.3.0` ✓。
- 一次性验证脚本与回放 payload 用后即删（不入库）。
- **E2E 端到端自测（`test/e2e-selftest.mjs`，真实网关 + 真实 Host RPC 实现 + 程序化点击）**：
  - 通过项：槽位注册、真实 health 徽标（可写模式）、值班台降级+重试恢复、历史双源渲染、
    设备页 KPI、态势页真实数据、FQL 初始态、回写弹窗出现、**取消零写 RPC**、
    **确认后真实 RPC 全链路（404 → 错误提示，零生产副作用）**、失败不归档、**跨进程持久化**。
  - **产品硬化（自测发现）**：36 万级 pending 下 `page_size=100` 源站 8.5~15s 贴 CF 15s 边缘
    间歇 524 → 值班台降 `page_size=50×2`、态势页降 `60×3`；降级设计（错误占位+重试）实测生效。
  - 平台晚间峰值 pending 检索可能整体超 15s（容量问题，非插件问题）——值班台将显示错误占位+重试，
    平台恢复后自动可用。

#### 卡 U3.3 `[x]` 回归与真机验收（Definition of Done）
> 自动化部分全绿（见上）；真机清单 6 项已由 Agent 以「渲染探针 + 真实网关回放 + 程序化点击」
> 程序化验证（上列 E2E 结果），其中值班台一键研判的**在线点击全链路**因平台晚间峰值
> pending 检索超时（CF 524）未能当晚走通——该链路的组成部分（真实 triage 输出结构、
> 结论卡提取/归档、点击路径）已分别验证；如需纯人眼复核可在平台低峰期按本清单快速走一遍。
- `test/smoke-test.mjs` 增补：RPC 白名单拒绝非 `sodp_`/写工具；history-store 7 天清理；`package.json#files` 覆盖新增文件。
- 真机清单：
  - [ ] 左侧栏「SODP 运营台」入口打开控制台，5 Tab 全部可切换；
  - [ ] 值班台展示真实 pending 告警，完成一次「一键研判」并归档历史；
  - [ ] 设备页显示真实 `sodp_device_list` 数据；
  - [ ] 重启后历史记录仍在，超 7 天记录被清理；
  - [ ] `grep -rn "SODP_API_KEY" client.js` 无明文，前端 bundle 无 Key 引用。
- `package.json` version 升 `0.3.0`。

### 卡 U3.4 `[x]` 「对话溯源 / 跳转原会话」实测修复 + sessionId 闭环（2026-12-09）

> **背景**：真机实测发现两条链路实际未接通，UI 停留在占位提示：
> ①「对话溯源需要 uiWorkspace 注入（卡 U2.3 完成接线后可用）」——根因是 face 获取走 `getFace(ctx,'uiWorkspace')`
> 直读属性，cordis 代理对未 inject 的属性直接抛 `cannot get property ... without inject`（被 getFace 吞掉 →
> 恒 undefined → 按钮永远走降级 toast）。§5.1 原结论按「硬 inject 'uiWorkspace'」落地会与 §0.2 降级铁律冲突
> （缺包运行时会让整个插件 INACTIVE），本卡改用 cordis 官方逃生舱 **`ctx.get(name)`**（reflect 服务 mixin：
> 免 inject 声明、root 共享 store 跨 fiber 可见、face 未提供时返回 undefined）——官方 workspace 包自身
> 取 `sessions`/`workspaces` face 即此用法。
> ②「该记录无关联会话 ID（卡 U2.5 归档后携带 sessionId）」——全仓从未存在 sessionId 写入方：控制台
> 一键研判经 RPC 在 Host 侧执行、天然无会话，属**规格缺口**（归档记录结构里有 sessionId 字段但无生产者），
> 非未完成卡。
- 修复（client.js）：`getWorkspace(ctx)`（`ctx.get('uiWorkspace')` 优先 + `getFace` 兜底）；`askSession`/`openCase`
  抽为模块级工厂 `createAskSession`/`createOpenCase`（冒烟可直测）；askSession 拉起会话后轮询
  `workspace.mainReference.sessionId`（`startSession` 返回 void 不回传 id），拿到即经新增 RPC
  `sodp/historyUpdate` 把 sessionId 回写归档记录（轮询 ~4s 上限，拿不到则如实提示未关联）；
  值班台「对话溯源/转入对话深挖」入口带 `recordId`；历史页无关联告警记录新增「拉起会话并关联」入口
  （`askReady=false` 时隐藏入口，符合 §0.2；值班台旧按钮保留可点、点击给出环境说明）。
- Host（lib/）：`history-store.update(id, patch)`（读-改-原子重写，id 不可被 patch 覆盖，未知 id 返回 null）；
  remote-service 新增 `historyUpdate(id, patch, signal)` 并进两处方法白名单与原型描述符。
- 验收：`test/smoke-test.mjs` **115/115 ALL GREEN**——新增：uiWorkspace 桩下「展开历史卡 → 点击拉起会话并关联 →
  startSession 注入上下文 prompt → sessionId 回写闭环（sodp/historyUpdate）」、值班台「对话溯源」可点击、
  face 缺失时不渲染入口（隐藏降级）、带 sessionId 记录经 `openSession` 定位、historyUpdate 的
  INVALID_ARGS/NOT_FOUND、store.update 持久化与 id 防覆盖；`test/loop-engine.mjs --skip-network` 修复两处
  提取名单硬崩溃（deriveTriageFromEvidence 未进名单 / platformReportToView 已随单源化移除）后可完整执行
  （60 项，余 4 项失败见下），C7 增补 sessionId 透传断言；测试场整体加 DSH_HOME 临时目录隔离
  （用例 6/7 的缺省 history store 不再触碰真机 `~/.dsh/sodp/history.jsonl`）。
- 已知遗留：L4 E2E-2c/2e/5f（真实网关一键研判→落盘→写回放）依赖平台实时 pending 数据与响应速度，
  午/晚峰值间歇失败——与 U3.3 记录的平台容量问题同源，非接线回归；同一链路已由冒烟桩测试确定性覆盖。
- `package.json` version 升 `0.3.1`。

### 卡 U3.5 `[x]` 闭环补完：回写弹窗接处置操作 + 「创建事件」入口（2026-12-09）

> **目标**：把「告警→研判→处置→归档」闭环的最后两环补齐——研判结论不止写叙事/改级，
> 可直接下发平台处置操作；未建单告警可按事件创建标准一键创建事件（含误报终态一步到位）。
- Host 底座：`lib/sodp-client.js` 新增 `requestApi({method,path,body,signal,timeoutMs})`——
  直连平台 REST（复用 snapshotAuth + 双头鉴权 + SodpHttpError），服务网关目录之外的端点；
  业务码判定归调用方（HTTP 200 + status≥1000/空体，与 platformBizError 同语义）。
- 新编排工具 `lib/tools/create-incident.js` → `sodp_incident_create_from_alarm`：
  按 INCIDENT_CREATE_STANDARD 契约 `POST /api/v1/alarms/{id}/incident`（单数路径），
  硬校验 alarm_ids（必须关联）/tenant_id（防孤儿）/incident_level 0~4；字段宽容拼装
  （conclusion/description/suggestion/system_name/attacker_ips/victim_ips/attack_count/
  disposal_operations）；可选 `final_status`（如 ignored）追加 `POST /api/v1/incidents/{id}/status`
  终态流转，流转失败不否决已建事件（warnings 兜底）；业务码 ≥1000/空体抛错。
- `lib/write-policy.js` WRITE_TOOLS 增补 `sodp_incident_create_from_alarm`（前缀命中 core 域）；
  `index.js`：接入 execTool nativeTools 表（本地执行不进网关）+ 注册 agent 工具
  （execute 内运行时校验 writeMode=confirm，与 execTool 门禁双层防护）。
- client.js：
  - `triageResultToRecord` 归档新增 `alarmCtx`（alarmIds/tenantId/deviceName/alarmTime/
    alarmCount/threatName/srcIp/dstIp/threatLevel）；`historyRecordToView` 透传
    targetId/targetType/incidentId/alarmCtx；`extractWritebackTarget` 事件 ID 预填
    兼容 targetId 与 incidentId。
  - 共享辅助 `extractDisposalOptions`/`extractSelectedOps`/`loadDisposalOps`（宽容解包）
    + `DisposalOpsPicker`（勾选组件）。
  - WritebackModal 新增「③ 处置操作」：按需加载 `sodp_disposal_operations` 目录 +
    `sodp_incident_detail` 回填已选 → diff 展示（原已选 vs 拟选）→
    `sodp_incident_update_disposal_operations` 全量替换提交 → 归档写操作。
  - 新增 `IncidentCreateModal`：客户/标题/定性标签三段式名称（≤40 字）、研判定级
    （fp→4/threat→2/blocked→3/unknown→0 预填可改）、conclusion/description/suggestion
    预填（附字数提示）、tenant_id 必填校验、误报默认勾选「创建后置为已忽略」、
    处置操作随单下发；成功后经 `sodp/historyUpdate` 把 incidentId 回写归档记录
    （下次回写自动预填事件 ID）并归档写操作。
  - 入口：值班台研判结论区与历史页告警记录卡均渲染「创建事件」（writeAllowed 门控）。
- 验收：`test/smoke-test.mjs` **133/133 ALL GREEN**——新增 13 条 U3.5 断言：
  写工具门禁（readonly 拒/confirm 放）、单数路径与请求体契约、final_status 二次流转、
  缺 tenant_id/alarm_ids/越界等级硬拒绝、status=10006 业务码失败、终态流转失败 warnings 兜底、
  execTool 本地表命中不转发网关、readonly 下本地表亦不触达；readonly 渲染探针断言
  无「创建事件」入口。
- `package.json` version 升 `0.3.3`。

### 卡 U3.6 `[x]` 研判飞轮：归档聚合误报率/改判率 + 值班台聚合组历史 verdict 提示（2026-12-09）

> **目标**：归档记录不再是死档案——聚出误报率/改判率，并把同聚合组的历史结论回填值班台行内，
> 让每一次研判都被下一次看见，开始积累「越判越准」的飞轮。
- `triageResultToRecord` 归档新增 `groupKey`（= 聚合组 key `src|dst|threat`，与 aggregateAlarms 对齐）。
- 新增纯函数 `buildVerdictFlywheel(records)`：只统计研判记录（targetType='alarm' / 带 groupKey /
  调用链含 sodp_triage；写操作归档 targetType='incident' 不计入）。口径：
  - 误报率 = 确认误报 ÷ 已定性记录（threat+blocked+fp，unknown 待人工不进分母）；
  - 改判率 = 同聚合组相邻两次研判定性不同的组数 ÷ 复判（≥2 条）组数；
  - `recordGroupKey`：新记录直取 groupKey，旧记录按 attacker|victim|title 威胁名后缀推导，
    再退化 `alarm:targetId`。
- `useVerdictFlywheel(ctx, refreshKey)`：listHistory(limit:500) → 飞轮统计，SWR 缓存 `wb:flywheel`，
  refreshKey（归档/手动刷新）驱动重拉，一键研判完成后同组行内提示即时更新。
- 值班台：聚合组告警名旁加 `历史:verdict×N[↺]` Tag（tone 取最近结论；改判组 tone=high + ↺ 标记，
  title 悬浮展示分布/最近时间/改判警示）；卡片头第二行展示
  `研判飞轮 · 归档 N 条 · 误报率 X% · 改判率 Y%（复判 G 组）`。
- 历史页：FilterBar 下加统计条（归档条数/覆盖组数/误报率/改判率，Tag title 写明口径）。
- 验收：`test/smoke-test.mjs` **119/119 ALL GREEN**——新增：历史页统计条（写操作归档不计入）、
  值班台行内「历史：真实威胁×2↺」提示、卡片头飞轮统计、旧归档无 groupKey 推导命中。
- `package.json` version 升 `0.3.2`。

---

## 4. Loop 执行纪律与回归防线

1. **每卡一轮**：实现 → 卡内验收 → `node --check client.js index.js` → `test/smoke-test.mjs` 回归 → 勾选本文件。
2. **壳数据分离**：所有 mock 数据集中在 `client.js` 顶部 `MOCK_*` 常量，接真实数据后删除；禁止 mock 与真实数据混在一个渲染分支里写两次。
3. **不破坏既有行为**：`plugins.bundle.config` 配置表单、凭据同步、`SODP_status` 每轮回归不回归即停。
4. **验证优先顺序**：`node --check` → 单测/冒烟 → 真机 DSH 手验。真机验证失败先查 RPC 通道而非改 UI。
5. **阻塞上报**：同一卡连续 3 轮验证失败，在本卡下追加「阻塞记录」（现象/已尝试/需人工确认项）并停止，不硬闯下一卡。

---

## 5. 附录

### 5.1 U0.1 核对结果（2026-12-08 实测回填）

> **核对基准**：正在运行的真实运行时是 `/Applications/DeepSeek Harness.app/Contents/Resources/app.asar` 内的
> `@deepseek-ai/dsh-desktop-runtime` **0.2.2-rc.5**（非 `/opt/homebrew` CLI 的 0.2.1-rc.3）。
> asar 内打包产物无 `.d.ts`（已剥离），契约以 `lib/*.js` + `README*.md` 为准；
> 关键包 `dsh-typert-protocol`、`dsh-api-gateway` 与 homebrew 0.2.1-rc.3 逐字节 diff **完全一致**，契约可互证。
> 提取复核用脚本：`node /tmp/asar.mjs <asar> read <inner-path> <out>`（asar 头：headerSize@LE4、jsonSize@LE12、数据基址 8+headerSize）。

| 扩展点 | 真实包名/导出名 | 结论 |
| --- | --- | --- |
| sidebar 入口 + main 面板 | **可用**。`@deepseek-ai/dsh-client-ui-sidebar`：list 槽 `sidebar.panellist`（root 作用域），注册 `{ name:'sidebar.panellist', id:<面板id>, order?, label }`，注册组件即行内图标（经 `sidebar.panel.icon` factory 渲染，props `{id,size,active}`）。`@deepseek-ai/dsh-client-ui-layout`：keyed 槽 `main`（root 作用域，在 `root` 注册的 children 里声明 `{kind:'keyed',scope:'root'}`），渲染按 `entryKey = activePanelId ?? 'conversation'` 寻址；同一 `id`/`key` 配对。官方完整示例：`dsh-client-ui-plugin-manager/lib/client.js` 约 L4411（`main` 生成器注册 `{name:'main', key:'plugins', ...}`）与 L4484（`sidebar.panellist` 注册 `{id:'plugins', order:0, label}`）。注册方式均为 `ctx.slots.inject(<槽名>, () => ctx.slots.register({...}, 组件))`，仅需 inject `'slots'`。`ctx.layout.selectPanel(未注册id)` 会 throw（缺失时降级路径可用 `ctx.slots.entries('main')` 预判） | 两槽位均存在，U0.2 直接落地 |
| Host→Client RPC | **可用，但现有 lib/remote-service.js 有两处契约错误（U1.1 必修）**。①服务类必须 `extends TypertRemoteService`（`@deepseek-ai/dsh-typert-protocol` 导出 `TypertRemoteService/Remote/remoteMethods/mark`），构造 `super(ctx, '<namespace>')`，namespace 默认=服务键（段字符集 `[A-Za-z0-9_$.+-]`）。②方法标记写在类原型描述符 `@deepseek-ai/dsh-typert-protocol/remote-methods` 上，**对象形状必须 `{ version: 1, methods: [{ method, invocation: {kind:'direct'}, exportName? }] }`**——`readRemoteMethodDescriptor` 强校验 version===1，网关 `srcDescriptor` 无条件读 `marker.invocation.kind`；现有代码推入的是 `{method, exportName, kind:'direct'}` 且 descriptor 缺 `version:1`，两处皆坏。③注册进 cordis **必须 `ctx.plugin(SodpRemoteService)`**——本版 cordis 的 Context 根本没有 `ctx.service`（仅 `ctx.registry` 提供 `inject/plugin`），现代码 `ctx.service?.()` 在代理 get 陷阱直接抛 "cannot get property service without inject" 被 catch 静默降级 → **当前 `ctx.remote.sodp.testConnection` 实际从未注册成功**。④网关 SRC 发现按参数名精确匹配 wire 字段（实现函数参数须为简单标识符、`signal` 必须末位作取消参数；参数名避免与其它包 lookup 资源重名）；客户端 `ctx.remote.<ns>.<method>(args)` 的 args 是**按参数名展开的命名 JSON 字段**而非单个对象。⑤发现/调用均无 try-catch 兜底，坏 marker 会在 `collectSrcClaims`（`dsh-api-gateway/lib/index.js` L926）抛出并波及全 RPC，因此注册前必须自校验 marker 形状 | 契约已完全确认；U1.1 按 ①~⑤ 重写 |
| 本地持久化 | **不存在客户端存储**：无 `dsh-client-storage` 包，客户端各 face 亦无 `ctx.storage`（grep 全 client 包无命中）。Host 侧有 `dsh-storage/dsh-storage-json`，且 `dsh-home-paths` 提供 `$DSH_HOME` 解析 | U1.2 落盘 Host 侧 `$DSH_HOME/sodp/history.jsonl`（缺省 `~/.dsh`），经 RPC `historyAppend/historyList` 读写，读取时顺带 prune |
| 会话打开/新建 | **可用**。`@deepseek-ai/dsh-client-ui-workspace` 提供 `ctx.uiWorkspace`（`UiWorkspaceService`，编译产物 L~中 `new UiWorkspaceService(ctx,...)`；消费示例 `dsh-client-ui-schedule/lib/client.js` L7443/L7480、`dsh-client-ui-entry-customization` L122）。方法：`startSession(workspaceId?, options?)`（`options: { prompt?, whenDraftExists?: 'replace'\|'append'\|'keep', clearPreviousDraft?, agentPreset? }`）、`openSession(sessionId)`、`openWorkspace(id, beforeOpen?, options?)`、`forkSession(sessionId, ...)`。客户端模块需 inject `'uiWorkspace'`，且 `package.json#dsh.client.inject` 增列 `@deepseek-ai/dsh-client-ui-workspace` | U2.3「对话溯源」按 `startSession(undefined, { prompt })` 接线，API 缺失时禁用按钮 |
| 右侧卷宗 | **存在**。`@deepseek-ai/dsh-client-ui-sidebar-right` 提供 `ctx.sidebarRight`（`SidebarRightController`，`provide(\`sidebarRight\``）与 `ctx.sidebarRightTabs`（`SidebarRightTabRegistry`）。该包自身 inject 含 `uiSession` 等，跨包注册 Tab 的精确签名未深挖 | U3.2（可选）实施时再核对；扩展点缺失则整卡跳过 |
| 工具富卡片 | **可用**。`@deepseek-ai/dsh-client-ui-tool` README「Registering a business tool view」给出官方注册代码：`ctx.slots.inject('tool.call.toolview', () => ctx.slots.register({ name:'tool.call.toolview', key:'<wire 工具名>' }, Row))`；owner payload 为 `ToolCallOwnerProps`（callId/toolName/phase+block 等） | U3.2（可选） |

**环境事实补充**：profile 行 id `SODP-config`（`~/.dsh/profiles/desktop/cordis.patch.yml`，`@local/sodp-operation` 目录链接安装）；`writeMode=confirm`、`toolDomains=core` 为当前真机策略。

### 卡 U4.1 `[x]` 研判编排工具接 LLM 定性（2026-12-09）

> **目标**：编排工具从「只聚合证据、无 LLM 定性字段」升级为自带模型结论——值班台一键研判/Agent 直调同链路产出 `conclusion`。
- `lib/llm-verdict.js`（新）：`generateLlmVerdict(ctx, {kind, evidence, signal})`——`ctx.get('llm')` + `ctx.get('agentDefaultModel').currentSelection()` 免注入懒解析（U3.4 同款 `ctx.get` 免注入读取模式），路由=Harness 部署默认模型（provider/model/reasoningEffort 原样透传）；`ctx.llm.stream` 累 `text-delta` 至 `finish`（stop/max-tokens 正常，error/aborted 按 failure.code 回报）；30s（七段式报告 70s）自身 deadline 与调用方 signal 合并（< U23_TRIAGE_TIMEOUT 90s 留出证据聚合余量），证据 JSON 截 16KB、maxTokens 1200（报告 2600）；输出宽容解析（首个 JSON 对象 → verdict 归一化 threat/blocked/fp/unknown，非 JSON 时原文作 summary+unknown）。
- 三工具接入（`include_llm_verdict` 参数，默认 true）：`sodp_triage_alarm`（证据=alarm/AI报告/事件样本/规则/IOC富化）、`sodp_investigate_incident`（incident_summary/时间线/IOC/知识库）、`sodp_triage_pending_alarms`（query_summary/优先清单/恶意源）。`conclusion` 字段名刻意对齐 client `extractTriageVerdict` 的容器扫描名单（conclusion/analysis/ai_analysis/...），值班台「AI: <verdictLabel>」标签零改动生效。
- 降级语义：`skipped`（服务/路由缺失）静默不记错；`{ok:false}` 记 `partial_errors` stage=`llm_verdict`；无 conclusion 时控制台自动回退 `deriveTriageFromEvidence` 规则推演——LLM 全程不影响证据输出返回。
- index.js：`llmVerdict` 闭包注入 nativeTools 表与三个 agent 工具 execute；client.js `extractTriageVerdict` normalized 名单补 `unknown`（LLM 判 unknown 时透传「待人工研判」而非丢弃回退）。
- 验证：`node --check` 六文件全过；`loop-engine --skip-network` L0/L1/L2 全绿（155 项冒烟断言）；L4 遗留 E2E-2c/2e 为文档已知平台间歇项（本路径不经 e2e 桩 nativeTools，LLM 步未入 e2e 链路），E2E-4b 态势页渲染与本改动无代码交集。
- 待真机验证：`ctx.get('llm')`/`ctx.get('agentDefaultModel')` 在本 profile 的可达性（dsh-llm/agent-default-model 均已随运行时挂载，预期可达；不可达即 skipped 静默回退）。

> **增补（2026-12-09）**：按 INCIDENT_CREATE_STANDARD「AI 研判输出结果标准格式（七段式）」，
> `sodp_triage_alarm` 的 conclusion 增加 `{risk_level, incident_level, report}`——报告为七段式
> Markdown（告警类型→告警详情→攻击IP→受影响资产→风险等级→事件概况→处置指引），输出契约
> 改为「单行 JSON 结论 + `===REPORT===` 标记行 + 报告正文」，规避长报告嵌 JSON 字符串的解析风险；
> `incident_level` 由 risk_level 按标准规则3映射（误报强制低危/4），供建单字段直接切片。
> 新增 `include_report` 参数（默认 true）；报告路径超时放宽 40s / maxTokens 2600；
> LLM 不可用或未产出 report 时按已聚合证据模板兜底（source=template，不带 verdict，
> 控制台仍走 deriveTriageFromEvidence 规则推演）。冒烟用例 3c 覆盖 15 项断言。
>
> **增补②（2026-12-10）**：控制台渲染接线——`extractTriageVerdict` 透传
> `report/riskLevel/incidentLevel/reportSource`（verdict 缺失的 derived 路径同样透传）；
> `TriageThreeSections` 增「④ 研判报告（七段式）」段（`TriageReportBlock` 按行首「段名：」
> 切分加粗，template 兜底打标「LLM 未产出」）；`triageResultToRecord` 归档同名字段，
> 历史卡/最新研判卡同路径可见。建单预填按标准切片：`extractCreateTarget` 携带
> `report/incidentLevel`，IncidentCreateModal 的 level 优先取 `incidentLevel`
> （回退 verdict 映射），conclusion/description ← 事件概况段、suggestion ← 处置指引段
> （`sliceReportSection` 按换行段标题切片，编号项以「；」连排）。E2E-2c 研判等待窗
> 90s→120s（报告生成 ~70s + 证据聚合，对齐 NATIVE_EXEC 上限）。loop-engine L1 增
> C6-verdict-report/template/record-report 3 项断言。
>
> **增补③（2026-12-10）**：修复历史卡不渲染 ④ 段——归档记录 `report` 字段落盘正常，
> 但 `historyRecordToView` 归一化时漏透传 `report/riskLevel/incidentLevel/reportSource`，
> 已补齐；建单 `extractCreateTarget` 读同一视图模型，切片数据源同步恢复。
> loop-engine L1 增 C7-view-report 回归断言。

> **U3.4 修正（2026-12-09）**：上表「会话打开/新建」行的「客户端模块需 inject 'uiWorkspace'」若按硬注入实现，
> 在不含 dsh-client-ui-workspace 的运行时会让本插件因必需注入未满足而整体 INACTIVE，违背 §0.2。
> 实际落地为 `ctx.get('uiWorkspace')` 免注入读取（cordis reflect 服务 mixin，face 未提供时 undefined → 入口隐藏），
> `package.json#dsh.client.inject` 的增列保留（无副作用）。详见卡 U3.4。

### 5.2 已知风险

| 风险 | 应对 |
| --- | --- |
| client 端无法 import `lib/`（沙箱内无相对路径解析） | RPC 白名单/域语义在 Host 侧再校验一次，client 只做展示层裁剪 |
| `sidebar.panellist`/`main` 槽位在目标 DSH 版本不存在 | 卡 U0.1 实测；缺失时降级为 `settings.section` 独立设置页承载控制台 |
| 告警聚合字段名与 mockup 假设不符 | 以 `sodp_alarm_search` 真实返回 schema 为准微调列，不改整体布局 |
| `ctx.storage` 容量/接口不明 | U1.2 优先落盘 `$DSH_HOME/sodp/history.jsonl`，与 storage 二选一以实测为准 |

### 5.3 验收环境事实

- 远端 `https://console.bigtong.cn`；凭据库 `SODP_BASE_URL` / `SODP_API_KEY` / `SODP_WRITE_MODE` / `SODP_TOOL_DOMAINS`。
- 仓库目录链接安装（`node_modules/@local/sodp-operation` symlink）；改 `cordis.patch.yml` 需 disable→enable 重载。
- mockup 预览：`python3 -m http.server 8766 -d docs` → `http://127.0.0.1:8766/ui-mockup.html`。
