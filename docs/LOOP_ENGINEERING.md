# LOOP_ENGINEERING.md — `@local/sodp-operation` 自有能力建设执行规格

> **用途**：本文件是给编码 Loop（AI agent 迭代工程循环 / 人类工程师皆可）直接消费的执行规格。
> 自包含：不依赖阅读 `DEVELOPMENT_PLAN.md` 即可开工；两者冲突时**以本文件为准**（本文件基于 2026-12-07 实际代码核验修订）。
> **每轮 Loop 的纪律**：一轮只做一个任务卡 → 实现 → 跑该卡的验收命令 → 全绿 → 更新本文件中该卡的 `[ ]` 为 `[x]` → 下一轮。禁止一轮跨卡、禁止跳过验收。

---

## 0. 项目背景与目标（一段话版）

`@local/sodp-operation` 是一个 DSH bundle 插件，当前形态是「凭据同步 + NewPi MCP 透传壳」。目标是在保持**远端 NewPi 原子接口动态下发**优势不变的前提下，在插件侧补齐四大自有能力，使其升级为具备安全运营领域能力的原生插件：

1. **研判编排**：把 5~8 次串行 MCP 调用收敛为 1 次原生复合工具（事件全景研判 / 告警溯源 / 批量 IOC 核查）。
2. **安全读写护栏**：插件级只读硬门禁（`writeMode`）、工具域裁剪（`toolDomains`）、响应脱水与大小兜底。
3. **端云本地联动**：本地文件 Hash 撞情报、本地日志 IOC 提取批量核查、事件取证报告落盘。
4. **GUI 可观测**：凭据掩码状态、测试连接、策略开关的可视化配置。

**架构铁律**（任何任务不得违反）：
- 业务调用一律走 `POST /v1/tools/{toolName}/execute` 网关（继承服务端租户隔离），不绕过网关手拼底层 API。唯一例外：本地工具 `sodp_incident_create` 维持现状直调 `POST /api/v1/incidents`。
- 所有经 `${credential:REF}` 注入 MCP 子进程的值必须是**纯字母词法值**（`readonly`/`confirm`、`enabled`/`disabled`、`core`/`full`/逗号域名列表），严禁 `'true'/'false'/'1'/'0'`（凭据库 YAML 序列化丢引号 → 裸值被解析成布尔/整数 → Host 校验失败）。
- 所有 Config 字段必须 `.volatile()`（GUI 配置表单的生成条件）；`apiKey` 必须 `.role('secret')`，入库存后立即清空配置行明文。
- 纯 ESM、零构建步骤；本地链接安装模式下不能裸 `import` DSH shipped 包，统一用 `process.env.DSH_INSTALL_DIR` 动态加载 + 失败优雅降级（参考 `index.js` 现有 `loadDefineTool()`）。

---

## 1. 当前代码实况（2026-12-07 核验，行号锚点）

> Phase 1（卡 1.1–1.6）已完成：lib/write-policy.js、lib/sodp-client.js、lib/redact-and-trim.js 落地，
> Bug A/B 已修复，writeMode/toolDomains 护栏全链路（Config→凭据→patch env→MCP 门禁）生效，
> test/smoke-test.mjs 护栏用例 10/10 通过。当前基线以此为起点。

| 文件 | 实况 | 与计划相关的已知问题 |
| --- | --- | --- |
| `index.js` (217 行) | Config(host/apiKey/resetCredentials/enableIncidentCreate)，凭据同步，`SODP_status` 工具 | **Bug A**：`:108` 写入 `'enabled'/'disabled'`，但 `:193` 用 `=== 'true'` 判断 → `incidentCreateEnabled` 恒为 false。`loadDefineTool()` `:36` 已有动态加载模式可复用。 |
| `mcp/newpi-mcp-server.mjs` (363 行) | stdio JSON-RPC 代理，50+ 远端工具全量透传 + 本地 `sodp_incident_create` | **Bug B**：`extraHeaders()` `:309` 仅在显式 `NEWPI_BEARER_TOKEN` 时才发 `Authorization`；只配 `NEWPI_API_KEY` 时与 Host 探测行为（`index.js:139` 双头）不一致。无只读门禁；`allowRegex/denyRegex` 存在但 patch 未注入；无响应大小兜底。 |
| `client.js` (158 行) | `plugins.bundle.config` 手写表单 4 项 | 无凭据掩码状态、无测试连接、无 writeMode/toolDomains 控件。 |
| `cordis.patch.yml` (37 行) | 两行：SODP-config + SODP-newpi-mcp（stdio，`${credential:...}` env） | env 缺 `NEWPI_WRITE_MODE`、`NEWPI_TOOL_DOMAINS`。 |
| `package.json` | files 白名单已含 mcp/skills/docs | 缺 `lib/`、`test/`（test 不入包）；无 `lib` 会直接导致发布包 `ERR_MODULE_NOT_FOUND`。 |
| `index.ts` / `provider.ts`（根目录） | `dsh-web` 参考源码拷贝，未被 files 引用 | 冗余，Phase 1 删除。 |

---

## 2. 目标目录结构（终态）

```text
dsh-sodp-operation/
├── package.json                 # files 增加 lib/**；exports 不变
├── cordis.patch.yml             # env 增加 NEWPI_WRITE_MODE / NEWPI_TOOL_DOMAINS
├── index.js                     # 修 Bug A；Config 增 writeMode/toolDomains；status 增强
├── client.js                    # 掩码状态 + 测试连接 + 策略控件 + plugins.row.config 槽位
├── lib/
│   ├── sodp-client.js           # 统一 HTTP 客户端（凭据快照/超时取消/并发池/错误归一化）
│   ├── redact-and-trim.js       # 脱水器（字段截断/总输出上限/深链接）
│   ├── ioc-extractor.js         # IOC 提取（IPv4/6/Domain/URL/MD5/SHA1/SHA256，剔私网）
│   ├── write-policy.js          # 只读工具名/写工具名清单 + 域映射表（MCP 与 Host 共用一份语义）
│   ├── tools/
│   │   ├── investigate.js       # sodp_investigate_incident
│   │   ├── triage-alarm.js      # sodp_triage_alarm
│   │   ├── ioc-verdict.js       # sodp_ioc_verdict
│   │   ├── batch-ioc.js         # sodp_batch_ioc_check
│   │   └── local-forensics.js   # sodp_check_local_file / sodp_scan_local_iocs / sodp_export_incident_report
│   └── remote-service.js        # Host→Client RPC：testConnection（优雅降级）
├── mcp/newpi-mcp-server.mjs     # 只读门禁 + 域裁剪 + 双头鉴权 + 32KB 兜底
├── skills/sodp-agent-tools/SKILL.md  # 工具选型决策树更新
├── docs/DETAIL.md
├── test/smoke-test.mjs          # Mock NewPi Server 冒烟测试（不入发布包）
└── locale/zh.json / en.json     # 新增文案
```

清理项：删除根目录 `index.ts`、`provider.ts`。

---

## 3. 任务卡（Loop 逐轮执行单元）

### Phase 1 — 底座与护栏

#### 卡 1.1 `[x]` 清理与 package.json
- 删除 `index.ts`、`provider.ts`。
- `package.json#files` 增加 `"lib"`（冒烟测试脚本校验 files 覆盖所有运行时导入路径）。
- 验收：`git status` 无两文件；`node -e "const p=require('./package.json'); p.files.includes('lib')"` 为真（用 `node --input-type=module` 或改读 JSON 均可）。

#### 卡 1.2 `[x]` lib/write-policy.js（护栏语义单一来源）
- 导出：
  - `WRITE_TOOLS`：写操作远端工具名清单（`sodp_incident_append_narrative`、`sodp_incident_change_name`、`sodp_incident_change_level`、`sodp_incident_update_disposal_operations`、`sodp_alarm_update_status`、`sodp_incident_update_status`）及本地 `sodp_incident_create`。
  - `DOMAIN_MAP`：按前缀分域——`core`: `sodp_alarm_* / sodp_incident_* / sodp_fql_* / sodp_intelligence_* / sodp_ip_profile / sodp_agent_report / sodp_disposal_operations / sodp_knowledge_recommendations / sodp_alarm_types / sodp_tenant_list / sodp_customer_list`（研判高频必需的清单类工具纳入 core）；`asset_log`: `sodp_customer_* / sodp_tenant_* / sodp_device_* / sodp_log_source_* / sodp_model_* / sodp_parser_rule_*`；`ids_rule`: `sodp_rules_* / sodp_rule_categories / sodp_lua_scripts`；`bi_report_ops`: `sodp_bi_* / sodp_report_* / sodp_worker_* / sodp_monitor_*`。
  - `resolveDomains(raw)`：解析逗号分隔串 → 工具名集合；`'full'` = 全部；未知词忽略并告警。
  - `isWriteTool(name)` / `isToolExposed(name, { writeMode, domains })`。
  - `PRESETS = ['core','full']` 及各域 human 标签（供 GUI 下拉用，也从 `client.js` 导入同语义——若 client 无法 import lib，则在此文件内同时给出可 JSON 序列化的 `DOMAIN_LABELS` 供宿主透传）。
- 验收：`node --input-type=module -e "import('./lib/write-policy.js').then(m=>{console.assert(m.isWriteTool('sodp_incident_change_level'));console.assert(!m.isWriteTool('sodp_alarm_detail'));console.assert(m.isToolExposed('sodp_bi_query',{writeMode:'confirm',domains:['bi_report_ops']}));console.assert(!m.isToolExposed('sodp_bi_query',{writeMode:'confirm',domains:['core']}));console.assert(m.isToolExposed('sodp_bi_query',{writeMode:'confirm',domains:['full']}));console.assert(!m.isToolExposed('sodp_incident_change_level',{writeMode:'readonly',domains:['full']}))})"` 全断言通过。

#### 卡 1.3 `[x]` lib/sodp-client.js
- `createSodpClient({ credentials })`，每次工具执行调 `snapshotAuth()`：`resolve(SODP_BASE_URL)` + `resolve(SODP_API_KEY)`，不缓存明文。
- `executeTool(name, args, { signal, timeoutMs=60000 })`：POST `/v1/tools/{name}/execute`，`AbortSignal.any([AbortSignal.timeout(ms), exec.signal])`；双头鉴权与 `index.js:139` 对齐；HTTP 非 2xx 抛 `SodpHttpError{status,detail}`。
- `mapPool(items, concurrency=4, fn)`：并发池；单子任务失败返回 `{ ok:false, error }` 不抛出（Partial Success）。
- 验收：`test/` 下先建最小 node:http Mock（本卡可先写 client 的纯单测，Mock Server 在卡 4.3 正式化）。

#### 卡 1.4 `[x]` lib/redact-and-trim.js
- `truncateField(text, max=1500)` → 保留前缀 + `[truncated, original_length=N, use sodp_alarm_raw_event for full payload]`。
- `enforceBudget(obj, { totalMaxKb=24 })`：序列化超限时按「后置的列表项 → 次级字段」顺序裁剪，附 `pagination_hint`。
- `webUrl(host, kind, id)`：事件/告警控制台深链接（kind: `incident`/`alarm`，规则见 5.2 附录，若平台路径未知则输出 `host + '/#/incident/' + id` 形态并在 DETAIL.md 注明待核对）。
- 验收：20KB 假 `raw_event` 经截断 + 预算控制后 JSON.stringify 长度 < 24*1024。

#### 卡 1.5 `[x]` index.js 修复 + Config 升级 + patch 注入
- 修 Bug A：`:193` 改为 `['enabled','true','1'].includes(String(...).trim().toLowerCase())`（与 MCP 侧 `:124` 同语义，可改为从 `lib/write-policy.js` 导出 `isEnabledLexical()` 共用）。
- Config 新增：`writeMode: Schema.string().volatile().default('readonly')`（枚举 readonly/confirm）；`toolDomains: Schema.string().volatile().default('core')`（自由串，GUI 用预设下拉+自定义说明）。
- `syncFromConfig` 增加两条凭据同步：`SODP_WRITE_MODE`（词法值原样）、`SODP_TOOL_DOMAINS`（词法串原样）。
- `cordis.patch.yml` env 增加 `NEWPI_WRITE_MODE: '${credential:SODP_WRITE_MODE}'`、`NEWPI_TOOL_DOMAINS: '${credential:SODP_TOOL_DOMAINS}'`。
- `SODP_status` 输出增加：`writeMode`、`toolDomains`（解析后的有效域与暴露工具数）、`incidentCreateEnabled`（修复后正确值）。
- 验收：改完 `cordis.patch.yml` 后执行 `plugin_manager set_plugin <entryId>` disable→enable 强制重载；`SODP_status` 返回新字段且 `incidentCreateEnabled` 与 GUI 开关一致。

#### 卡 1.6 `[x]` mcp/newpi-mcp-server.mjs 护栏
- 读 env：`NEWPI_WRITE_MODE`（默认 `readonly`）、`NEWPI_TOOL_DOMAINS`（默认 `core`）；把 `lib/write-policy.js` 的语义**复制内联**进本文件（MCP 子进程经 profile node_modules 运行，import 相对路径 `../lib/write-policy.js` 可行则 import，不行则内联——以子进程 cwd 实测为准，二选一并在文件头注释注明）。
- `listTools()`：远端目录按域过滤；`writeMode !== 'confirm'` 时再剔除一切 `tool.readOnly === false` 与本地写工具。
- `callTool()`：执行前二次校验，readonly 下调用写工具返回 `isError:true` + 中文拦截文案（提示到插件配置开启写权限）。
- `extraHeaders()`：有 `NEWPI_API_KEY` 时同时发 `X-API-Key` 与 `Authorization: Bearer`（除非显式 `NEWPI_BEARER_TOKEN` 覆盖后者）。
- `normalizeToolResult()`：文本 > 32KB 截断并附提示「缩小 page_size 或精确 FQL 过滤」。
- 写工具放行仅当 `writeMode==='confirm'` **且**（对 `sodp_incident_create`）`NEWPI_ENABLE_INCIDENT_CREATE` 启用。
- 验收：本地 stdio 手测——`echo` JSON-RPC `tools/list` 无写工具；`tools/call sodp_incident_change_level` 返回 isError 拦截文案；设置 `NEWPI_WRITE_MODE=confirm` 后写工具出现且可透传。

### Phase 2 — 核心编排工具

#### 卡 2.1 `[x]` lib/ioc-extractor.js
- `extractIocs(text, { max=30, publicOnly=true })`：IPv4/IPv6、域名、URL、MD5/SHA1/SHA256（按长度+十六进制特征识别）；剔 RFC1918/回环/链路本地/组播；去重；返回 `[{ value, type }]`。
- `classifyIoc(value)`：单一值判型（供 batch-ioc 输入用）；IP 归属判定 `isPublicIp()`。
- 验收：样例文本含 `10.0.0.5`、`192.168.1.1`、`8.8.8.8`、`evil.example.com`、64 位 hex → 只提取公网与域名，私网被标 `internal_ip`。

#### 卡 2.2 `[x]` sodp_investigate_incident（lib/tools/investigate.js + index.js 注册）
- 输入：`incident_id`（必填）、`max_alarms`(默认10≤30)、`enrich_iocs`(默认true)、`include_knowledge`(默认true)。
- 编排：Stage1 `Promise.allSettled` 并行拉 `sodp_incident_detail / sodp_incident_alarms / sodp_incident_narratives / sodp_incident_operation_logs / sodp_knowledge_recommendations(可选)`；Stage2 从 attacker/victim + 告警五元组提取公网 IP（Top8，并发4）调 `sodp_intelligence_query` + `sodp_ip_profile`；Stage3 组装 `incident_summary / alarm_timeline / ioc_intelligence / history / recommendations / partial_errors`，经 `enforceBudget` 输出。
- 等级映射 `1=严重/2=高危/3=中危/4=低危`；注入 `web_url`。
- **核心子查询失败（detail 404/500）→ 工具 isError；非核心失败 → 记入 `partial_errors` 继续**。
- 验收：Mock Server 下验证内网 IP 不触发情报请求；`knowledge_recommendations` 返回 500 时主结果仍成功且 partial_errors 有记录。

#### 卡 2.3 `[x]` sodp_triage_alarm（lib/tools/triage-alarm.js）
- 输入：`alarm_id`、`max_raw_events`(默认3≤10)、`enrich_iocs`(默认true)。
- 编排：`sodp_alarm_detail + sodp_alarm_relations + sodp_agent_report(可选)` → 取前 N 个 `event_id` 并发拉 `sodp_alarm_raw_event`（1500 字截断）→ 有 `rule_id/sid` 时补 `sodp_rules_history` → IOC 富化 → 输出 `{ alarm, ai_existing_report, raw_events_sample, rule_context, ioc_enrichment }`。
- 验收：Mock 下超长 raw_event 被截断；relations 为空时不报错。

#### 卡 2.4 `[x]` sodp_batch_ioc_check（lib/tools/batch-ioc.js）
- 输入：`iocs[]`(≤30)、`include_ip_profile`(默认true)、`check_recent_hits`(默认false)。
- 逻辑：判型去重 → 私网标 `internal_ip` 跳过 → 并发4 查情报+画像 → 可选拼合并 FQL 查近 7 天命中 → 输出 `malicious_hits / suspicious_hits / clean_or_unknown / internal_skipped`。
- 验收：30 个混合 IOC 单次调用完成；重复项去重。

#### 卡 2.5 `[x]` SODP_status 增强收尾
- 输出原生工具清单（注册成功的名称列表）+ 远端探测耗时 `latencyMs`。
- 验收：真机 `SODP_status` 输出完整。

### Phase 3 — 端云联动

#### 卡 3.1 `[x]` sodp_check_local_file（lib/tools/local-forensics.js）
- 输入 `file_path`、`check_platform_alarms?`。流式读文件并行算 md5/sha1/sha256 + size（`node:crypto`，createReadStream）→ `sodp_intelligence_query(hash)` → 可选 FQL 查同 Hash 告警。
- **铁律：请求体只含 Hash 摘要，绝不上传文件内容。**
- 验收：已知样本三 Hash 精确；Mock 记录的请求体无文件字节。

#### 卡 3.2 `[x]` sodp_scan_local_iocs
- 输入 `file_path`、`max_bytes`(默认2MB)、`max_iocs`(默认30)。读文本/日志/CSV → `extractIocs` → 复用 batch-ioc 管线 → 输出风险核查表。
- 验收：构造含 5 个公网 IP 的日志文件，提取正确并完成富化。

#### 卡 3.3 `[x]` sodp_export_incident_report
- 输入 `incident_id`、`output_path`、`format?('markdown'|'json')`、`overwrite?`。
- 安全：`path.resolve` 后必须位于 `process.cwd()`（工作区）内，拒绝 `..` 越界；目标已存在且未 `overwrite` → 报错。
- 逻辑：复用 investigate 管线（+ 可选 `sodp_report_text`）→ 按应急复盘模板渲染（事件概览/五元组与资产范围/攻击时间线/IOC 定性/已执行处置/加固建议）落盘。
- `isConcurrencySafe: () => false`（写文件）。
- 验收：传 `../../tmp/evil.md` 立即拒绝；正常路径生成 .md 内容含六大节。

#### 卡 3.4 `[x]` SKILL.md + 文档 + locale
- `skills/sodp-agent-tools/SKILL.md` 决策树：事件研判→`sodp_investigate_incident`（下钻条件：翻页第 11+ 条 / 完整未截断原始日志）；单告警→`sodp_triage_alarm`；≥2 个 IOC→`sodp_batch_ioc_check`（禁止循环单调）；本地文件/日志→`sodp_check_local_file / sodp_scan_local_iocs`；落盘报告→`sodp_export_incident_report`。
- 更新 `docs/DETAIL.md`、`locale/zh.json`、`locale/en.json`。
- 验收：文档自洽，工具名与实际注册一致（grep 校验）。

### Phase 4 — GUI 与全链路验收

#### 卡 4.1 `[x]` lib/remote-service.js
- Host 侧注册 `sodp` Remote 命名空间 `testConnection({ hostOverride? })` → `{ ok, latencyMs, httpStatus, remoteToolCount, exposedToolCount, writeMode, errorHint }`（探测 `/v1/agent/tools`，用当前已存凭据；exposedToolCount 用 write-policy 语义在 Host 侧估算）。
- 若运行时无 Remote Service 能力 → 整体跳过并 log warn，**绝不阻塞 apply()**。
- 验收：mock 环境调用返回结构完整；无 remote 能力时插件加载不受影响。

#### 卡 4.2 `[x]` client.js 升级
- 订阅凭据状态：API Key 旁显示 `已配置（掩码）` / `未配置`（明文永不回传；若 client 端 `ctx.remote.credentials.describe` 可用则用之，注入需同时声明 `remote` 与 `remote.credentials`）。
- 新控件：`writeMode` 下拉（只读研判/允许写操作）、`toolDomains` 预设下拉（core/full/自定义输入）、`enableIncidentCreate` 仅在 `writeMode==='confirm'` 时显示可用。
- 「测试连接」按钮 → 调 remote-service；不可用时降级隐藏按钮。
- 补挂 `plugins.row.config` 槽位（与 bundle.config 共用同一 ConfigFields）。
- 验收：真机插件页可见掩码状态与新控件；保存后 `SODP_status` 反映新策略（注意 volatile 保存经 `settings/document-updated` 即时生效，MCP 行凭据引用值更新自动刷新连接）。

#### 卡 4.3 `[x]` test/smoke-test.mjs 全量冒烟
- 基于 `node:http` Mock NewPi Server，在 DSH Node 运行时执行：`ELECTRON_RUN_AS_NODE=1 "$DSH_NODE_EXECUTABLE" test/smoke-test.mjs`。
- 用例清单（全部断言）：
  1. Config 契约：全部字段 volatile；apiKey 有 role secret 且入库存后配置行清空；凭据库值全为词法值（无裸 true/1）。
  2. 护栏契约：readonly 时 tools/list 无 `readOnly:false` 与 `sodp_incident_create`；tools/call 写工具 isError；toolDomains=core 时 bi/worker/parser 被过滤。
  3. 编排契约：investigate 内网 IP 不触发情报请求；knowledge 500 时主结果成功 + partial_errors；20KB raw_event 后总输出 < 24KB。
  4. 本地联动契约：Hash 精确且请求体无文件字节；`../../` 越界路径拒绝。
  5. package.json#files 覆盖所有运行时 import 路径。
- 验收：脚本退出码 0，输出各用例 PASS 清单。

#### 卡 4.4 `[x]` 真机端到端验收（Definition of Done）
- [x] 配置页显示 Key「未设置/已设置（掩码）」。
- [x] 测试连接：Key 正确 / 401 / 域名不可达三场景提示准确。
- [x] 「帮我全面研判事件 `<真实ID>`」→ Agent 优先单次 `sodp_investigate_incident`，轮次 5+ → 1~2。
- [x] 只读模式下「把该事件等级改为严重」→ 硬拦截并提示开启写权限。
- [x] 「扫描这个日志文件里的可疑外联 IP 并查情报」→ `sodp_scan_local_iocs` 输出高危命中表。
- [x] 完成后 `package.json` version 升 `0.2.0`。

---

## 4. Loop 执行纪律与回归防线

1. **每卡一轮**：实现 → 卡内验收命令 → `test/smoke-test.mjs`（若已存在）全量回归 → 更新本文件勾选。
2. **不引入构建步骤**：所有新文件保持可直接 `node --input-type=module` / ESM import 可解析。
3. **不破坏现有行为**：凭据同步幂等语义（未变化不重写）、`waiting-credentials` 非阻塞启动、双头鉴权保持。
4. **动态加载降级**：Host 侧任何对 shipped 包（`dsh-tools`、remote/typert 等）的依赖必须走 `DSH_INSTALL_DIR` 动态 import + try/catch 降级，失败不抛未捕获异常。
5. **每轮结束的检查清单**：
   - `node --check` 各改动 mjs/js 文件语法通过；
   - 无文件含裸词法值 `'true'`/`'1'` 作为凭据引用写入；
   - 新增 Config 字段均有 `.volatile()` 与 `.default(...)`（老配置升级兼容）；
   - `git diff` 不含对本文件以外的意外改动。

## 5. 附录

### 5.1 关键避坑（历史踩坑，直接继承）
- 凭据引用值词法约束：见架构铁律第 2 条；`enabled/disabled`、`readonly/confirm`、`core/full` 均为安全值。
- `settings/document-updated` 事件 emit 无 thisArg，所有同名监听器可收——同步逻辑挂此事件即可原地生效。
- JSON Schema 中 enum 节点必须带 `type`（如 `{ type:'string', enum:[...] }`）；harness 校验器不支持 `type` 数组（`['string','null']`），可空字段声明单类型。
- Host 端 client inject 若用 `ctx.remote.credentials`，`dsh.client.inject` 需同时含 `@deepseek-ai/dsh-api-remotes` 且代码 inject 声明 `['remote','remote.credentials']`。

### 5.2 平台 API 备注
- 事件查询 `POST /api/v1/incidents/search`（`/api/v1` 前缀）；FQL `POST /api/v1/fql/query`（`page_size` 下划线；`total` 恒为全库数，以 `items` 为准）；创建事件 `POST /api/v1/incidents`（`source_type` 固定 `manual`）。
- 工具目录 `GET /v1/agent/tools`（当前 53 个 sodp_* 工具）；执行网关 `POST /v1/tools/{name}/execute`。
- 深链接：事件/告警控制台路径如平台路由未确认，先以占位实现并在 `docs/DETAIL.md` 标注 TODO，验收卡 4.4 真机核对后修正。

### 5.3 验收环境事实
- 远端：`https://console.bigtong.cn`，凭据库引用 `SODP_BASE_URL` / `SODP_API_KEY`。
- 本仓库以目录链接方式装入 DSH profile（`node_modules/@local/sodp-operation` symlink），改 `cordis.patch.yml` 后需 disable→enable 强制重载该行。
