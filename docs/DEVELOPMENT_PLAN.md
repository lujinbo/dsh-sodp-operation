# `@local/sodp-operation` 插件自有能力建设开发计划

> **文档状态**：Draft v1.0  
> **目标仓库**：`dsh-sodp-operation`（`@local/sodp-operation`）  
> **核心定位**：保持远端 NewPi 原子接口动态下发优势不变，在插件侧补齐**「研判工作流编排、安全读写护栏、端云本地联动、配置与可观测 GUI」**四大自有能力，将插件从「凭据同步 + MCP 透传壳」升级为具备安全运营领域能力的原生 DSH 插件。

---

## 一、现状问题与架构边界

### 1.1 现状盘点与已知缺陷

| 模块 | 当前文件 | 当前职责 | 现存问题 |
| --- | --- | --- | --- |
| Host 插件入口 | `index.js` | 同步 `host`/`apiKey`/`enableIncidentCreate` 到凭据库；注册 `SODP_status` | 1. **Bug**：`index.js:108` 将开关存为 `'enabled'/'disabled'`，但 `index.js:193` 仍用 `=== 'true'` 判断，`incidentCreateEnabled` 恒为 `false`。<br>2. 无业务级原生工具，无统一 HTTP 客户端与输出裁剪层。 |
| MCP 适配器 | `mcp/newpi-mcp-server.mjs` | stdio 代理 `GET /v1/agent/tools` 与 `POST /v1/tools/{name}/execute`；硬编码 `sodp_incident_create` | 1. 50+ 工具无差别全量暴露，挤占模型上下文并干扰选型。<br>2. 写操作仅靠描述文本提示确认，缺少插件级只读硬锁。<br>3. 请求头未像 `index.js` 一样同时兼容 `Authorization: Bearer`（当仅配 `NEWPI_API_KEY` 时只发了 `X-API-Key`）。 |
| 前端配置页 | `client.js` | `plugins.bundle.config` 手写表单（4 个输入项） | 1. 看不到凭据是否已配置（无 `credentials.describe` 状态展示）。<br>2. 无「测试连接」按钮与远端工具集预览。<br>3. 未接入 `plugins.row.config` / `settings.section` 等标准槽位。 |
| 仓库卫生 | `index.ts`, `provider.ts` | `@deepseek-ai/dsh-web` 参考源码拷贝 | 未在 `package.json#files` 中使用却提交在根目录，易混淆维护边界；无 `smoke-test.mjs` 自动化回归脚本。 |

### 1.2 职责边界原则（什么放远端 vs 什么放插件）

- **留在远端 NewPi（MCP 透传层）**：单接口 CRUD 与查询（50+ 原子工具）、SOAP/REST 协议转换、租户/客户数据范围（`tenant_id` / `customer_id`）服务端强校验。确保平台新增原子接口无需发版插件。
- **收归插件本体（Host + Client 原生层）**：
  1. **多步并发编排与上下文脱水**：把 5~8 次串行 MCP 调用收敛为 1 次原生复合工具调用，裁剪大报文、拼接平台深链接。
  2. **硬性权限护栏与工具域裁剪**：插件级「只读研判 / 允许写操作」硬门禁、按业务域过滤暴露给模型的工具列表、默认分页与超大响应截断。
  3. **本机工作区端云协同**：读取本机可疑样本算 Hash 撞情报、解析本地日志提取 IOC 批量核查、将事件取证报告落盘到当前工作区。
  4. **GUI 实时可观测与自检**：前端一键探测连通性、展示凭据掩码状态、工具分类开关与健康度。

---

## 二、目标目录结构与模块划分

改造后保持纯 ESM（零构建步骤或轻量单文件模块，兼容 DSH 目录链接直跑）：

```text
dsh-sodp-operation/
├── package.json                 # 补充 client inject（dsh-client-ui-primitives 等），精确声明 files
├── cordis.patch.yml             # 注入 SODP-config 与 SODP-newpi-mcp（透传域过滤与读写策略）
├── index.js                     # Host 插件主入口：配置同步、Remote 服务挂载、原生工具注册
├── client.js                    # Client UI：配置表单 + 凭据掩码状态 + 在线探测面板 + 工具域开关
├── lib/
│   ├── sodp-client.js           # 统一 NewPi/SODP HTTP 客户端（快照凭据、超时取消、错误归一化、并发池）
│   ├── redact-and-trim.js       # 响应脱水器（大字段截断、HTML/冗长 raw_log 摘要、深链接生成）
│   ├── ioc-extractor.js         # 本地文本/日志 IOC 提取器（IPv4/IPv6/Domain/URL/MD5/SHA1/SHA256，剔除内网保留地址）
│   ├── tools/
│   │   ├── status.js            # SODP_status（增强版连通性与策略自检）
│   │   ├── investigate.js       # sodp_investigate_incident（事件全景聚合研判）
│   │   ├── triage-alarm.js      # sodp_triage_alarm（告警溯源与原始日志+IOC 富化）
│   │   ├── batch-ioc.js         # sodp_batch_ioc_check（批量 IOC 情报与外网画像核查）
│   │   └── local-forensics.js   # sodp_check_local_file / sodp_scan_local_iocs / sodp_export_incident_report
│   └── remote-service.js        # Host -> Client RPC（测试连接、获取远端工具分类统计）
├── mcp/
│   └── newpi-mcp-server.mjs     # 增加只读门禁、模块级过滤、分页/响应大小兜底保护
├── skills/
│   └── sodp-agent-tools/
│       ├── SKILL.md             # 更新：优先使用插件原生复合工具，细查时下钻原子工具
│       └── references/
│           └── sodp-tool-catalog.md
├── docs/
│   ├── DETAIL.md                # 插件市场面向用户的说明文档
│   └── DEVELOPMENT_PLAN.md      # 本开发计划文档
└── test/
    └── smoke-test.mjs           # 离线 Mock + 运行时契约冒烟测试（不打入发布包）
```

> **清理项**：移除根目录未使用的参考文件 `index.ts` 与 `provider.ts`。

---

## 三、核心特性详细设计

### 模块 A：底层通信与数据脱水基础设施（`lib/sodp-client.js` & `lib/redact-and-trim.js`）

#### A.1 `SodpClient` 设计细节
1. **单次操作凭据快照（防竞态）**：每次工具执行入口调用一次 `snapshotAuth()`，从 `ctx.credentials` 解析 `SODP_BASE_URL` 与 `SODP_API_KEY`。不在实例属性缓存明文 Key，支持热轮换且防止中途改配置导致域名与 Key 错配。
2. **统一走 NewPi 执行网关**：业务编排统一调用 `POST /v1/tools/{toolName}/execute`（而非绕过网关手拼底层 SOAP/REST），确保 100% 继承服务端租户隔离（`tenant_id` / `customer_id`）。
3. **取消与超时控制**：所有请求合并 `AbortSignal.timeout(timeoutMs)` 与 `exec.signal`（通过 `AbortSignal.any`），会话中止时立即释放连接。
4. **受控并发器 `mapPool(items, concurrency = 4, fn)`**：批量查告警详情或批量查 20 个 IOC 时限制最大并发数为 4，防止触发平台网关 429 限流；单个子任务失败降级记录 `{ ok: false, error }`（Partial Success），不拖垮整次聚合研判。

#### A.2 响应脱水与深链接注入（`redact-and-trim.js`）
- **单字段长度上限**：原始报文 `raw_event` / `payload` 默认保留前 `1500` 字符并标注 `[truncated, original_length=N, use sodp_alarm_raw_event for full payload]`。
- **总输出上限**：单次工具输出序列化后硬上限 `24 KB`，超出时按优先级裁剪次要列表项并附带分页提示。
- **平台 Web 深链接生成**：根据当前 `host` 自动为事件和告警注入可点击跳转字段（例如 `web_url`），方便运营人员在对话结论中一键跳回控制台复核。

---

### 模块 B：四大研判与端云协同原生工具（注册到 `ctx.tools`）

所有只读工具标记 `isConcurrencySafe: () => true`；涉及本地写文件的工具标记 `isConcurrencySafe: () => false`。

#### B.1 `sodp_investigate_incident` —— 事件全景一键研判
将原本需要 5~7 轮串行的 MCP 调用收敛为 1 次并行聚合调用。

- **输入参数 Schema**：
  ```json
  {
    "type": "object",
    "properties": {
      "incident_id": { "type": "string", "description": "SODP 事件 ID" },
      "max_alarms": { "type": "number", "description": "拉取关联告警上限，默认 10，最大 30" },
      "enrich_iocs": { "type": "boolean", "description": "是否自动提取攻击/受害外网 IP 查询威胁情报与画像，默认 true" },
      "include_knowledge": { "type": "boolean", "description": "是否拉取知识库处置建议，默认 true" }
    },
    "required": ["incident_id"]
  }
  ```
- **内部编排流水线**：
  1. **Stage 1（并行）**：同时请求 `sodp_incident_detail`、`sodp_incident_alarms`（限制 `max_alarms`）、`sodp_incident_narratives`、`sodp_incident_operation_logs`、`sodp_knowledge_recommendations`（可选）。
  2. **Stage 2（自动提取与富化）**：若 `enrich_iocs=true`，从事件详情的 `attacker_ips` / `victim_ips` 及关联告警五元组中去重提取公网 IP（剔除 RFC1918 私网、回环及链路本地地址，最多取 Top 8 个高频公网 IP），以并发度 4 调用 `sodp_intelligence_query` + `sodp_ip_profile`。
  3. **Stage 3（结构化组装）**：输出固定结构 JSON：
     - `incident_summary`（ID、单号、名称、等级文案映射 `1=严重/2=高危/3=中危/4=低危`、状态、租户/客户 ID、首末次时间、`web_url`）
     - `alarm_timeline`（关联告警时间线摘要与聚合统计：按告警类型计数、按源/目的 IP 计数）
     - `ioc_intelligence`（公网 IP 情报标签、威胁置信度、地理位置/ASN 画像）
     - `history`（已有研判记录 `narratives` 与操作日志摘要）
     - `recommendations`（匹配的处置知识库条目）
     - `partial_errors`（若有子接口超时或无权限，逐项列出但不中断主结果）

#### B.2 `sodp_triage_alarm` —— 告警溯源与证据链提取
面向单条告警快速定性（误报排查 vs 真实攻击确认）。

- **输入参数 Schema**：
  ```json
  {
    "type": "object",
    "properties": {
      "alarm_id": { "type": "string", "description": "SODP 告警 ID" },
      "max_raw_events": { "type": "number", "description": "最多拉取几条底层关联原始日志，默认 3，最大 10" },
      "enrich_iocs": { "type": "boolean", "description": "是否对告警中的公网 IP/域名/Hash 自动查情报，默认 true" }
    },
    "required": ["alarm_id"]
  }
  ```
- **内部编排流水线**：
  1. 拉取 `sodp_alarm_detail` + `sodp_alarm_relations` + `sodp_agent_report`（若平台已有 AI 预分析报告则一并取回）。
  2. 从 `relations` 取前 `max_raw_events` 个 `event_id`，并发调用 `sodp_alarm_raw_event` 获取原始载荷（自动做 1500 字脱水截断，保留 HTTP 请求头/命令行等关键证据段）。
  3. 若命中 IDS 规则（存在 `rule_id` / `sid`），补充查询 `sodp_rules_history` 获取规则意图说明。
  4. 提取公网 IOC 并富化情报，合并返回 `{ alarm, ai_existing_report, raw_events_sample, rule_context, ioc_enrichment }`。

#### B.3 `sodp_batch_ioc_check` —— 批量威胁情报与外网 IP 画像核查
解决模型在面对多 IP/域名/Hash 时逐条循环调用工具极慢的问题。

- **输入参数 Schema**：
  ```json
  {
    "type": "object",
    "properties": {
      "iocs": {
        "type": "array",
        "items": { "type": "string" },
        "description": "待核查的 IOC 列表（自动识别 ip/domain/url/md5/sha1/sha256，单次最多 30 个）"
      },
      "include_ip_profile": { "type": "boolean", "description": "对公网 IP 是否同时拉取外部行为画像，默认 true" },
      "check_recent_hits": { "type": "boolean", "description": "是否附带通过 FQL 统计近 7 天平台内命中告警数，默认 false" }
    },
    "required": ["iocs"]
  }
  ```
- **内部逻辑**：
  1. 自动正则判定每个字符串的 IOC 类型；剔除重复项；若为私网 IP 直接标记 `scope: "internal_ip"` 跳过外网情报查询。
  2. 并发池（`concurrency = 4`）调用 `sodp_intelligence_query`（及公网 IP 的 `sodp_ip_profile`）。
  3. 若 `check_recent_hits=true`，拼装一条合并的 FQL 聚合过滤表达式查询平台近期是否出现过该批 IOC。
  4. 按风险高低排序输出：`malicious_hits`（高危命中置顶）、`suspicious_hits`、`clean_or_unknown`、`internal_skipped`。

#### B.4 端云本地联动工具组（`lib/tools/local-forensics.js`）
打通本机工作区文件与远端 SODP 平台：

1. **`sodp_check_local_file`（本地可疑样本 Hash 撞库）**
   - **输入**：`{ file_path: string, check_platform_alarms?: boolean }`
   - **逻辑**：校验文件存在且大小合理（流式读取，不限大文件内存占用）→ 使用 Node `node:crypto` 并行计算 `md5`、`sha1`、`sha256` 及文件字节大小 → 调用 `sodp_intelligence_query` 核查样本家族/恶意标签 → 可选通过 FQL 检索平台内是否有终端触发过同 Hash 告警。**全程只上传 Hash 摘要，绝不上传本地文件内容**。
2. **`sodp_scan_local_iocs`（本地日志/文本 IOC 提取并批量查验）**
   - **输入**：`{ file_path: string, max_bytes?: number, max_iocs?: number }`（默认最多扫描前 `2 MB`，最多提取 `30` 个唯一公网 IOC）
   - **逻辑**：读取本地导出的防火墙日志、应急排查文本或 CSV → 调用 `lib/ioc-extractor.js` 提取公网 IP / 域名 / URL / 文件 Hash → 复用 `sodp_batch_ioc_check` 管线输出风险核查表。
3. **`sodp_export_incident_report`（事件研判取证包导出本地）**
   - **输入**：`{ incident_id: string, output_path: string, format?: "markdown" | "json" }`
   - **安全约束**：`output_path` 必须解析在当前工作区目录内（拒绝 `..` 越界写盘；若目标文件已存在且 `overwrite !== true` 则报错提示确认）。
   - **逻辑**：复用 `sodp_investigate_incident` 获取完整证据链（若平台存在现成分析报告 `sodp_report_text` 一并拉取），按标准应急响应复盘模板（事件概览、五元组与资产范围、攻击时间线、IOC 情报定性、已执行处置动作、后续加固建议）渲染为本地 `.md` 或 `.json` 归档文件。

---

### 模块 C：权限护栏与 MCP 工具域治理（`Config` + `newpi-mcp-server.mjs`）

#### C.1 新增插件级策略配置项（`index.js` `Config` Schema）
所有字段保持 `.volatile()`，支持 GUI 原地保存即时生效：

| 配置字段 | 类型 | 默认值 | 凭据库同步映射（安全词法值） | 作用 |
| --- | --- | --- | --- | --- |
| `host` | `string (url)` | `https://console.bigtong.cn` | `SODP_BASE_URL` | 平台地址 |
| `apiKey` | `string (secret)` | `''` | `SODP_API_KEY`（写后清空表单） | 鉴权密钥 |
| `writeMode` | `'readonly' \| 'confirm'` | `'readonly'` | `SODP_WRITE_MODE`（`readonly` / `confirm`） | **全局写操作硬开关**：`readonly` 时从 `tools/list` 与 `tools/call` 双重屏蔽所有非只读工具（`append_narrative`、`change_name`、`change_level`、`update_disposal_operations`、`incident_create`）；`confirm` 时放开写工具但保留确认提示 |
| `enableIncidentCreate` | `boolean` | `false` | `SODP_INCIDENT_CREATE_ENABLED`（`enabled` / `disabled`） | 手工创建事件独立子开关（仅当 `writeMode === 'confirm'` 时生效，兼容旧配置） |
| `toolDomains` | `string[]` / 预设枚举 | `'core'` | `SODP_TOOL_DOMAINS`（逗号分隔词法串，如 `alarm,incident,fql,intel`） | 控制 MCP 暴露的工具域：<br>- `core`（默认精简集：告警+事件+FQL+情报，约 22 个高频工具，大幅省 Token）<br>- `full`（全量 50+ 工具，含资产/数据源/IDS规则/BI图表/报表/Worker监控）<br>- 自定义模块勾选 |
| `resetCredentials` | `boolean` | `false` | 触发 `unset` 后自动复位 | 清除已保存凭据 |

> **避坑保障**：所有经 `${credential:...}` 传给 `dsh-mcp-client` 的环境变量值均使用纯字母词法值（如 `readonly` / `confirm`、`enabled` / `disabled`、`core` / `full`），彻底规避 YAML 序列化裸 `'true'` / `'1'` 导致的类型校验错误，并修复 `SODP_status` 中的状态读取判断。

#### C.2 `mcp/newpi-mcp-server.mjs` 护栏升级
1. **双重读写拦截**：
   - `listTools()`：当 `NEWPI_WRITE_MODE !== 'confirm'` 时，自动过滤掉远端目录中 `tool.readOnly === false` 的所有工具及本地 `sodp_incident_create`。
   - `callTool()`：执行前二次校验，若处于 `readonly` 模式仍被强行调用写工具，直接返回 `{ isError: true, content: [{ type: 'text', text: '当前 SODP 插件处于只读研判模式（writeMode=readonly），写操作已被插件硬拦截。如需回写平台，请先在插件配置中开启写权限。' }] }`。
2. **工具域分级过滤（`NEWPI_TOOL_DOMAINS`）**：
   - 按工具名前缀/category 建立域映射表：
     - `core`: `sodp_alarm_*`, `sodp_incident_*`, `sodp_fql_*`, `sodp_intelligence_*`, `sodp_ip_profile`, `sodp_agent_report`, `sodp_disposal_operations`, `sodp_knowledge_recommendations`
     - `asset_log`: `sodp_customer_*`, `sodp_tenant_*`, `sodp_device_*`, `sodp_log_source_*`, `sodp_model_*`, `sodp_parser_rule_*`
     - `ids_rule`: `sodp_rules_*`, `sodp_rule_categories`, `sodp_lua_scripts`
     - `bi_report_ops`: `sodp_bi_*`, `sodp_report_*`, `sodp_worker_*`, `sodp_monitor_*`
3. **鉴权头对齐与结果大小兜底**：
   - `extraHeaders()` 在设置 `NEWPI_API_KEY` 时同时发送 `X-API-Key` 与（未显式指定 `NEWPI_BEARER_TOKEN` 时的）`Authorization: Bearer`，与 Host 侧探测行为保持一致。
   - `normalizeToolResult()` 增加单次返回文本最大长度保护（默认 `32 KB`），超出时截断并提示模型缩小 `page_size` 或精确 FQL 过滤条件。

---

### 模块 D：前端配置与可观测面板升级（`client.js` + `lib/remote-service.js`）

参考同仓库 `dsh-soc-operation` 与 `dsh-web` 的成熟模式，补齐前端状态闭环：

1. **凭据掩码状态直显**：
   - 通过 `ctx.get('remote.credentials')` 调用 `describe(['SODP_BASE_URL', 'SODP_API_KEY'])`，并订阅 `credentials/record-updated` 事件。
   - 在 API Key 输入框旁清晰展示 `已配置（sk-****...）` 或 `未配置`，解决现在保存清空后用户分不清「到底存没存上」的困惑（明文永不回传前端）。
2. **在线「测试连接」与工具统计卡片**：
   - Host 侧 `lib/remote-service.js` 注册 `sodp` Remote 命名空间（若当前运行时未暴露 `TypertRemoteService` 则平滑降级隐藏测试按钮，绝不阻塞配置页渲染）：
     - `testConnection({ hostOverride? })`：使用当前已存凭据探测 `/v1/agent/tools`，返回 `{ ok, latencyMs, httpStatus, remoteToolCount, exposedToolCount, writeMode, errorHint }`。
   - 前端点击「测试连接」后即时展示：连接延迟、远端总工具数 vs 当前策略激活工具数、只读/读写状态徽标。
3. **多槽位挂载**：
   - 保留 `plugins.bundle.config`（插件卡片配置页）；
   - 补齐 `plugins.row.config`（`SODP-config` 行内配置页）；
   - 可选挂载 `settings.section`（设置弹窗独立「SODP 告警运营」页）。

---

### 模块 E：`SKILL.md` 协同升级

更新 `skills/sodp-agent-tools/SKILL.md` 的工具选型决策树，让模型优先走插件的高效原生能力，按需下钻原子 MCP：
1. **事件研判入口**：优先调 `sodp_investigate_incident`（1 次调用拿到全貌），仅当需要翻页查看第 11+ 条告警或某条完整未截断原始日志时，再下钻调 `mcp__SODP__sodp_incident_alarms` / `mcp__SODP__sodp_alarm_raw_event`。
2. **单告警定性入口**：优先调 `sodp_triage_alarm`。
3. **多 IOC 排查入口**：2 个及以上 IOC 一律调 `sodp_batch_ioc_check`，禁止循环单调 `sodp_intelligence_query`。
4. **本地文件/日志排查入口**：使用 `sodp_check_local_file` / `sodp_scan_local_iocs`；用户要求输出应急报告落盘时使用 `sodp_export_incident_report`。

---

## 四、分阶段实施里程碑（Phased Rollout）

### Phase 1：基础底座整顿与读写/分域护栏（预计 1~1.5 天）
- **改造内容**：
  1. 清理根目录冗余参考文件 `index.ts`、`provider.ts`。
  2. 抽出 `lib/sodp-client.js` 与 `lib/redact-and-trim.js`。
  3. 修复 `index.js` 中 `incidentCreateEnabled` 状态判断 Bug；升级 `Config` 增加 `writeMode`（默认 `readonly`）与 `toolDomains`（默认 `core`），并更新 `cordis.patch.yml` 环境变量映射。
  4. 升级 `mcp/newpi-mcp-server.mjs` 实现只读硬拦截、工具域裁剪、请求头对齐与超大报文截断。
- **交付物**：底座模块、升级后的配置与 MCP 护栏、Phase 1 单元测试。

### Phase 2：核心安全运营复合编排工具（预计 1.5~2 天）
- **改造内容**：
  1. 实现 `lib/ioc-extractor.js`（公私网 IP 识别、域名/URL/MD5/SHA1/SHA256 提取与去重）。
  2. 实现并注册三大高频原生编排工具：
     - `sodp_investigate_incident`
     - `sodp_triage_alarm`
     - `sodp_batch_ioc_check`
  3. 增强 `SODP_status` 工具，输出当前 `writeMode`、`toolDomains`、原生工具清单及远端网关探测耗时。
- **交付物**：3 个核心原生编排工具 + 增强诊断工具。

### Phase 3：端云本地联动工具与 Skill 升级（预计 1 天）
- **改造内容**：
  1. 实现 `sodp_check_local_file`（流式三哈希计算 + 情报核查）。
  2. 实现 `sodp_scan_local_iocs`（本地日志文件 IOC 扫描 + 批量富化）。
  3. 实现 `sodp_export_incident_report`（工作区路径沙箱校验 + 标准应急复盘 Markdown/JSON 导出）。
  4. 同步更新 `skills/sodp-agent-tools/SKILL.md` 与 `docs/DETAIL.md`、`locale/zh.json`、`locale/en.json`。
- **交付物**：3 个端云协同工具 + 最新提示词规范与用户文档。

### Phase 4：前端配置面板升级与全链路验收（预计 1 天）
- **改造内容**：
  1. 实现 `lib/remote-service.js`（连通性探测 RPC，带优雅降级）。
  2. 升级 `client.js`：展示 API Key 已配置掩码状态、增加 `writeMode` / `toolDomains` 选择器、增加「测试连接」交互反馈，并补齐 `plugins.row.config` 槽位。
  3. 编写完整 `test/smoke-test.mjs` 自动化测试套件，完成真机 DSH 加载验收。
- **交付物**：新版 GUI 配置页、完整冒烟测试脚本、可发布版本的 `@local/sodp-operation`（v0.2.0）。

---

## 五、测试与验收方案（Verification Plan）

### 5.1 离线自动化测试（`test/smoke-test.mjs`）
在本地启动基于 `node:http` 的 Mock NewPi Server，在 DSH Node 运行时（`ELECTRON_RUN_AS_NODE=1 "$DSH_NODE_EXECUTABLE" test/smoke-test.mjs`）下自动化验证以下用例：

1. **配置与凭据安全性契约**：
   - 所有 `Config` 字段均具备 `volatile: true`，`apiKey` 具备 `role: 'secret'`；
   - 保存 `apiKey` 后凭据库写入去空格值，且 `configEditor` 立即将配置行明文清空为 `''`；
   - 写入凭据库的策略值均为纯字母安全词法值（无裸 `'true'`/`'1'`）；
   - `resetCredentials` 清空全部业务凭据并自动复位勾选。
2. **读写护栏与分域过滤契约**：
   - `writeMode = 'readonly'` 时，MCP `tools/list` 不包含任何 `readOnly: false` 工具及 `sodp_incident_create`，且直接 `tools/call` 写工具返回 `isError: true`；
   - `toolDomains = 'core'` 时，BI/Worker/Parser 等非核心工具被过滤，激活工具数符合预期。
3. **复合工具编排与容错契约**：
   - `sodp_investigate_incident`：验证内网 IP（如 `10.0.0.5`、`192.168.1.1`）不触发外网情报请求，公网 IP 正常富化；当 `knowledge_recommendations` 返回 HTTP 500 时，主研判结果依然成功返回并在 `partial_errors` 中记录降级原因；
   - 超长 `raw_event`（构造 20KB 载荷）经过脱水器后被截断至预算范围内，总响应小于 `24 KB`。
4. **本地联动安全边界契约**：
   - `sodp_check_local_file` 计算已知样本文件的 MD5/SHA1/SHA256 精确无误，且发往 Mock Server 的请求体不含任何文件原始字节；
   - `sodp_export_incident_report` 传入 `../../etc/test.md` 等越界路径时立即拒绝写入。

### 5.2 真机端到端验收清单（Definition of Done）
- [ ] 在 DSH 插件管理页安装/链接 `@local/sodp-operation`，配置页正常显示 API Key「未设置 / 已设置（掩码）」状态。
- [ ] 点击配置页「测试连接」，在 Key 正确、Key 错误（401）、域名不可达三种场景下均给出准确状态提示。
- [ ] 对话中提问「帮我全面研判事件 `<真实ID>`」，Agent 优先单次调用 `sodp_investigate_incident` 即完成证据汇总与 IOC 定性，工具调用轮次从 5+ 轮降至 1~2 轮。
- [ ] 默认只读模式下要求 Agent「把该事件等级改为严重」，写操作被硬拦截并明确提示需开启写权限。
- [ ] 对本机测试日志文件执行「扫描这个文件里的可疑外联 IP 并在 SODP 查情报」，`sodp_scan_local_iocs` 正常提取并输出高危命中表。

---

## 六、风险点与兼容降级策略

| 风险项 | 影响 | 应对措施 |
| --- | --- | --- |
| 本地链接安装模式下无法裸 `import` DSH 内置包（如 `dsh-tools`、`dsh-typert-protocol`） | 插件启动报错失活 | 统一封装基于 `process.env.DSH_INSTALL_DIR` 的动态加载器（延续现有 `loadDefineTool()` 模式），加载失败时回退到原始对象定义或隐藏高级 RPC 按钮，绝不抛未捕获异常阻断 `apply()`。 |
| 平台部分私有化部署版本缺失个别子接口（如无知识库或无 AI 预分析接口返回 404） | 复合编排工具整体报错 | `SodpClient` 子任务全部采用 `Promise.allSettled` 模式，非核心子查询（知识库、AI 报告、IP 画像）404/超时静默降级至 `partial_errors`，只要核心主记录（事件详情/告警详情）返回即视为成功。 |
| 老用户升级后原有配置缺少新增字段 | 配置解析异常或行为突变 | 新增 `Config` 字段全部声明 `.default(...)`（`writeMode` 默认 `'readonly'`；若检测到历史凭据 `SODP_INCIDENT_CREATE_ENABLED === 'enabled'` 可在首次迁移时提示用户确认 `writeMode`）。 |
| 打包遗漏新增 `lib/` 目录 | 安装后报 `ERR_MODULE_NOT_FOUND` | 在 Phase 1 即将 `"lib"` 加入 `package.json` 的 `"files"` 白名单，并在冒烟测试中校验 `package.json#files` 覆盖所有运行时静态/动态导入路径。 |
