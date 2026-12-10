# @local/sodp-operation — SODP 告警运营

DeepSeek Harness 插件 bundle：接入 SODP 安全运营平台（默认 `https://console.bigtong.cn`）。
配置面板保存域名与 API Key 后，平台 Agent 工具（50+）以 `mcp__SODP__*` 形式自动挂载；
另内置一批原生研判编排工具，并提供左侧栏「SODP 运营台」Web 界面。

## 组成

| 模块 | 说明 |
| --- | --- |
| `index.js` | 配置插件 `SODP-config`：GUI 配置面板（域名 / API Key / 护栏策略），保存即写入本机凭据库；注册原生编排工具与 `SODP_status` 诊断工具 |
| `mcp/newpi-mcp-server.mjs` | 内置 MCP 适配器（stdio → 平台 HTTP API）：env 经 `${credential:REF}` 运行时从凭据库解析；未配置时保持 waiting-credentials，不阻塞 Harness 启动，保存凭据后自动连接 |
| `client.js` | Web 客户端：插件配置面板 + 「SODP 运营台」（值班台研判、历史档案、追加到事件 / 创建事件入口） |
| `cordis.patch.yml` | bundle 装配声明：`SODP-config` + `SODP-newpi-mcp`（dsh-mcp-client）两个插件实例 |
| `skills/sodp-agent-tools` | 随包 skill：平台工具选型决策树与安全调用守则 |
| `lib/` | 平台 HTTP 客户端、LLM 定性、OSINT 联网核查、输出脱水、写策略门禁、历史档案等 |
| `lib/tools/` | 原生编排工具实现（见下） |
| `locale/` | 插件市场展示文案（zh / en） |

## 配置

安装 bundle 后在 **插件 → SODP 告警运营 → 配置面板** 填写：

| 字段 | 说明 |
| --- | --- |
| `host` | 平台域名（默认 `https://console.bigtong.cn`，结尾不带斜杠） |
| `apiKey` | 平台 API Key（个人中心获取）；保存后写入凭据库 `SODP_API_KEY`，表单明文清空 |
| `writeMode` | `readonly`（默认，写工具不暴露）/ `confirm`（允许写操作，仍需逐次确认） |
| `toolDomains` | `core`（默认，告警/事件/FQL/情报核心）/ `full` / 逗号组合域 |
| `enableIncidentCreate` | 开启 `sodp_incident_create` 手工建单（需 `writeMode=confirm`） |
| `resetCredentials` | 保存时清除凭据库中已存域名与 Key |

## 原生编排工具

一次调用替代 5~8 次串行 MCP 调用，输出按 24KB 预算脱水：

- `sodp_triage_pending_alarms` — 待处置告警批量研判（聚合去重 + 优先级清单 + 公网源情报富化）
- `sodp_investigate_incident` — 事件全景研判（详情 + 告警时间线 + 研判记录 + 知识库 + IOC 富化）
- `sodp_triage_alarm` — 单告警溯源（七段式研判报告）
- `sodp_ioc_verdict` / `sodp_batch_ioc_check` — 单 IOC 定性速查 / 批量核查（可选 LLM 结论、`web_search` 联网 OSINT 补查）
- `sodp_check_local_file` / `sodp_scan_local_iocs` — 本地文件 Hash 撞情报 / 日志 IOC 提取核查（只传摘要，内容不出本机）
- `sodp_export_incident_report` — 事件取证报告落盘（限工作区内，`..` 越界拒绝）
- `sodp_incident_create_from_alarm` / `sodp_incident_append_alarms` / `sodp_incident_append_probe` / `sodp_incident_create` — 告警转事件 / 追加告警 / 可追加探测 / 手工建单（write-capable）
- `SODP_status` — 连接与凭据状态诊断（输出不含明文）

## 安全护栏

- API Key 只存于本机凭据库（`~/.dsh/.credentials.yaml`，0600），配置文件与诊断输出不落明文，解析值脱敏为 `[redacted]`
- `tools/list` 按 `toolDomains` 过滤，`tools/call` 执行前二次校验；`readonly` 模式下写工具调用被硬拦截
- MCP 单响应超 32KB 截断并附缩小 `page_size` 提示

## 测试

> `test/` 目录不入库，仅本地开发使用。

```bash
node test/smoke-test.mjs            # Mock Server 全量冒烟（Config/护栏/编排/本地联动契约）
node test/e2e-selftest.mjs          # 真机端到端（需本机凭据库已配置 SODP Key；写路径验证止于可点，零生产副作用）
node test/queue-state-selftest.mjs
node test/loop-engine.mjs
```
