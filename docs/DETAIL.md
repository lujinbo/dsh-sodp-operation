# SODP 告警运营接入（@local/sodp-operation）

把 DeepSeek Harness 接入 SODP 安全运营平台（默认 `https://console.bigtong.cn`）。
首次使用只需在 **插件配置面板** 填写 **域名 + API Key**（密文存储，配置文件不落盘），
保存后平台 Agent 工具（50+ 个）以 `mcp__SODP__<工具名>` 形式自动可用。

## 使用流程

1. 安装 bundle 后，在 **插件 → SODP 告警运营 → 配置面板** 填写：
   - **host**：平台域名（默认 `https://console.bigtong.cn`，结尾不带斜杠）；
   - **apiKey**：登录平台的 API Key（个人中心获取）。
2. 保存后插件自动：
   - 域名与 API Key 写入本机凭据库（`SODP_BASE_URL` / `SODP_API_KEY`），并**清空表单明文**（配置文件不落 Key）；
   - MCP 连接检测到凭据就绪后自动建立（未配置时保持等待、不阻塞 Harness 启动；保存后自动重试，无需重启），工具清单同步为 `mcp__SODP__*`。

## 日常使用与诊断

- 直接让模型使用 `mcp__SODP__*` 工具（如 `sodp_fql_query`、`sodp_incident_search`）。
- 除平台目录的工具外，插件还注册了一批**原生复合工具**（一次调用替代 5~8 次串行 MCP 调用，输出按 24KB 预算脱水）：
  - **`sodp_triage_pending_alarms`**：待处置告警批量研判（默认今日 pending；聚合去重 + 按等级排序的优先研判清单 + 公网攻击源情报富化）——「研判今日未处理的告警」用这个；
  - **`sodp_investigate_incident`**：事件全景研判（详情+告警时间线+研判记录+操作日志+知识库+公网 IOC 富化）；
  - **`sodp_triage_alarm`**：单告警溯源（详情+原始事件样本+已有 AI 报告+IDS 规则上下文+IOC 富化）；
  - 以上三个研判编排工具默认附带 **LLM 定性结论**（`conclusion` 字段：verdict/verdict_label/summary/advice，跟随 Harness 部署默认模型；`include_llm_verdict=false` 可关，模型不可用时自动省略并回退规则推演），`sodp_ioc_verdict`/`sodp_batch_ioc_check` 同口径；
  - **`sodp_ioc_verdict`**：单 IOC 定性速查（自动判型 + 威胁情报 + IP 画像 + LLM 定性结论；可直传已查得的情报/画像作证据，控制台「IOC 威胁情报 & 外部 IP 画像」卡即此接入；`web_search=true` 开启联网研判——模型经 `osint_lookup` 工具自查公开免认证 OSINT（Shodan InternetDB/ipinfo/BGPView/RDAP/Robtex/DoH/crt.sh/CertSpotter/bufferover/CIRCL hashlookup/Cymru MHR，abuse.ch 系可选 Auth-Key），查证日志在 `conclusion.searches`/顶层 `web_searches`；控制台卡「联网研判」勾选即此模式）；
  - **`sodp_batch_ioc_check`**：批量 IOC 核查（判型去重、剔私网、并发情报+画像、可选近 7 天平台命中 + 整体 LLM 定性结论）；
  - **`sodp_check_local_file`**：本地文件 Hash 撞情报（只上传哈希摘要，文件内容不出本机）；
  - **`sodp_scan_local_iocs`**：本地日志 IOC 提取批量核查；
  - **`sodp_export_incident_report`**：事件取证报告落盘（工作区内 Markdown/JSON，六大节应急复盘模板）。
  - 工具选型决策树见随包分发的 `sodp-agent-tools` skill（研判优先用编排工具，禁止 ≥2 个 IOC 时循环单调）。
- 另有 **`sodp_incident_create_from_alarm`**（告警转事件，write-capable：按事件创建标准关联告警 +
  tenant_id 建单，可选终态 ignored；writeMode=confirm 才暴露）、**`sodp_incident_append_alarms`**
  （追加告警到已有事件，write-capable：POST /api/v1/incidents/{id}/alarms 补关联）、
  **`sodp_incident_append_probe`**（只读探测：按同租户/同客户/告警名称/源目的 IP 唯一性规则
  查最近一条已处置告警所属事件，24h 内且非终态 → eligible）与 **`sodp_incident_create`**
  （手工事件，write-capable：调用前需用户确认；默认关闭，在配置面板开启）。
- 运营台（左侧栏「SODP 运营台」）值班台研判结论与历史档案卡均带「追加到事件 / 创建事件」
  入口（仅 writeMode=confirm 渲染）：追加弹窗经事件拾取器点选平台在途事件，调用
  `sodp_incident_append_alarms` 把告警绑定进既有事件；创建事件弹窗按
  INCIDENT_CREATE_STANDARD 预填建单字段（误报可勾选创建后置为已忽略），
  并按唯一性规则探测可追加事件——24h 内在途事件预置为「追加到已有事件」。
  告警处置状态机约束操作面：处置中（已绑定事件）锁定全部写入口；已标误报仅可
  「取消误报」；已忽略仅可「取消忽略」。
- 连接异常时调用 **`SODP_status`** 工具：报告域名 / Key 配置状态（不含明文）、写模式与工具域策略、
  已注册原生工具清单、平台工具目录探测结果与耗时（HTTP 401/403 表示 Key 无效或权限不足）。
- **Key 轮换**：在配置面板粘贴新 Key 保存即可，凭据更新即时生效，无需重启。
- **清除已存配置**：勾选 resetCredentials 保存，凭据库中的域名与 Key 被清空并自动复位勾选。

## 安全护栏

- **writeMode**（配置面板）：`readonly`（默认，写工具不暴露）/ `confirm`（允许写操作，仍需逐次确认）。
- **toolDomains**（配置面板）：`core`（默认，告警/事件/FQL/情报等研判核心）/ `full`（全部）/ 逗号组合域。
  MCP 侧 `tools/list` 按域过滤，`tools/call` 执行前二次校验，只读模式下调用写工具被硬拦截。
- 输出预算：编排工具按 24KB 预算脱水；MCP 单响应超 32KB 截断并附缩小 page_size 提示。

## 本地联动安全

- `sodp_check_local_file` / `sodp_scan_local_iocs` 只把**哈希摘要/IOC 值**发往平台，文件内容绝不离开本机。
- `sodp_export_incident_report` 的输出路径经 `path.resolve` 校验，必须位于当前工作区内，`..` 越界直接拒绝；
  目标已存在时需显式 `overwrite=true`。

## 凭据与安全

- API Key 只存于本机凭据库（`~/.dsh/.credentials.yaml`，权限 0600），配置文件与诊断输出都不含明文。
- MCP 子进程的环境变量在运行时从凭据库解析，失败诊断中已解析值会被改写为 `[redacted]`。

## 限制

- 远端工具清单变更后，MCP 连接会自动刷新工具集；适配器侧有 30 秒清单缓存。
- 控制台深链接（`web_url` 字段）当前为 hash 占位形态（`/#/incident/<id>`、`/#/alarm/<id>`），
  平台真实前端路由待真机核对后修正（TODO）。
