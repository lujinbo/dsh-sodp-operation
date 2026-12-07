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
- 除平台目录的工具外，还内置 **`sodp_incident_create`**（创建事件，write-capable：调用前需用户确认；默认关闭，在配置面板开启）。
- 工具选择、写操作确认、租户范围保护等规则见随包分发的 `sodp-agent-tools` skill。
- 连接异常时调用 **`SODP_status`** 工具：报告域名 / Key 配置状态（不含明文），
  并探测平台工具目录端点（HTTP 401/403 表示 Key 无效或权限不足）。
- **Key 轮换**：在配置面板粘贴新 Key 保存即可，凭据更新即时生效，无需重启。
- **清除已存配置**：勾选 resetCredentials 保存，凭据库中的域名与 Key 被清空并自动复位勾选。

## 凭据与安全

- API Key 只存于本机凭据库（`~/.dsh/.credentials.yaml`，权限 0600），配置文件与诊断输出都不含明文。
- MCP 子进程的环境变量在运行时从凭据库解析，失败诊断中已解析值会被改写为 `[redacted]`。

## 限制

- 远端工具清单变更后，MCP 连接会自动刷新工具集；适配器侧有 30 秒清单缓存。
