# SODP 告警运营接入

把 DeepSeek Harness 接入 SODP 安全运营平台（默认 `https://console.bigtong.cn`）。
首次使用只需在 **插件配置面板** 填写 **域名 + API Key**（密文存储，配置文件不落盘），

## 使用流程
1. 安装 bundle 后，在 **插件 → 配置面板** 填写：
   - **host**：平台域名（默认 `https://console.bigtong.cn`，结尾不带斜杠）；
   - **apiKey**：登录平台的 API Key（个人中心获取）。
2. 保存后插件自动：
   - 域名与 API Key 写入本机凭据库（密文存储）
   - MCP 连接检测到凭据就绪后自动建立（未配置时保持等待、不阻塞 Harness 启动；保存后自动重试，无需重启），工具清单同步为 `mcp__SODP__*`。
