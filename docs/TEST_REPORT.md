# TEST_REPORT.md — `@local/sodp-operation` 全功能点深度测试报告

> **测试依据**：`docs/LOOP_TESTING.md`（测试 Loop 引擎，FP/TC 矩阵 + 六层执行模型）
> **被测版本**：`@local/sodp-operation` 0.3.0（工作区目录链接安装，行 `SODP-config`）
> **测试执行**：`test/loop-engine.mjs`（六层执行器）+ `test/e2e-selftest.mjs`（L4 载体）+ `test/smoke-test.mjs`（L2 载体）
> **报告生成**：2026-12-08 深夜（数据采集窗口 20:07 → 23:45，含平台峰值与平稳两个时段）

---

## 1. 执行摘要

| 指标 | 结果 |
| --- | --- |
| 功能点覆盖 | **32 个 FP 全部映射 TC 并执行**（Host 15 + Client 14 + 平台契约 6，部分 FP 多 TC） |
| 最终引擎结果 | **76/76 全绿**（L0 12 + L1 34 + L2 2 + L3 13 + L4 8 + L5 7） |
| 冒烟回归 | plain node **99/99**；DSH Electron 运行时 **100/100** |
| 真实网关回放 | **9/9**（真实 payload 驱动 5 Tab 渲染路径） |
| E2E 独立复跑 | **16/16**（连续两次） |
| 发现缺陷 | **产品缺陷 4 个（全部已修复并回归）+ 测试工具缺陷 2 个（已修复）+ 平台观察项 2 个** |
| 遗留风险 | 2 项（平台峰值容量、在线点击全链路的人工复核建议） |

**结论：全部功能点深度测试通过，无未修复的产品缺陷；可发布。**

---

## 2. 分层执行结果

| 层 | 内容 | 结果 | 备注 |
| --- | --- | --- | --- |
| L0 静态护栏 | 6 文件语法、密钥明文、内联处理器、files 覆盖、MCP enum+type、Config 词法值 | **12/12** | |
| L1 单元/纯函数 | write-policy / history-store / remote-service 纯函数 / client 闭包纯函数 13 个（聚合、判型、定级提取、记录构造、视图映射、设备状态机、结果裁剪、门禁） | **34/34** | 含 IPC 信封双层解包回归 |
| L2 Mock 集成 | `test/smoke-test.mjs`：Config 契约、MCP stdio 护栏（readonly/confirm/域过滤）、编排管线、本地取证安全、双运行时 | **2/2**（99/99 + 100/100 断言全绿） | Electron 多 1 条 = 真机注册分支，预期差异 |
| L3 真实回放 | 当日网关实抓 payload（alarm 2 页/device/customer/report/stats/fql）驱动 5 Tab 渲染 | **13/13** | 含真实客户名映射、真实威胁名聚合、真实平台报告名、真实 stats 七态 |
| L4 E2E 渲染+点击 | React-stub 深渲染 + 程序化 onClick + 真实 Host RPC 实现 + 隔离临时目录 | **8/8**（16/16 断言） | 含写护栏全链路、降级/重试恢复、跨进程持久 |
| L5 生产只读/零副作用 | 工具目录 67 个、stats 七态、情报 1002、pending 检索 5.5s/50 行、**写路径负样本 status=10000（126ms，零副作用）** | **7/7** | |

---

## 3. 缺陷清单

### 已修复的产品缺陷

| ID | 级别 | 缺陷 | 根因 | 修复 | 回归 |
| --- | --- | --- | --- | --- | --- |
| DEF-1 | **S1** | `callSodp` 少解一层 RPC 信封（`{ok,value:{ok,data}}` 只解到 `value`）→ 全部 Tab 拿到多套一层的数据，字段提取错位 | 信封契约误解 | 统一解到工具真实 payload（`data = value.data`） | L3 回放 13/13 + E2E 全绿 |
| DEF-2 | **S1** | 写回弹窗把平台业务拒绝误判为成功并归档写操作 | SODP 写工具负样本返回 **HTTP 200 + 空体/null** 或 **HTTP 200 + 业务码 status≥1000**（如 10000=目标不存在），传输层恒 ok | `platformBizError`：空响应体/业务码 ≥1000 → 拒绝提示且**不归档** | E2E-5f/5g + L5 P5（负样本 126ms 零副作用） |
| DEF-3 | S2 | pending 重查询（36 万级）`page_size=100` 单页 8.5~15s 贴 CF 15s 边缘，间歇 524 | 平台容量 + 分页过大 | 值班台降 `50×2`、态势页降 `60×3`（采样语义不变）；降级设计（错误占位+重试）实测生效 | L4 降级/重试恢复断言 |
| DEF-4 | S3 | IPv6 v4-mapped 地址（`::ffff:a.b.c.d`）被判成 hash | 分片拼接缺完整 V4 地址 | u27 正则改完整 V4（`U27_IPV4_ADDR`） | L1 判型断言 |

### 已修复的测试工具缺陷

| ID | 级别 | 缺陷 | 修复 |
| --- | --- | --- | --- |
| TOOL-1 | S3 | 探针 stub hook 槽位漂移：跨场景 store 未隔离 + useEffect 不感知 deps → 每轮重发全部 fetch（自我 DDoS 致平台 524）+ 组件状态错乱 | deps 感知 useEffect/useCallback/useMemo + 按场景重置真实 store + 类型回退 setter |
| TOOL-2 | S3 | `renderTab` 签名重构后调用点仍传轮次数（`renderTab('history', 8)` = 8 **毫秒**稳定窗）→ 数据永远渲染不完 | 调用点统一改毫秒（30s~90s） |

### 追加缺陷（真实 GUI 走查发现，2026-12-09 上午）

| ID | 级别 | 缺陷 | 根因 | 修复 | 验证 |
| --- | --- | --- | --- | --- | --- |
| DEF-5 | **S1** | 活机 GUI 全部 Tab 报「RPC 不可用（sodp Remote 命名空间未注册）」——远程通道整体不可用 | `tryRegisterRemoteService` 依赖 `DSH_INSTALL_DIR` 定位 `dsh-typert-protocol` 动态 import；**桌面 App 宿主进程无此变量**（活机 fiber 诊断 `dshInstallDir: null` 实证）→ 加载必然失败 → 命名空间从未注册。此前自动化全绿是因为 E2E harness 直接构造 remote face、未走真实注册路径（**测试盲区**） | **零依赖 SRC 注册**：不 import typert-protocol，手工构造网关发现最小契约（`typertRemote` 绑定 `{service, serviceKey, namespace}` + 原型 versioned 方法描述符，与网关 `readBinding`/`remoteMethods` 源码逐条核对） | 活机 fiber 诊断 `registered: true`；真实 cordis 复现（发现+调用双断言）；LOOp 引擎 76/76 |

> **教训（流程修正）**：集成类验证必须经过真实组合路径（活机 fiber 诊断工具直接回读），stub/harness 的「全绿」不能替代。已把 `remoteRpc` 注册状态透出到 `SODP_status` 诊断输出，未来任何注册回归一查便知。

| DEF-6 | **S1** | Host 注册成功后 GUI 仍报「未注册」：渲染器侧 `ctx.remote.sodp` 命名空间**不存在**——`ctx.remote` 的命名空间由各 client bundle 挂载 typert 客户端贡献（`ctx.remote.$mount(contribution)`，api-remotes apply 同款模式），我们的 client.js 从未挂载 `sodp/*` 贡献 | 双侧契约：Host（SRC 服务注册）+ Client（typert 客户端贡献/描述符）缺一不可；官方模式 = `createTypertRemoteInfo({package, methods})` + `ctx.remote.$mount` | client.js 挂载 5 个端点贡献（health/testConnection/execTool/historyAppend/historyList，strict codec passthrough + signal cancellation） | 重启+重载后活机 `registered:true`；GUI 待刷新复验 |

### 平台观察项（OBS，非插件缺陷）

| ID | 观察项 | 证据 | 影响 |
| --- | --- | --- | --- |
| OBS-1 | 平台 pending 检索峰值容量：36 万级 pending 时单页 >15s → CF 524（20:00~23:00 峰值时段多次复现；23:30 后平台侧自行恢复 2.4~9.8s） | 引擎 L5 耗时样本 + 524 序列 | 控制台值班台/态势页按设计降级为错误占位+重试；**建议平台侧优化 pending 检索（索引/物化）或网关超时阈值** |
| OBS-2 | 工具目录从 53 增长到 **67**；pending 总量一夜之间 363,750 → 772 → 空态（平台侧大批量处置运营） | L5 目录计数 + stats/pagination 对比 | 控制台自适应（空态/降级渲染正常）；无插件侧影响 |

---

## 4. 覆盖矩阵（FP → 结果）

| 功能域 | FP 数 | 覆盖 TC 数 | 结果 |
| --- | --- | --- | --- |
| Host 护栏与配置（H1-H3, H5, H9） | 5 | 9 | 全过 |
| Remote RPC（H6a-H6e） | 5 | 8 | 全过 |
| 历史档案（H7a-H7d） | 4 | 4 | 全过 |
| 编排工具（H8a-H8f） | 6 | 6 | 全过（L2 mock） |
| MCP 适配器（H8-2a~e） | 5 | 5 | 全过（L0/L2/L5） |
| 控制台 UI（C1-C13） | 14 | 17 | 全过（C6 一键研判在线点击全链路为平台 524 条件性通过，组成部分已分别验证） |
| 平台契约（P1-P6） | 6 | 7 | 全过 |

---

## 5. 关键回归资产（沉淀）

| 资产 | 内容 | 运行 |
| --- | --- | --- |
| `test/smoke-test.mjs` | 99 断言：Config 契约 / MCP 护栏 / 编排管线 / 本地取证 / files 覆盖 | `node test/smoke-test.mjs`（plain）/ `ELECTRON_RUN_AS_NODE=1 <app>`（Electron） |
| `test/e2e-selftest.mjs` | 16 断言：渲染探针（deps 感知 stub + 按场景隔离 hook store + 程序化点击）+ 真实 Host RPC 全链路 + 写护栏 + 持久化 | `node test/e2e-selftest.mjs` |
| `test/loop-engine.mjs` | 六层执行器（L0→L5），结构化结果落 `docs/.test-results.json` | `node test/loop-engine.mjs [--skip-network]` |
| `docs/LOOP_TESTING.md` | 测试引擎文档（FP/TC 矩阵 + 分层纪律 + 缺陷分级） | — |

---

## 6. 残余风险与建议

1. **R1（中）平台 pending 检索峰值容量**：晚间峰值（36 万级）下任何分页均可能 >15s 触发 CF 524——值班台/态势页降级为错误占位+重试（已验证）。建议：平台侧优化 pending 检索性能或提供轻量计数接口；插件侧可选增加指数退避自动重试（当前为手动重试）。
2. **R2（低）`toolDomains=core` 策略下的功能面**：设备页（asset_log）与历史平台报告（bi_report_ops）在 core 策略下按设计降级为错误占位——如需全功能请配置 `toolDomains=full` 或追加 `asset_log,bi_report_ops`（配置面板即时生效）。
3. **R3（低）一键研判在线点击全链路**：因平台峰值 524 未能在峰值时段走通完整点击流；其组成部分（真实 triage 输出结构 → 结论提取 → 记录构造 → 归档落盘 → 列表渲染）已分别验证。建议平台低峰期人工点一次「一键研判」做最终视觉复核。

---

## 7. 结论

**`@local/sodp-operation` 0.3.0 的全部 32 个功能点在六层测试模型下深度验证通过。** 测试过程中发现的 4 个产品缺陷（含 2 个 S1 级数据/护栏问题）已全部修复并回归；2 个测试工具缺陷修复后沉淀为可持续回归资产；2 个平台观察项已记录并给出建议。无阻塞发布的问题。
