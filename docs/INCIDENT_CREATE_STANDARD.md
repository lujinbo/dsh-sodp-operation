---
id: "646fe023-950f-4ffe-b63b-de43456c15b0"
title: "SODP 事件创建标准 v1.0（告警研判建单规范）"
description: "SODP 事件创建标准 v1.0：告警转事件 API 契约、五条硬性规则、平台强约束（唯一绑定/ignored 终态/无租户孤儿/一次写对）、等级映射 0-4、定长切片规则、D1/D2 模板与 2026-12-08 批次落地终态"
status: "active"
created_at: "2026-12-08T09:42:42.037Z"
updated_at: "2026-12-08T10:02:21.193Z"
content_hash: "e29704fd399e7e3e48d9bb7c9721a1d7093704d9ef75195cd9cc03b7f270892e"
source_paths:
  []
session_ids:
  - "session-6e5dcb95-79cb-43f3-a240-31a164920709"
memory_body_ids:
  []
---

# SODP 事件创建标准（告警研判建单规范）v1.0

适用范围：从告警研判创建 SODP 事件（console.bigtong.cn / newpi 平台）。2026-12-08 依运营反馈制定五条硬性规则。

## 五条硬性规则

1. **必须关联告警**：事件创建必须携带对应告警（`alarm_ids`），禁止创建无告警关联的孤立研判事件。
2. **研判结论简单明了**：`conclusion` 一句话说清定性（误报/真实攻击/业务缺陷/证据不足）+ 一句依据；`description` 80–180 字（结论、关键证据、影响/成功状态）；`suggestion` 60–150 字只保留有针对性的动作。禁止长篇大论。
3. **等级=研判等级，非告警等级**：`incident_level` 按研判结论的真实风险/影响/证据强度定级，不得照抄告警等级。映射：0=暂不确定、1=严重、2=高危、3=中危、4=低危。**误报一律 4（低危）**。
4. **基础信息取自关联告警**：`tenant_id`（告警.tenant_id）、客户（经告警关联自动派生）、`attacker_ips`（告警.src_ip，缺则 five_tuple.src_ip）、`victim_ips`（告警.dst_ip，缺则 five_tuple.dst_ip）、`system_name`（告警.device_name）、`attack_count`（告警.alarm_count）。不得凭空填写。
5. **名称格式**：`客户名称|事件标题|（误报|忽略|测试|xx）`，第三段为处置定性标签、可选项；全名 ≤40 字；标题建议 = 告警类型 + 「告警研判」，从同类历史命名归纳、不机械复制。

## API 契约（线上实测 + 前端 bundle 逆向）

- **告警转事件（首选）**：`POST /api/v1/alarms/{alarm_id}/incident`（单数 incident；复数 /incidents 为 404）
- 手工事件（无告警）：`POST /api/v1/incidents`（`source_type=manual`）
- 已有事件补关联：`POST /api/v1/incidents/{id}/alarms`，body `{incident_id, operator_id?, alarm_ids:[...]}`
- 解绑告警：`POST /api/v1/incidents/{id}/alarms/unbind`，body `{alarm_ids:[...]}`
- 查关联告警：`GET /api/v1/incidents/{id}/alarms`（relation_type=primary、bound_at）
- 改名：`POST /api/v1/incidents/{id}/name`，body `{name, reason}`；改等级：`POST /incidents/{id}/level`；改状态：`POST /incidents/{id}/status`，body `{target_status}`
- 鉴权：`X-API-Key` + `Authorization: Bearer` 同值（凭据库 SODP_API_KEY）；适配器工具 `sodp_incident_create` 为简化契约（不支持关联告警），**不满足本标准，勿用**

### 请求体字段（告警转事件）

| 字段 | 来源 | 说明 |
|---|---|---|
| alarm_ids | 必填 | 关联告警 ID 数组（含主告警，去重） |
| incident_name | 规则5 | 客户名称\|事件标题\|定性 |
| source_type | 固定 `"alarm"` | 告警转事件固定值 |
| tenant_id | 告警.tenant_id | 归属租户 |
| incident_level | 研判定级 | 0–4（规则3） |
| system_name | 告警.device_name | 源系统/设备 |
| attacker_ips | 告警.src_ip | 攻击 IP 数组 |
| victim_ips | 告警.dst_ip | 受害 IP 数组 |
| attack_count | 告警.alarm_count | 聚合次数 |
| conclusion | 规则2 | 一句话研判结论 |
| description | 规则2 | 80–180 字（超 180 用 D2 模板去威胁名句） |
| suggestion | 规则2 | 60–150 字处置建议 |
| disposal_operations | 可选 | 处置操作选项 id 列表 |

## 平台强约束（实测，建单前必读）

1. **告警↔事件唯一绑定**：告警已绑定事件后再创建/补关联一律 `10006 已绑定事件，无法重复关联`；通用 `/incidents` 与 `/alarms/{id}/incident` 都执行查重。换绑唯一途径：先解绑（仅非终态事件允许）。
2. **ignored（已忽略）为终态**：置为 ignored 后状态流转（→pending 等）与告警解绑均被拒（`10003 事件状态流转不合法`）；绑定随事件冻结。因此**误报事件的落地终态就是 `ignored` + 名称第三段 `误报` + 等级 4**，一步到位，不要先建 pending 再改。
3. **无租户手工事件会变孤儿**：不带 tenant_id 的手工创建事件（source_type=manual）后续状态修改返回 `10000 未找到或无权访问`，详情查询也会被范围过滤——务必带 tenant_id。
4. 事件创建后不可修改 description/conclusion/suggestion（无对应接口），改名/改等级/改状态除外——创建时一次写对。

## 研判前置要求（建单前提）

区分四类定性：真实攻击、误报、业务缺陷导致的风险行为、证据不足。误报必须有正常业务证据；业务缺陷不能等同于误报；无响应结果/落地痕迹不得声称攻击成功；需汇总源 IP 历史告警/事件与同客户同类历史事件；公网源 IP 查蜜罐历史（内网不查），蜜罐命中只证明意图不证明本次成功。

## 定性标签约定

误报 → 名称第三段 `误报`、等级 4、终态 ignored、建议平台侧将告警标记误报/忽略；忽略（运营侧降噪）→ `忽略`；测试/演练流量 → `测试`；其他自定义标签需在 conclusion 说明。

## 本批示例（2026-12-08 三条误报，供程序切片复用）

切片规则（供自动化脚本）：定位行首为 ASCII 标记（`- T1 ` 形式，lstrip('- ') 后 startswith）的行，跳过定长标签（三字标签+冒号=4 字符：T/C/E/S 行；五字标签+冒号=6 字符：D/X 行），余下即取值串。不要按「跳过所有非 ASCII」切片（值的开头也是中文）。

- T1 标题串：SQL注入告警研判
- T2 标题串：DWR分词XSS告警研判
- T3 标题串：DWR分词XSS重复告警研判
- C1 结论串：误报：静态JS资源正常浏览误触发SQL操作符特征，无注入语法，情报与历史告警零命中。
- C2 结论串：误报：已登录CMS编辑保存新闻时DWR分词调用误触发XSS标签特征，非外部攻击。
- C3 结论串：误报：与告警ddc32fbc同一请求触发的重复规则命中，与关联事件合并归档。
- E1 证据串：载荷为3个静态JS资源GET请求，带合法会话Cookie与正常Referer链，URI无SQL语法特征。
- E2 证据串：已登录CMS编辑在新闻发布页发起GBK分词DWR调用，正文为正常中文新闻内容。
- E3 证据串：与告警ddc32fbc同源IP、同秒、同scriptSessionId、同Content-Length，属同一次正常发文操作。
- S1 建议串：将告警标记为误报；对.js/.css静态资源路径做规则白名单降噪；无需封禁与阻断处置。
- S2 建议串：将告警标记为误报；对登录态DWR分词接口路径加白名单；通报业务方核查CMS内容输出转义以防存储型XSS。
- S3 建议串：将告警标记为误报并与DWR分词XSS关联事件合并归档；对登录态DWR分词接口路径加白名单。
- D1 描述模板串：关联告警 @aid@（@time@，@customer@）：@threat@。@evidence@
- D2 描述模板串（去威胁名回退）：关联告警 @aid@（@time@，@customer@）：@evidence@ @conclusion@
- X1 废弃原因串：按事件创建标准v1.0重建：原事件未关联告警、等级误用告警等级、名称格式不符；由新标准事件替代。

## 2026-12-08 批次落地终态（实测回执）

1. `运城市中心医院|SQL注入告警研判|误报` = 事件 **6881** / `INC20261208094647535` ← 告警 2fde2f6c-41d4-4569-a266-c573d50d942a；等级 4、关联 ✓、tenant=7、customer=41、desc 160 字、**终态 ignored**
2. `山西医科大学第二医院|DWR分词XSS告警研判|误报` = 事件 **6882** / `INC20261208094656947` ← 告警 ddc32fbc-51ae-491e-812e-5dc6c078c9e8；等级 4、关联 ✓、customer=32、desc 166 字、终态 ignored
3. `山西医科大学第二医院|DWR分词XSS重复告警研判|误报` = 事件 **6883** / `INC20261208094706430` ← 告警 4433c271-ffe2-456c-bdba-30e1964e1304；等级 4、关联 ✓、customer=32、desc 212 字（建单时未及 D2 回退，轻微超标，可 UI 内编辑）、终态 ignored

遗留清理（需 UI 权限，API 不可达）：首轮不合规事件 6878/6879/6880（未关联告警、等级误用 1、名称不符；无租户孤儿事件，状态修改/详情均 10000）。

---
关联：本批三条告警的完整研判证据链见 `818615b4-0c2a-4189-a514-4dc3c651269a`；标准镜像副本：dsh-sodp-operation/docs/INCIDENT_CREATE_STANDARD.md。
