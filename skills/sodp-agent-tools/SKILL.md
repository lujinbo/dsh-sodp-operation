---
name: sodp-agent-tools
description: Use SODP/NewPi Agent tools for security operations workflows, including alarm, incident, FQL, IOC intelligence, asset, log source, IDS rule, BI chart, report, worker, and monitor queries. Trigger this skill when an agent needs to choose SODP platform tools exposed by NewPi or an MCP adapter, call platform APIs safely, preserve tenant/customer scope, avoid raw SOAP/XML handling, or decide whether a read/write security-operation action requires confirmation.
---

# SODP Agent Tools

## Core Rule

Use SODP tools through the configured MCP/NewPi tool surface. Do not hand-craft SOAP XML, REST URLs, auth headers, cookies, or tenant/customer filters unless the user explicitly asks to debug the integration itself.

The tool schema exposed by MCP is the source of truth for exact parameters. This skill is the selection and safety guide.

## Workflow

1. Classify the user's task:
   - Alarm or raw-event lookup: use alarm/FQL tools.
   - Incident investigation: use incident detail, related alarms, narratives, operation logs, attachments, and knowledge recommendation tools.
   - Incident write-back after confirmed analysis: use incident narrative, name, level, or disposal-operation write tools only after explicit confirmation.
   - Cross-page search matching the Haiti desktop UI: prefer `sodp_fql_query`.
   - IOC or IP context: use intelligence and IP profile tools.
   - Asset/log source/parser/model/rule inventory: use the matching inventory tools.
   - Chart or metric preview: use BI datasource/field discovery first, then `sodp_bi_query`.
   - Report, worker, or platform health lookup: use report/worker/monitor tools.
2. Read the MCP `tools/list` result before calling a tool. Use the returned `inputSchema`; do not infer required fields from memory.
3. Prefer precise filters, explicit time ranges, and small page sizes. Avoid broad platform-wide queries unless the user asks for them.
4. Preserve platform data scope. If the current session provides user/customer/tenant scope, rely on the NewPi/MCP layer to inject and enforce it. Do not remove or widen `customer_id`, `customer_ids`, `tenant_id`, or `tenant_ids`.
5. Treat any tool marked non-read-only or described as mutating state as write-capable. Ask for explicit user confirmation before calling it.
6. Summarize results in security-operations terms: evidence, affected entity, timeline, status, recommended next action. Avoid exposing internal project codenames.

## Tool Choice

Read `references/sodp-tool-catalog.md` when choosing among the available SODP tools or when the user asks what the platform Agent can do.

### Native orchestration tools (use these FIRST — one call replaces 5–8 serial MCP calls)

Decision tree:

- **Unprocessed-alarm triage sweep** (待处置告警批量研判, e.g. "研判今日未处理的告警") → `sodp_triage_pending_alarms` (single call: filtered alarm list + grouping/dedup + priority ranking + public-IP intelligence enrichment + per-item drill-down suggestion). Then drill into specific high-priority alarms with `sodp_triage_alarm`.
- **Full incident investigation** (全景研判) → `sodp_investigate_incident` (single call: detail + alarm timeline + narratives + operation logs + knowledge + public-IP IOC enrichment, budgeted output). Drill down only when you need: page 11+ of alarms (`sodp_incident_alarms` with `page+1`), full untruncated raw logs (`sodp_alarm_raw_event`), or attachment downloads.
- **Single alarm deep-dive** (单告警溯源) → `sodp_triage_alarm` (detail + raw-event samples + existing AI report + IDS rule context + IOC enrichment in one call). Returns `conclusion.report` — the standardized seven-section assessment report (see "Assessment report format" below). To retry only the LLM verdict without re-fetching platform evidence, pass the previous result's evidence back via the `evidence` arg (`{alarm, ai_existing_report, raw_events_sample, rule_context, ioc_enrichment}`) — stages 1–4 are skipped and only the LLM step runs.
- **Single IOC quick verdict** (单 IOC 定性速查) → `sodp_ioc_verdict` (auto-classify + intelligence + IP profile + LLM verdict in one call; pass `intelligence`/`ip_profile` args to reuse already-fetched evidence; `web_search=true` lets the model query public OSINT itself — Shodan InternetDB/ipinfo/BGPView/RDAP/Robtex/DNS/crt.sh/CIRCL hashlookup — before concluding, call log in `conclusion.searches`). ≥2 IOCs → `sodp_batch_ioc_check` (auto-classify, dedupe, skip private IPs, concurrent intelligence + IP profile, optional 7-day platform hit check, overall LLM conclusion). NEVER loop single-IOC `sodp_intelligence_query` calls when ≥2 IOCs are involved.
- **Local file hash reputation** → `sodp_check_local_file` (streams md5/sha1/sha256 locally; only digests leave the machine — file bytes are never uploaded).
- **Local log IOC sweep** → `sodp_scan_local_iocs` (extract public IPs/domains/URLs/hashes from a local text log, batch-check them).
- **Export a forensic report** → `sodp_export_incident_report` (renders the investigation into a workspace Markdown/JSON file with six sections; output path must stay inside the workspace).
- **Escalate a triaged alarm to an incident** (告警转事件, write-capable) → first probe `sodp_incident_append_probe` (read-only: same tenant/customer/alarm-name/src-dst-IP uniqueness keys → most recent resolved alarm's incident; eligible only when the incident is <24h old and not in approved/false_positive/ignored). If eligible, prefer `sodp_incident_append_alarms` (write-capable, POST /api/v1/incidents/{id}/alarms) over creating a duplicate incident; otherwise use `sodp_incident_create_from_alarm` (POST /api/v1/alarms/{id}/incident per INCIDENT_CREATE_STANDARD: alarm_ids + tenant_id mandatory, level graded by analysis not the alarm, optional final_status='ignored' for false positives). Confirm with the user before calling any write tool. Do NOT use the simplified `sodp_incident_create` for alarm-driven incidents — it cannot bind alarms and produces orphan incidents.
- **Connection/config diagnostics** → `SODP_status` (credential state without plaintext, write mode, tool domains, probe latency, registered native tools).

### High-signal defaults for single-purpose calls

- Use `sodp_fql_query` for Haiti desktop-style alarm, incident, event, and log searches. The payload field is `filter`, not `query`.
- Use `sodp_alarm_search` and `sodp_incident_search` for structured API-compatible searches with known fields.
- Use `sodp_alarm_detail`, `sodp_alarm_relations`, and `sodp_alarm_raw_event` to move from aggregated alarm to evidence.
- Use `sodp_incident_detail`, `sodp_incident_alarms`, `sodp_incident_narratives`, `sodp_incident_operation_logs`, and `sodp_knowledge_recommendations` to build an incident investigation view (only when a native orchestration tool does not fit).
- Use `sodp_incident_append_narrative` only after the user confirms writing an analysis, conclusion, suggestion, or disposal operation back to an incident.
- Use `sodp_incident_change_name`, `sodp_incident_change_level`, and `sodp_incident_update_disposal_operations` only after the user confirms the exact target incident and final value. Call `sodp_disposal_operations` first when selecting disposal operation ids.
- Use `sodp_fql_fields`, `sodp_fql_suggest`, and `sodp_fql_validate` before constructing uncertain FQL.
- Use `sodp_bi_datasources` and `sodp_bi_datasource_fields` before `sodp_bi_query` when chart field names or aggregations are uncertain.

## Assessment report format (七段式)

Alarm assessment reports (一键研判/AI 研判报告) MUST use the fixed seven-section format defined in `docs/INCIDENT_CREATE_STANDARD.md`: **告警类型 → 告警详情 → 攻击IP → 受影响资产 → 风险等级 → 事件概况 → 处置指引**.

- `sodp_triage_alarm` returns the report in `conclusion.report` — present it to the user verbatim. Sections that cannot be filled from evidence must say 「（待填：…）」 with a lookup path; never invent content.
- When escalating to an incident (`sodp_incident_create_from_alarm`), slice fields from the report per the standard: `incident_level` ← `conclusion.incident_level` / 风险等级 (严重=1/高危=2/中危=3/低危=4/暂不确定=0, 误报一律 4); `conclusion` ← 事件概况首句定性+依据; `description` ← full seven-section report verbatim, prefixed with a one-line alarm-context header (关联告警 id/time/customer/threat); `suggestion` ← 处置指引 compressed to 60–150 chars; incident title ← 告警类型归纳.
- If `conclusion.report` is absent or `conclusion.source === 'template'`, still write the seven sections yourself from the returned evidence — the format is mandatory regardless of how the report was produced.

## Verdict semantics (定性口径)

Triage verdicts use five values: `threat` / `blocked` / `fp` / `ignored` / `unknown`. The `fp` vs `ignored` boundary is strict:

- **`fp`（误报）= 检测规则本身写错（规则缺陷）only**: the rule signature/logic is defective — an overly broad signature, wrong protocol field, or normal business syntax treated as an attack pattern — and the payload proves the hit was normal business content. E.g. a static `.js`/`.css` resource tripping a SQL-operator signature, a CMS editor save tripping an XSS signature, or the same request firing a duplicate rule. To call `fp` you must name the rule's concrete defect; a correctly-working rule's hit is never a false positive.
- **`ignored`（可忽略）= 运营侧降噪**: the rule has no defect and fired on real traffic, but business context shows it is acceptable noise — authorized scanners, ops/testing traffic, internal business-convention traffic, etc. The verdict must be justified by payload/behavior, not by address class. Benign hits that cannot be traced to a rule defect belong here (or `unknown`), not `fp`.
- **内网 IP 不是定性依据**: never classify an alarm as `fp` or `ignored` merely because src/dst is a private/internal address — the payload must demonstrate benign intent or authorized behavior. Conversely, do not blanket-ignore internal alarms: unauthorized internal activity (lateral movement, unauthorized scanning, exploitation between intranet hosts) is still `threat`.
- Incident slicing: `fp` and `ignored` verdicts both map to `incident_level` 4（低危）; the name third-segment tag is `误报` for fp and `忽略` for ignored, with `final_status='ignored'` per `docs/INCIDENT_CREATE_STANDARD.md`.

## Safety

- Read-only tools may still reveal sensitive operational data. Return only what is needed for the user's task.
- Write tools are state-changing. Before calling them, show the incident id, current evidence summary, intended field/value, and ask for explicit confirmation.
- For incident level changes, use `1=严重`, `2=高危`, `3=中危`, `4=低危`.
- For disposal-operation changes, treat the submitted `operations` array as a full replacement list. Passing `[]` clears all selections.
- For user-facing answers, say `SODP` or `实战化安全运营防御平台`.
- If a tool call fails with auth/scope errors, explain that the MCP/NewPi layer needs valid platform credentials or forwarded user context. Do not suggest bypassing scope enforcement.
- If the user asks for a state-changing action and no write tool is available, say the current exposed toolset is read-only.
- If returned records include customer or tenant identifiers, keep them attached to the evidence instead of flattening cross-tenant results together.

## MCP Integration

When using a portable NewPi MCP adapter, configure the MCP server with `NEWPI_BASE_URL` pointing at the NewPi service. The adapter should expose NewPi tools dynamically by calling:

```text
GET  /v1/agent/tools
POST /v1/tools/{name}/execute
```

The MCP adapter should stay thin. NewPi remains responsible for target API auth, SOAP/REST adaptation, request normalization, and data-scope enforcement.
