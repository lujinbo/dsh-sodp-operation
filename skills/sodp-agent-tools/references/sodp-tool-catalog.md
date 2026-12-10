# SODP Tool Catalog

Use this catalog to choose a SODP business tool. Use the MCP-exposed JSON schema for exact parameters.

| Tool | Label | Access | Method | Path | Purpose |
| --- | --- | --- | --- | --- | --- |
| `sodp_alarm_search` | SODP alarm search | read | POST | `/alarms/search` | Search SODP aggregated alarms with the structured `/api/v1/alarms/search` API. Use for exact field filters, mobile/realtime alarm lookups, or simple API-compatible searches. |
| `sodp_alarm_detail` | SODP alarm detail | read | GET | `/alarms/{alarm_id}` | Get one SODP alarm detail by `alarm_id`. |
| `sodp_incident_search` | SODP incident search | read | POST | `/incidents/search` | Search SODP incidents with the structured incident API payload shape. |
| `sodp_incident_detail` | SODP incident detail | read | GET | `/incidents/{id}` | Get one SODP incident detail by incident id. |
| `sodp_fql_query` | SODP FQL query | read | POST | `/fql/query` | Execute the same FQL search API Haiti uses for desktop AlarmList, EventList, and LogSearch. Use `datasource=alarm`, `incident`, `event`, or logs as appropriate. |
| `sodp_intelligence_query` | SODP intelligence query | read | GET | `/threat-intelligences/query` | Query SODP threat intelligence for one IOC. Supported IOC types include `ip`, `domain`, `url`, `hash`, `md5`, `sha1`, and `sha256`. |
| `sodp_ip_profile` | SODP IP profile | read | GET | `/ip-profile/external/{ip}` | Get external IP behavior profile from SODP. |
| `sodp_agent_report` | SODP agent report | read | GET | `/alarm-agents/report` | Read an existing SODP AI analysis report for an alarm or incident target. |
| `sodp_alarm_types` | SODP alarm types | read | GET | `/alarms/alarm-types` | List alarm type options for SODP alarm filters. |
| `sodp_alarm_relations` | SODP alarm relations | read | GET | `/alarms/{alarm_id}/relations` | Get raw-event relations for one aggregated alarm. |
| `sodp_alarm_raw_event` | SODP raw event detail | read | GET | `/alarms/events/{event_id}` | Get raw event detail by event id. |
| `sodp_incident_stats` | SODP incident stats | read | POST | `/incidents/stats` | Get incident status statistics with structured filters. |
| `sodp_incident_alarms` | SODP incident alarms | read | GET | `/incidents/{id}/alarms` | List alarms related to one incident. |
| `sodp_incident_attachments` | SODP incident attachments | read | GET | `/incidents/{id}/attachments` | List attachments for one incident. |
| `sodp_incident_narratives` | SODP incident narratives | read | GET | `/incidents/{id}/narratives` | List narrative entries for one incident. |
| `sodp_incident_append_narrative` | SODP incident append narrative | write | POST | `/incidents/{id}/narratives` | Append an operator-visible incident narrative after explicit confirmation. `narrative_type` is `description`, `conclusion`, `suggestion`, or `disposal_operation`. |
| `sodp_incident_change_name` | SODP incident change name | write | POST | `/incidents/{id}/name` | Change one incident name after explicit confirmation. Body uses `name` and optional `reason`, `operator_id`, `tenant_id`. |
| `sodp_incident_change_level` | SODP incident change level | write | POST | `/incidents/{id}/level` | Change one incident level after explicit confirmation. Levels are `1=严重`, `2=高危`, `3=中危`, `4=低危`. |
| `sodp_incident_update_disposal_operations` | SODP incident update disposal operations | write | PUT | `/incidents/{id}/disposal-operations` | Replace the incident disposal-operation selection after explicit confirmation. Call `sodp_disposal_operations` first to resolve valid operation ids. |
| `sodp_alarm_update_status` | SODP alarm update status | write | POST | `/alarms/status` | Update one or more alarm disposition statuses. `ignored`=运营侧忽略；`false_positive`=误报（规则问题）；`pending` 可撤销 ignored/false_positive。Body: `{alarm_ids: string[], status}`；后端仅允许对未处置告警直设 ignored/false_positive。 |
| `sodp_incident_update_status` | SODP incident update status | write | POST | `/incidents/{id}/status` | Change one incident status (`target_status` + required `reason`). `false_positive` 会将该事件全部关联告警标为误报；`ignored`=已忽略终态。 |
| `sodp_incident_operation_logs` | SODP incident operation logs | read | GET | `/incidents/{id}/operation-logs` | List operation logs for one incident. |
| `sodp_disposal_operations` | SODP disposal operations | read | GET | `/incidents/disposal-operations` | List incident disposal operation options. |
| `sodp_knowledge_recommendations` | SODP knowledge recommendations | read | GET | `/incidents/knowledge/recommendations` | Get knowledge-base recommendations for incident context. |
| `sodp_fql_fields` | SODP FQL fields | read | GET | `/fql/fields` | List FQL searchable fields/operators for a Haiti datasource. |
| `sodp_fql_suggest` | SODP FQL suggest | read | POST | `/fql/suggest` | Get FQL autocomplete suggestions. |
| `sodp_fql_validate` | SODP FQL validate | read | POST | `/fql/validate` | Validate an FQL expression. |
| `sodp_customer_list` | SODP customer list | read | GET | `/customers` | List customers. |
| `sodp_customer_detail` | SODP customer detail | read | GET | `/customers/{id}` | Get one customer detail. |
| `sodp_tenant_list` | SODP tenant list | read | GET | `/tenants` | List tenants. |
| `sodp_device_list` | SODP device list | read | GET | `/devices` | List devices/assets. |
| `sodp_log_source_list` | SODP log source list | read | GET | `/log-sources` | List log sources. |
| `sodp_log_source_detail` | SODP log source detail | read | GET | `/log-sources/{id}` | Get one log source detail. |
| `sodp_log_source_bindings` | SODP log source bindings | read | GET | `/log-sources/{id}/bindings` | List model bindings for a log source. |
| `sodp_model_list` | SODP log model list | read | GET | `/datacenter/models` | List data-center log models. |
| `sodp_model_detail` | SODP log model detail | read | GET | `/datacenter/models/{id}` | Get one data-center log model detail. |
| `sodp_parser_rule_search` | SODP parser rule search | read | GET | `/datacenter/parser-rules` | Search parser rules. |
| `sodp_rules_list` | SODP IDS rules list | read | GET | `/ids-rules` | List IDS rules. |
| `sodp_rules_history` | SODP IDS rule history | read | GET | `/ids-rules/history/{sid}` | Get IDS rule history by sid. |
| `sodp_rule_categories` | SODP IDS rule categories | read | GET | `/ids-configs/category` | Get IDS rule category tree. |
| `sodp_lua_scripts` | SODP Lua scripts | read | GET | `/ids-lua-scripts` | List IDS Lua scripts. |
| `sodp_bi_query` | SODP BI chart preview | read | POST | `/charts/preview` | Preview a SODP BI chart. Use datasource and field discovery first when fields are unknown. |
| `sodp_bi_datasources` | SODP BI datasources | read | GET | `/chart-datasources` | List available SODP BI chart datasources. |
| `sodp_bi_datasource_fields` | SODP BI datasource fields | read | GET | `/chart-datasources/{code}/fields` | List field metadata for one SODP BI datasource. |
| `sodp_report_list` | SODP report list | read | GET | `/analysis-reports` | List analysis reports. |
| `sodp_report_text` | SODP report text | read | GET | `/analysis-reports/{id}/text` | Get Markdown text for one analysis report. |
| `sodp_report_push_logs` | SODP report push logs | read | GET | `/analysis-reports/{id}/pushlogs` | List push logs for one report. |
| `sodp_report_tasks` | SODP report tasks | read | GET | `/report-tasks` | List report generation tasks. |
| `sodp_worker_list` | SODP worker list | read | GET | `/workers` | List workers. |
| `sodp_worker_tasks` | SODP worker tasks | read | GET | `/worker-tasks` | List worker tasks. |
| `sodp_monitor_check` | SODP monitor check | read | GET | `/monitor` | Check SODP host and resource health summary. |
| `sodp_monitor_resource` | SODP monitor resource | read | GET | `/monitor` | Get current appliance resource usage. |
| `sodp_monitor_services` | SODP monitor services | read | GET | `/monitor` | Get SODP monitor data when service-status endpoint is unavailable on the target deployment. |
