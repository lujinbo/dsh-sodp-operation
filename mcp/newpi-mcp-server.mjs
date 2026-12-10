#!/usr/bin/env node

// 护栏语义来源：直接相对导入 ../lib/write-policy.js。
// 已实测（2026-12-07）：profile node_modules 目录链接（symlink）解析后，
// import 相对路径以 checkout 真实路径（Node ESM realpath 语义）为锚点，
// lib/write-policy.js 可正常解析；无需内联复制。若未来分发形态导致该
// import 失败，降级方案是把 write-policy 语义内联进本文件。

import { isEnabledLexical, resolveDomains, isToolExposed, isWriteTool } from "../lib/write-policy.js";

const SERVER_NAME = "newpi-mcp-server";
const SERVER_VERSION = "0.1.0";
const DEFAULT_BASE_URL = "https://console.bigtong.cn";

const baseUrl = normalizeBaseUrl(process.env.NEWPI_BASE_URL || DEFAULT_BASE_URL);
const allowRegex = compileRegex(process.env.NEWPI_MCP_ALLOW_TOOLS);
const denyRegex = compileRegex(process.env.NEWPI_MCP_DENY_TOOLS);
const timeoutMs = Number(process.env.NEWPI_MCP_TIMEOUT_MS || 60000);

// ---- 安全护栏（NEWPI_WRITE_MODE / NEWPI_TOOL_DOMAINS，均为词法值）----
// writeMode: 'readonly'（默认，只读研判）/ 'confirm'（允许写操作）
// toolDomains: 'core' / 'full' / 逗号分隔域列表（core,asset_log,ids_rule,bi_report_ops）
const writeMode = String(process.env.NEWPI_WRITE_MODE || "readonly").trim().toLowerCase() === "confirm" ? "confirm" : "readonly";
const { domains, warnings: domainWarnings } = resolveDomains(process.env.NEWPI_TOOL_DOMAINS);
for (const warning of domainWarnings) {
  log(`tool domain policy warning: ${warning}`);
}
log(`guardrail: writeMode=${writeMode}, toolDomains=${domains.join(",")}`);

let cachedTools = null;
let cachedToolsAt = 0;
const cacheTtlMs = Number(process.env.NEWPI_MCP_TOOLS_CACHE_MS || 30000);

process.stdin.setEncoding("utf8");

let buffer = "";
process.stdin.on("data", (chunk) => {
  buffer += chunk;
  while (true) {
    const index = buffer.indexOf("\n");
    if (index < 0) break;
    const line = buffer.slice(0, index).trim();
    buffer = buffer.slice(index + 1);
    if (line) {
      handleLine(line).catch((error) => {
        log(`Unhandled request error: ${formatError(error)}`);
      });
    }
  }
});

process.stdin.on("end", () => {
  process.exit(0);
});

async function handleLine(line) {
  let message;
  try {
    message = JSON.parse(line);
  } catch (error) {
    writeError(null, -32700, "Parse error", formatError(error));
    return;
  }

  if (Array.isArray(message)) {
    await Promise.all(message.map((item) => handleMessage(item)));
    return;
  }

  await handleMessage(message);
}

async function handleMessage(message) {
  if (!message || message.jsonrpc !== "2.0" || typeof message.method !== "string") {
    if (message && Object.prototype.hasOwnProperty.call(message, "id")) {
      writeError(message.id, -32600, "Invalid Request");
    }
    return;
  }

  const id = message.id;
  const isNotification = !Object.prototype.hasOwnProperty.call(message, "id");

  try {
    switch (message.method) {
      case "initialize":
        if (!isNotification) {
          writeResult(id, {
            protocolVersion: message.params?.protocolVersion || "2025-06-18",
            capabilities: {
              tools: {
                listChanged: false,
              },
            },
            serverInfo: {
              name: SERVER_NAME,
              version: SERVER_VERSION,
            },
          });
        }
        return;
      case "notifications/initialized":
      case "$/cancelRequest":
        return;
      case "ping":
        if (!isNotification) writeResult(id, {});
        return;
      case "tools/list":
        if (!isNotification) {
          const tools = await listTools();
          writeResult(id, { tools });
        }
        return;
      case "tools/call":
        if (!isNotification) {
          const result = await callTool(message.params || {});
          writeResult(id, result);
        }
        return;
      case "resources/list":
        if (!isNotification) writeResult(id, { resources: [] });
        return;
      case "prompts/list":
        if (!isNotification) writeResult(id, { prompts: [] });
        return;
      default:
        if (!isNotification) {
          writeError(id, -32601, "Method not found", message.method);
        }
    }
  } catch (error) {
    if (!isNotification) {
      writeError(id, -32603, formatError(error));
    }
  }
}

// Local tools defined by this adapter (not part of the remote /v1/agent/tools catalog).
// Each entry: { definition, execute(args) }. The catalog tools still forward to /v1/tools/<name>/execute.
// 凭据库经 YAML 序列化可能丢引号输出裸值（true→布尔、1→整数），因此开关值
// 用 'enabled'/'disabled'（裸输出仍为字符串），并兼容历史值 'true'/'1'。
// sodp_incident_create 是写工具：writeMode=confirm 且开关启用才构建 LOCAL_TOOLS。
const enableIncidentCreate = isEnabledLexical(process.env.NEWPI_ENABLE_INCIDENT_CREATE);
const LOCAL_TOOLS = enableIncidentCreate && writeMode === "confirm" ? [
  {
    definition: {
      name: "sodp_incident_create",
      description: [
        "Create one SODP incident (write-capable: ask for explicit user confirmation before calling).",
        "Incidents are normally alarm-driven; use this only for manually reported events.",
        "Returns the created incident with its id and incident_no.",
      ].join("\n"),
      inputSchema: {
        type: "object",
        properties: {
          incident_name: { type: "string", description: "Incident title" },
          incident_level: { type: "number", description: "Threat level: 1=严重, 2=高危, 3=中危, 4=低危" },
          description: { type: "string", description: "Incident description" },
          attacker_ips: { type: "array", items: { type: "string" }, description: "Attacker IP list" },
          victim_ips: { type: "array", items: { type: "string" }, description: "Victim IP list" },
          system_name: { type: "string", description: "Source system name" },
        },
        required: ["incident_name"],
      },
    },
    async execute(args) {
      const body = {
        incident_name: String(args.incident_name ?? ""),
        source_type: "manual",
      };
      if (args.incident_level !== undefined) body.incident_level = args.incident_level;
      if (args.description !== undefined) body.description = args.description;
      if (Array.isArray(args.attacker_ips)) body.attacker_ips = args.attacker_ips;
      if (Array.isArray(args.victim_ips)) body.victim_ips = args.victim_ips;
      if (args.system_name !== undefined) body.system_name = args.system_name;
      return requestJson("/api/v1/incidents", {
        method: "POST",
        body: JSON.stringify(body),
      });
    },
  },
] : [];

function findLocalTool(name) {
  return LOCAL_TOOLS.find((tool) => tool.definition.name === name);
}

async function listTools() {
  const now = Date.now();
  if (cachedTools && now - cachedToolsAt < cacheTtlMs) {
    return cachedTools;
  }

  const tools = await requestJson("/v1/agent/tools", { method: "GET" });
  if (!Array.isArray(tools)) {
    throw new Error("NewPi /v1/agent/tools did not return an array");
  }

  // 护栏过滤：域裁剪（write-policy 语义）+ readonly 下剔除一切写工具
  // （远端目录的 readOnly===false 标记 + 本地写工具清单）。
  const forwarded = tools
    .filter((tool) => tool && typeof tool.name === "string")
    .filter((tool) => isToolAllowed(tool.name))
    .filter((tool) => isToolExposed(tool.name, { writeMode, domains }))
    .filter((tool) => writeMode === "confirm" || tool.readOnly !== false)
    .map((tool) => ({
      name: tool.name,
      description: buildDescription(tool),
      inputSchema: normalizeInputSchema(tool.parameters),
    }));
  const local = LOCAL_TOOLS
    .filter((tool) => isToolAllowed(tool.definition.name))
    .filter((tool) => isToolExposed(tool.definition.name, { writeMode, domains }))
    .map((tool) => ({ ...tool.definition }));
  cachedTools = [...forwarded, ...local];
  cachedToolsAt = now;
  return cachedTools;
}

async function callTool(params) {
  const name = params.name;
  if (typeof name !== "string" || !name) {
    throw new Error("tools/call requires params.name");
  }
  if (!isToolAllowed(name)) {
    return {
      isError: true,
      content: [{ type: "text", text: `Tool is not allowed by MCP adapter policy: ${name}` }],
    };
  }

  // 执行前二次校验（护栏）：域裁剪 + 只读硬门禁。
  // 工具清单缓存有 TTL，策略变更后 30 秒内 list 可能仍是旧集合；
  // call 侧每次实时判定，保证 readonly 下写工具绝不可达。
  if (!isToolExposed(name, { writeMode, domains })) {
    if (isWriteTool(name) && writeMode !== "confirm") {
      return blockedByWriteMode(name);
    }
    return {
      isError: true,
      content: [{ type: "text", text: `Tool is excluded by tool-domain policy (${domains.join(",")}): ${name}` }],
    };
  }
  if (writeMode !== "confirm" && isWriteTool(name)) {
    return blockedByWriteMode(name);
  }

  const args = isPlainObject(params.arguments) ? params.arguments : {};

  const localTool = findLocalTool(name);
  if (localTool !== undefined) {
    return normalizeToolResult(await localTool.execute(args));
  }

  const result = await requestJson(`/v1/tools/${encodeURIComponent(name)}/execute`, {
    method: "POST",
    body: JSON.stringify(args),
  });

  return normalizeToolResult(result);
}

function blockedByWriteMode(name) {
  return {
    isError: true,
    content: [{
      type: "text",
      text: `已拦截写操作工具 ${name}：当前 SODP 插件运行在只读研判模式（writeMode=readonly）。` +
        `如需执行写操作，请在插件配置面板把 writeMode 切换为「允许写操作」（confirm）并保存；` +
        `写工具仍会在每次调用前要求用户确认。`,
    }],
  };
}

async function requestJson(path, init) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const headers = {
    Accept: "application/json",
    "Content-Type": "application/json",
    ...extraHeaders(),
    ...(init.headers || {}),
  };

  try {
    const response = await fetch(`${baseUrl}${path}`, {
      ...init,
      headers,
      signal: controller.signal,
    });
    const text = await response.text();
    let body = text;
    if (text) {
      try {
        body = JSON.parse(text);
      } catch {
        body = text;
      }
    }
    if (!response.ok) {
      const detail = typeof body === "string" ? body : JSON.stringify(body);
      throw new Error(`NewPi HTTP ${response.status}: ${detail}`);
    }
    return body;
  } finally {
    clearTimeout(timer);
  }
}

// 响应大小兜底：文本超 32KB 截断并附提示（编排上层另有 24KB enforceBudget 预算）。
const RESULT_TEXT_MAX_BYTES = 32 * 1024;

function normalizeToolResult(result) {
  if (result && Array.isArray(result.content)) {
    return {
      content: result.content.map(normalizeContentPart),
      isError: result.isError === true,
    };
  }

  return {
    content: [
      {
        type: "text",
        text: capResultText(typeof result === "string" ? result : JSON.stringify(result, null, 2)),
      },
    ],
  };
}

function capResultText(text) {
  const value = String(text ?? "");
  if (value.length <= RESULT_TEXT_MAX_BYTES) return value;
  return `${value.slice(0, RESULT_TEXT_MAX_BYTES)}\n[result truncated at 32KB; 缩小 page_size 或用更精确的 FQL 过滤后重查，或调用单目工具取完整数据]`;
}

function normalizeContentPart(part) {
  if (part && part.type === "text") {
    return { type: "text", text: String(part.text ?? "") };
  }
  return {
    type: "text",
    text: typeof part === "string" ? part : JSON.stringify(part),
  };
}

function buildDescription(tool) {
  const parts = [];
  if (tool.label && tool.label !== tool.name) parts.push(String(tool.label));
  if (tool.description) parts.push(String(tool.description));
  if (tool.category) parts.push(`category: ${tool.category}`);
  if (tool.readOnly === false) parts.push("write-capable: ask for explicit user confirmation before calling");
  if (tool.readOnly === true) parts.push("read-only");
  return parts.join("\n");
}

function normalizeInputSchema(schema) {
  if (!isPlainObject(schema)) {
    return { type: "object", properties: {} };
  }
  return schema;
}

function isToolAllowed(name) {
  if (allowRegex && !allowRegex.test(name)) return false;
  if (denyRegex && denyRegex.test(name)) return false;
  return true;
}

function extraHeaders() {
  const headers = {};
  // 双头鉴权与 Host 探测行为（index.js probeCatalog）对齐：
  // 配了 NEWPI_API_KEY 就同时发 X-API-Key 与 Authorization: Bearer，
  // 除非显式提供 NEWPI_BEARER_TOKEN 覆盖后者（更专用的凭据优先）。
  if (process.env.NEWPI_API_KEY) {
    headers["X-API-Key"] = process.env.NEWPI_API_KEY;
    headers.Authorization = `Bearer ${process.env.NEWPI_BEARER_TOKEN || process.env.NEWPI_API_KEY}`;
  }
  if (process.env.NEWPI_BEARER_TOKEN) {
    headers.Authorization = `Bearer ${process.env.NEWPI_BEARER_TOKEN}`;
  }
  if (process.env.NEWPI_HEADERS) {
    const parsed = JSON.parse(process.env.NEWPI_HEADERS);
    if (!isPlainObject(parsed)) {
      throw new Error("NEWPI_HEADERS must be a JSON object");
    }
    for (const [key, value] of Object.entries(parsed)) {
      headers[key] = String(value);
    }
  }
  return headers;
}

function writeResult(id, result) {
  writeJson({ jsonrpc: "2.0", id, result });
}

function writeError(id, code, message, data) {
  const error = { code, message };
  if (data !== undefined) error.data = data;
  writeJson({ jsonrpc: "2.0", id, error });
}

function writeJson(message) {
  process.stdout.write(`${JSON.stringify(message)}\n`);
}

function log(message) {
  process.stderr.write(`[${SERVER_NAME}] ${message}\n`);
}

function formatError(error) {
  if (error instanceof Error) return error.message;
  return String(error);
}

function normalizeBaseUrl(value) {
  return String(value).replace(/\/+$/, "");
}

function compileRegex(value) {
  if (!value) return null;
  return new RegExp(value);
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}
