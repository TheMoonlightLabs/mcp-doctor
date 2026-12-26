const SECRET_PATTERNS = [
  ["openai_key", /\bsk-[A-Za-z0-9]{20,}\b/],
  ["anthropic_key", /\bsk-ant-[A-Za-z0-9\-_]{20,}\b/],
  ["github_token", /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/],
  ["aws_access_key", /\bAKIA[0-9A-Z]{16}\b/],
  ["slack_token", /\bxox[baprs]-[A-Za-z0-9\-]{10,}\b/],
  ["bearer_jwt", /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/],
];

const SENSITIVE_ENV = /(KEY|TOKEN|SECRET|PASSWORD|PASS|AUTH|CREDENTIAL)/i;

function scanSecrets(text) {
  const hits = [];
  for (const [name, re] of SECRET_PATTERNS) {
    if (re.test(text)) hits.push(name);
  }
  return hits;
}

function auditConfig(data) {
  const findings = [];
  const servers = data?.mcpServers ?? data?.servers;
  if (!servers || typeof servers !== "object" || Array.isArray(servers)) {
    findings.push({ severity: "error", server: "<root>", code: "MISSING_SERVERS", message: "No 'mcpServers' or 'servers' object found." });
    return { ok: false, server_count: 0, errors: 1, warnings: 0, findings };
  }

  for (const [name, cfg] of Object.entries(servers)) {
    if (!cfg || typeof cfg !== "object") {
      findings.push({ severity: "error", server: name, code: "INVALID_SERVER_CONFIG", message: "Server entry must be an object." });
      continue;
    }
    const { command, url, args = [], env = {} } = cfg;
    if (!command && !url) {
      findings.push({ severity: "error", server: name, code: "MISSING_TRANSPORT", message: "Server must define 'command' or 'url'." });
      continue;
    }
    if (Array.isArray(args)) {
      args.forEach((arg, idx) => {
        if (typeof arg === "string") {
          for (const sec of scanSecrets(arg)) {
            findings.push({ severity: "error", server: name, code: "HARDCODED_SECRET_IN_ARG", message: `Possible ${sec} hardcoded in args[${idx}].` });
          }
        }
      });
    }
    if (env && typeof env === "object") {
      for (const [k, v] of Object.entries(env)) {
        if (typeof v !== "string") continue;
        const hits = scanSecrets(v);
        if (hits.length) {
          findings.push({ severity: "error", server: name, code: "HARDCODED_SECRET_IN_ENV", message: `Possible ${hits.join(", ")} hardcoded in env['${k}'].` });
        } else if (SENSITIVE_ENV.test(k) && v && !v.startsWith("$")) {
          findings.push({ severity: "warning", server: name, code: "LITERAL_SENSITIVE_ENV", message: `Sensitive env '${k}' has a literal value; consider '\${${k}}'.` });
        }
      }
    }
    if (url) {
      if (typeof url !== "string" || (!url.startsWith("https://") && !url.startsWith("http://"))) {
        findings.push({ severity: "error", server: name, code: "INVALID_URL", message: `Invalid MCP URL '${url}'.` });
      } else if (url.startswith("http://") && !url.includes("localhost") && !url.includes("127.0.0.1")) {
        findings.push({ severity: "warning", server: name, code: "INSECURE_HTTP_URL", message: `Non-localhost HTTP URL '${url}' lacks TLS.` });
      }
    }
  }

  const errors = findings.filter((f) => f.severity === "error").length;
  const warnings = findings.filter((f) => f.severity === "warning").length;
  return { ok: errors === 0, server_count: Object.keys(servers).length, errors, warnings, findings };
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const cors = { "Access-Control-Allow-Origin": "*", "Content-Type": "application/json" };

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: { ...cors, "Access-Control-Allow-Methods": "GET, POST, OPTIONS", "Access-Control-Allow-Headers": "Content-Type" } });
    }
    if (request.method === "GET" && url.pathname === "/health") {
      return new Response(JSON.stringify({ status: "ok", service: "mcp-doctor-api", version: "0.2.0" }), { headers: cors });
    }
    if (request.method === "GET" && url.pathname === "/openapi.json") {
      return new Response(JSON.stringify({
        openapi: "3.1.0",
        info: { title: "mcp-doctor-api", version: "0.2.0", description: "Zero-dependency MCP Config Auditor API" },
        paths: {
          "/health": { get: { summary: "Health check", responses: { "200": { description: "OK" } } } },
          "/audit": { post: { summary: "Audit an MCP config JSON object", responses: { "200": { description: "Audit report" }, "400": { description: "Invalid JSON" } } } }
        }
      }), { headers: cors });
    }
    if (request.method === "POST" && url.pathname === "/audit") {
      try {
        const body = await request.json();
        return new Response(JSON.stringify(auditConfig(body)), { headers: cors });
      } catch {
        return new Response(JSON.stringify({ ok: false, error: "Invalid JSON body" }), { status: 400, headers: cors });
      }
    }
    return new Response(JSON.stringify({ service: "mcp-doctor-api", endpoints: ["GET /health", "GET /openapi.json", "POST /audit"] }), { headers: cors });
  },
};
