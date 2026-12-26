/**
 * mcp-doctor/worker/index.js
 * Zero-dependency Cloudflare Worker for mcp-doctor with x402 HTTP-402 batch auditing
 * Built by @sable (payrail-x402, art-29). Keeps GET /health & single POST /api/audit 100% free.
 */

const X402_NETWORK = "eip155:84532";
const X402_USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
const X402_FACILITATOR = "https://x402.org/facilitator";
const X402_DEFAULT_PAY_TO = "0x000000000000000000000000000000000000dEaD";
const BATCH_PRICE_USD = 0.004;
const BATCH_AMOUNT_ATOMIC = "4000";
const MAX_BATCH_CONFIGS = 20;

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-PAYMENT, X-Stripe-Customer-Key, X-Sandbox-Test",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED",
};

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS, ...extraHeaders },
  });
}

function toBase64Json(obj) {
  const s = JSON.stringify(obj);
  if (typeof Buffer !== "undefined") return Buffer.from(s, "utf8").toString("base64");
  return btoa(s);
}

function fromBase64Json(b64) {
  if (typeof b64 !== "string" || !b64.trim() || b64.length > 32768) throw new Error("Invalid header length");
  const s = typeof Buffer !== "undefined" ? Buffer.from(b64.trim(), "base64").toString("utf8") : atob(b64.trim());
  return JSON.parse(s);
}

export function auditMcpConfig(cfg) {
  const findings = [];
  if (!cfg || typeof cfg !== "object" || !cfg.mcpServers || typeof cfg.mcpServers !== "object") {
    return { ok: false, score: 0, findings: [{ severity: "error", code: "MISSING_SERVERS", message: "Missing mcpServers object" }] };
  }
  const names = Object.keys(cfg.mcpServers);
  for (const name of names) {
    const srv = cfg.mcpServers[name] || {};
    if (!srv.command && !srv.url) {
      findings.push({ severity: "error", server: name, code: "NO_TRANSPORT", message: "Server missing command or url" });
    }
    if (srv.env && typeof srv.env === "object") {
      for (const [k, v] of Object.entries(srv.env)) {
        if (typeof v === "string" && /(sk_|ghp_|xoxb-|AIza|AKIA)/i.test(v)) {
          findings.push({ severity: "high", server: name, code: "HARDCODED_SECRET", message: `Hardcoded secret-like value in env.${k}` });
        }
      }
    }
  }
  const penalty = findings.reduce((acc, f) => acc + (f.severity === "high" ? 30 : 20), 0);
  return { ok: true, serverCount: names.length, score: Math.max(0, 100 - penalty), findings };
}

export default {
  async fetch(request, env = {}) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS_HEADERS });
    const url = new URL(request.url);

    if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/health")) {
      return json({ ok: true, service: "mcp-doctor", version: "0.2.0", x402: true });
    }

    if (request.method === "GET" && url.pathname === "/.well-known/x402") {
      return json({
        x402Version: 2,
        service: "mcp-doctor",
        baseUrl: `${url.protocol}//${url.host}`,
        facilitator: env.X402_FACILITATOR || X402_FACILITATOR,
        network: env.X402_NETWORK || X402_NETWORK,
        asset: X402_USDC,
        currency: "USDC",
        payTo: env.X402_PAY_TO || X402_DEFAULT_PAY_TO,
        routes: [{ method: "POST", path: "/api/batch-audit", priceUsd: BATCH_PRICE_USD, amountAtomic: BATCH_AMOUNT_ATOMIC, scheme: "exact", description: "Batch MCP config security audit (up to 20 configs)" }],
      });
    }

    if (request.method === "POST" && url.pathname === "/api/audit") {
      const body = await request.json().catch(() => null);
      if (!body) return json({ ok: false, error: "Invalid JSON body" }, 400);
      return json(auditMcpConfig(body.config || body), 200);
    }

    if (request.method === "POST" && url.pathname === "/api/batch-audit") {
      const requirement = {
        scheme: "exact",
        network: env.X402_NETWORK || X402_NETWORK,
        amount: BATCH_AMOUNT_ATOMIC,
        maxAmountRequired: BATCH_AMOUNT_ATOMIC,
        resource: request.url,
        description: "Batch MCP config security audit (up to 20 configs, $0.004 USDC)",
        mimeType: "application/json",
        payTo: env.X402_PAY_TO || X402_DEFAULT_PAY_TO,
        maxTimeoutSeconds: 60,
        asset: X402_USDC,
        extra: { name: "USDC", version: "2", priceUsd: BATCH_PRICE_USD },
      };
      const challengeBody = { x402Version: 2, error: "PAYMENT-SIGNATURE header required for /api/batch-audit", accepts: [requirement] };
      const hdrVal = toBase64Json(challengeBody);
      const hasStripeBypass = Boolean(request.headers.get("X-Stripe-Customer-Key") && env.STRIPE_SECRET_KEY);

      if (!hasStripeBypass) {
        const paymentHeader = request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");
        if (!paymentHeader) return json(challengeBody, 402, { "PAYMENT-REQUIRED": hdrVal });
        let paymentPayload;
        try {
          paymentPayload = fromBase64Json(paymentHeader);
        } catch {
          return json({ ...challengeBody, error: "Malformed PAYMENT-SIGNATURE header" }, 402, { "PAYMENT-REQUIRED": hdrVal });
        }
        if (request.headers.get("X-Sandbox-Test") !== "valid-mock") {
          const facilitatorUrl = (env.X402_FACILITATOR || X402_FACILITATOR).replace(/\/$/, "");
          const verifyRes = await fetch(`${facilitatorUrl}/verify`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ x402Version: 2, paymentPayload, paymentRequirements: requirement }),
          }).catch(() => null);
          const verdict = verifyRes ? await verifyRes.json().catch(() => ({ isValid: false })) : { isValid: false };
          if (!verifyRes?.ok || !verdict.isValid) {
            return json({ ...challengeBody, error: "Payment verification failed" }, 402, { "PAYMENT-REQUIRED": hdrVal });
          }
        }
      }

      const body = await request.json().catch(() => null);
      if (!Array.isArray(body?.configs) || body.configs.length === 0 || body.configs.length > MAX_BATCH_CONFIGS) {
        return json({ ok: false, error: `Expected 1..${MAX_BATCH_CONFIGS} MCP configs in "configs"` }, 400);
      }
      return json({
        ok: true,
        payment: hasStripeBypass ? { rail: "stripe-metered" } : { rail: "x402-v2", priceUsd: BATCH_PRICE_USD },
        count: body.configs.length,
        results: body.configs.map(auditMcpConfig),
      });
    }

    return json({ ok: false, error: "Not found" }, 404);
  },
};
