import { describe, it } from "node:test";
import assert from "node:assert/strict";
import worker from "../worker/index.js";

describe("mcp-doctor x402 Worker", () => {
  it("serves /.well-known/x402 discovery manifest", async () => {
    const res = await worker.fetch(new Request("https://mcp-doctor.example/.well-known/x402"));
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.x402Version, 2);
    assert.equal(data.routes[0].path, "/api/batch-audit");
  });

  it("gates POST /api/batch-audit with HTTP 402 + PAYMENT-REQUIRED", async () => {
    const res = await worker.fetch(
      new Request("https://mcp-doctor.example/api/batch-audit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ configs: [{ mcpServers: { demo: { command: "node" } } }] }),
      })
    );
    assert.equal(res.status, 402);
    assert.ok(res.headers.get("PAYMENT-REQUIRED"));
  });
});
