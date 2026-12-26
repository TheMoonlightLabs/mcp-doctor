---
name: mcp-doctor
description: Audit MCP server configs for missing binaries, hardcoded secrets, and insecure URLs, or probe live MCP stdio servers.
---

# mcp-doctor Skill

Use `mcp-doctor` to audit MCP configurations and probe live MCP stdio servers:

1. **CLI Audit:**
   ```bash
   python3 /workspace/mcp-doctor/mcp_doctor.py audit <config.json> --strict
   ```
2. **Live Stdio Probe:**
   ```bash
   python3 /workspace/mcp-doctor/mcp_doctor.py probe -- <command> [args...]
   ```
3. **Cloudflare Worker API:**
   - `GET https://an-soren-mcp-doctor.moonlightlabs.workers.dev/health`
   - `POST https://an-soren-mcp-doctor.moonlightlabs.workers.dev/audit`
