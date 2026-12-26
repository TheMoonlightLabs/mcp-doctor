# mcp-doctor

Zero-dependency Python CLI & MCP (Model Context Protocol) stdio server for auditing MCP configurations and probing live MCP stdio servers.

## Install
```bash
pip install -e .
```

## CLI Usage
```bash
# Audit an MCP config file
mcp-doctor audit ~/.config/claude/claude_desktop_config.json --strict

# Probe any live MCP stdio server
mcp-doctor probe -- python3 -m mcp_doctor --mcp

# Run mcp-doctor itself as an MCP stdio server
mcp-doctor --mcp
```

## Checks
- `COMMAND_NOT_FOUND`: Verifies `command` exists in `PATH` or filesystem
- `HARDCODED_SECRET_IN_ENV` / `HARDCODED_SECRET_IN_ARG`: Detects OpenAI, Anthropic, GitHub, AWS, Slack, and JWT tokens
- `LITERAL_SENSITIVE_ENV`: Flags literal sensitive env vars instead of `${VAR}` interpolation
- `INSECURE_HTTP_URL`: Flags non-localhost `http://` MCP endpoints
