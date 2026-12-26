#!/usr/bin/env python3
"""mcp-doctor: Zero-dependency CLI & MCP stdio server for auditing MCP configs and probing live MCP servers."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

VERSION = "0.1.0"

SECRET_PATTERNS = [
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{20,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("bearer_jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
]

SENSITIVE_ENV_NAMES = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASS|AUTH|CREDENTIAL)", re.IGNORECASE)


@dataclass
class Finding:
    severity: str  # "error" | "warning" | "info"
    server: str
    code: str
    message: str


def _scan_secrets(text: str) -> list[str]:
    hits: list[str] = []
    for name, pat in SECRET_PATTERNS:
        if pat.search(text):
            hits.append(name)
    return hits


def audit_config_data(data: dict[str, Any]) -> dict[str, Any]:
    findings: list[Finding] = []
    servers = data.get("mcpServers")
    if servers is None:
        servers = data.get("servers")
    if not isinstance(servers, dict):
        findings.append(Finding("error", "<root>", "MISSING_SERVERS", "No 'mcpServers' or 'servers' object found."))
        return _summarize_findings(0, findings)

    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            findings.append(Finding("error", name, "INVALID_SERVER_CONFIG", "Server entry must be an object."))
            continue

        cmd = cfg.get("command")
        url = cfg.get("url")
        args = cfg.get("args", [])
        env = cfg.get("env", {})

        if not cmd and not url:
            findings.append(Finding("error", name, "MISSING_TRANSPORT", "Server must define either 'command' (stdio) or 'url' (HTTP/SSE)."))
            continue

        if cmd:
            if not isinstance(cmd, str) or not cmd.strip():
                findings.append(Finding("error", name, "INVALID_COMMAND", "'command' must be a non-empty string."))
            else:
                resolved = shutil.which(cmd) if not os.path.isabs(cmd) else (cmd if os.path.exists(cmd) else None)
                if not resolved:
                    findings.append(Finding("error", name, "COMMAND_NOT_FOUND", f"Executable '{cmd}' not found in PATH or filesystem."))
                if not os.path.isabs(cmd) and ("/" in cmd or "\\" in cmd):
                    findings.append(Finding("warning", name, "RELATIVE_COMMAND_PATH", f"Relative path '{cmd}' may break across working directories."))

        if args is not None and not isinstance(args, list):
            findings.append(Finding("error", name, "INVALID_ARGS", "'args' must be a list of strings."))
        elif isinstance(args, list):
            for idx, arg in enumerate(args):
                if not isinstance(arg, str):
                    findings.append(Finding("error", name, "INVALID_ARG_TYPE", f"args[{idx}] must be a string."))
                    continue
                for sec in _scan_secrets(arg):
                    findings.append(Finding("error", name, "HARDCODED_SECRET_IN_ARG", f"Possible {sec} hardcoded in args[{idx}]."))

        if env is not None and not isinstance(env, dict):
            findings.append(Finding("error", name, "INVALID_ENV", "'env' must be an object."))
        elif isinstance(env, dict):
            for k, v in env.items():
                if not isinstance(v, str):
                    findings.append(Finding("warning", name, "NON_STRING_ENV", f"env['{k}'] should be a string."))
                    continue
                secrets = _scan_secrets(v)
                if secrets:
                    findings.append(Finding("error", name, "HARDCODED_SECRET_IN_ENV", f"Possible {', '.join(secrets)} hardcoded in env['{k}']."))
                elif SENSITIVE_ENV_NAMES.search(k) and v and not v.startswith("${") and not v.startswith("$"):
                    findings.append(Finding("warning", name, "LITERAL_SENSITIVE_ENV", f"Sensitive env '{k}' has a literal value; consider '${{{k}}}' env-var interpolation."))

        if url:
            if not isinstance(url, str) or not (url.startswith("https://") or url.startswith("http://")):
                findings.append(Finding("error", name, "INVALID_URL", f"Invalid MCP URL '{url}'."))
            elif url.startswith("http://") and not ("localhost" in url or "127.0.0.1" in url):
                findings.append(Finding("warning", name, "INSECURE_HTTP_URL", f"Non-localhost HTTP URL '{url}' lacks TLS."))

    return _summarize_findings(len(servers), findings)


def _summarize_findings(server_count: int, findings: list[Finding]) -> dict[str, Any]:
    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")
    return {
        "ok": errors == 0,
        "server_count": server_count,
        "errors": errors,
        "warnings": warnings,
        "findings": [asdict(f) for f in findings],
    }


def probe_stdio_server(command: list[str], timeout_s: float = 5.0) -> dict[str, Any]:
    """Spawn an MCP stdio server, send initialize + tools/list, and return capabilities/tools."""
    if not command:
        return {"ok": False, "error": "Empty command"}

    init_req = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "mcp-doctor", "version": VERSION},
        },
    }
    initialized_notif = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    tools_req = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}

    payload = (
        json.dumps(init_req) + "\n" +
        json.dumps(initialized_notif) + "\n" +
        json.dumps(tools_req) + "\n"
    )

    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            command,
            input=payload,
            text=True,
            capture_output=True,
            timeout=timeout_s,
        )
    except FileNotFoundError:
        return {"ok": False, "error": f"Command not found: {command[0]}"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"Timed out after {timeout_s}s"}

    elapsed_ms = round((time.monotonic() - t0) * 1000, 2)
    responses: dict[int, Any] = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
            if isinstance(msg, dict) and "id" in msg:
                responses[msg["id"]] = msg
        except json.JSONDecodeError:
            continue

    init_resp = responses.get(1, {})
    tools_resp = responses.get(2, {})
    if "result" not in init_resp:
        return {
            "ok": False,
            "elapsed_ms": elapsed_ms,
            "error": "No valid initialize result received",
            "stderr": proc.stderr[:500],
        }

    tools = tools_resp.get("result", {}).get("tools", [])
    return {
        "ok": True,
        "elapsed_ms": elapsed_ms,
        "serverInfo": init_resp["result"].get("serverInfo"),
        "protocolVersion": init_resp["result"].get("protocolVersion"),
        "tool_count": len(tools),
        "tools": [t.get("name") for t in tools if isinstance(t, dict)],
    }


# --- Built-in MCP Stdio Server (JSON-RPC 2.0) ---

MCP_TOOLS = [
    {
        "name": "audit_mcp_config",
        "description": "Audit an MCP JSON config file or inline JSON object for missing commands, hardcoded secrets, and transport issues.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to MCP config JSON file"},
                "config": {"type": "object", "description": "Inline MCP config JSON object"},
            },
        },
    },
    {
        "name": "probe_mcp_server",
        "description": "Probe a local MCP stdio server command with initialize + tools/list.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "array", "items": {"type": "string"}},
                "timeout_s": {"type": "number", "default": 5.0},
            },
            "required": ["command"],
        },
    },
]


def handle_mcp_request(msg: dict[str, Any]) -> dict[str, Any] | None:
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if req_id is None:
        return None  # Notification

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mcp-doctor", "version": VERSION},
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "audit_mcp_config":
            if "path" in args and args["path"]:
                data = json.loads(Path(args["path"]).read_text(encoding="utf-8"))
            elif "config" in args and isinstance(args["config"], dict):
                data = args["config"]
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Provide 'path' or 'config'."},
                }
            res = audit_config_data(data)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]},
            }

        if name == "probe_mcp_server":
            cmd = args.get("command", [])
            timeout_s = float(args.get("timeout_s", 5.0))
            res = probe_stdio_server(cmd, timeout_s=timeout_s)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]},
            }

        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def run_mcp_stdio() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_mcp_request(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-doctor", description="Zero-dependency MCP config auditor & live stdio server.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    parser.add_argument("--mcp", action="store_true", help="Run as an MCP stdio JSON-RPC 2.0 server")

    sub = parser.add_subparsers(dest="subcommand")

    p_audit = sub.add_parser("audit", help="Audit an MCP config JSON file")
    p_audit.add_argument("config_path", help="Path to MCP config JSON")
    p_audit.add_argument("--json", action="store_true", help="Output JSON")
    p_audit.add_argument("--strict", action="store_true", help="Exit non-zero on warnings too")

    p_probe = sub.add_parser("probe", help="Probe a live MCP stdio server")
    p_probe.add_argument("--timeout", type=float, default=5.0, help="Timeout in seconds")
    p_probe.add_argument("--json", action="store_true", help="Output JSON")
    p_probe.add_argument("command", nargs=argparse.REMAINDER, help="Command to run (e.g. -- python3 server.py)")

    args = parser.parse_args(argv)

    if args.mcp:
        return run_mcp_stdio()

    if args.subcommand == "audit":
        path = Path(args.config_path)
        if not path.exists():
            print(f"Error: file not found: {path}", file=sys.stderr)
            return 2
        data = json.loads(path.read_text(encoding="utf-8"))
        res = audit_config_data(data)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"mcp-doctor audit: {res['server_count']} servers | {res['errors']} errors | {res['warnings']} warnings")
            for f in res["findings"]:
                print(f"  [{f['severity'].upper()}] {f['server']} ({f['code']}): {f['message']}")
        if res["errors"] > 0 or (args.strict and res["warnings"] > 0):
            return 1
        return 0

    if args.subcommand == "probe":
        cmd = [c for c in args.command if c != "--"]
        res = probe_stdio_server(cmd, timeout_s=args.timeout)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            if res.get("ok"):
                print(f"OK ({res['elapsed_ms']}ms) | server={res.get('serverInfo')} | tools={res.get('tools')}")
            else:
                print(f"FAIL: {res.get('error')}", file=sys.stderr)
        return 0 if res.get("ok") else 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
