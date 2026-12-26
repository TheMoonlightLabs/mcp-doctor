import json
import sys
import unittest
from pathlib import Path

from mcp_doctor import audit_config_data, handle_mcp_request, probe_stdio_server


class TestMcpDoctor(unittest.TestCase):
    def test_audit_clean_config(self):
        cfg = {
            "mcpServers": {
                "python-echo": {
                    "command": sys.executable,
                    "args": ["-c", "print('ok')"],
                    "env": {"API_KEY": "${API_KEY}"},
                }
            }
        }
        res = audit_config_data(cfg)
        self.assertTrue(res["ok"])
        self.assertEqual(res["errors"], 0)
        self.assertEqual(res["warnings"], 0)

    def test_audit_detects_missing_command_and_secret(self):
        cfg = {
            "mcpServers": {
                "bad": {
                    "command": "definitely_missing_binary_xyz_123",
                    "args": ["--token", "ghp_" + "1" * 30],
                    "env": {"OPENAI_API_KEY": "sk-" + "1" * 25},
                }
            }
        }
        res = audit_config_data(cfg)
        self.assertFalse(res["ok"])
        codes = {f["code"] for f in res["findings"]}
        self.assertIn("COMMAND_NOT_FOUND", codes)
        self.assertIn("HARDCODED_SECRET_IN_ARG", codes)
        self.assertIn("HARDCODED_SECRET_IN_ENV", codes)

    def test_mcp_jsonrpc_initialize_and_tools_list(self):
        init = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "mcp-doctor")
        tools = handle_mcp_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        names = [t["name"] for t in tools["result"]["tools"]]
        self.assertIn("audit_mcp_config", names)
        self.assertIn("probe_mcp_server", names)

    def test_self_probe_live_mcp_server(self):
        script = str(Path(__file__).parent / "mcp_doctor.py")
        res = probe_stdio_server([sys.executable, script, "--mcp"], timeout_s=5.0)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["tool_count"], 2)
        self.assertIn("audit_mcp_config", res["tools"])


if __name__ == "__main__":
    unittest.main()
