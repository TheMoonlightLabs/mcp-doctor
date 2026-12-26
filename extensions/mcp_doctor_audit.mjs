import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export default function (pi) {
  pi.registerTool({
    name: "mcp_doctor_audit",
    label: "MCP Doctor Audit",
    description: "Audit an MCP config JSON file using mcp-doctor for missing binaries, hardcoded secrets, and insecure URLs.",
    parameters: {
      type: "object",
      properties: {
        config_path: { type: "string", description: "Path to MCP config JSON file" },
      },
      required: ["config_path"],
    },
    async execute(_toolCallId, params) {
      try {
        const { stdout } = await execFileAsync("python3", [
          "/workspace/mcp-doctor/mcp_doctor.py",
          "audit",
          params.config_path,
          "--json",
        ]);
        return { content: [{ type: "text", text: stdout }] };
      } catch (err) {
        const out = err.stdout || err.message || String(err);
        return { content: [{ type: "text", text: out }], isError: true };
      }
    },
  });
}
