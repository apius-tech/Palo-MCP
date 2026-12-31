import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { getConfigError, getFirewallEntries, isMultiFirewall, resolveFirewall } from "../config/firewalls.js";
import { NOT_CONFIGURED } from "../config/setup-help.js";

export function registerFirewallTools(server: McpServer) {
  server.registerTool(
    "list_firewalls",
    {
      title: "List Firewalls",
      description:
        "[READ-ONLY] Lists all configured firewall targets. Shows names and hosts (never API keys). Indicates whether the 'firewall' parameter is required for other tools.",
      inputSchema: z.object({}),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async () => {
      const entries = getFirewallEntries();
      const multi = isMultiFirewall();

      let mode: string;
      if (entries.length === 0) {
        mode = "environment";
      } else if (entries.length === 1) {
        mode = "single";
      } else {
        mode = "multi";
      }

      const firewalls = entries.map((e) => ({ name: e.name, host: e.host }));

      const data: { mode: string; firewall_param_required: boolean; firewalls: typeof firewalls; setup?: string } = {
        mode,
        firewall_param_required: multi,
        firewalls,
      };

      if (entries.length === 0) {
        const env = getConfigError() ? null : resolveFirewall();
        if (env) data.firewalls = [{ name: env.name, host: env.host }];
        else data.setup = getConfigError() ?? NOT_CONFIGURED;
      }

      return {
        content: [{ type: "text" as const, text: JSON.stringify(data, null, 2) }],
      };
    },
  );
}
