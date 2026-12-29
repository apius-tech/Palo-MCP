import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { executeOpCommand, formatResponse, resolveTarget, isApiError } from "../api/client.js";
import { firewallName } from "../schemas/panos.js";

export function registerLicensesTools(server: McpServer) {
  server.registerTool(
    "get_licenses",
    {
      title: "Get Licenses",
      description: "[READ-ONLY] Retrieves license status and expiration dates for all features. Executes: request license info.",
      inputSchema: z.object({
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await executeOpCommand("<request><license><info></info></license></request>", target);
      return formatResponse(result);
    },
  );

  server.registerTool(
    "get_license_usage",
    {
      title: "Get License Usage",
      description:
        "[READ-ONLY] Retrieves license usage information including VM model, serial, capacity tier, and mode. Executes: show system info (extracts license fields).",
      inputSchema: z.object({
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await executeOpCommand("<show><system><info></info></system></show>", target);
      if (result.success && result.data?.system) {
        const system = result.data.system;
        result.data = {
          model: system["model"],
          serial: system["serial"],
          "vm-license": system["vm-license"],
          "vm-mode": system["vm-mode"],
          "vm-cpuid": system["vm-cpuid"],
          "vm-uuid": system["vm-uuid"],
          "vm-capacity-tier": system["vm-capacity-tier"],
        };
      }
      return formatResponse(result);
    },
  );
}
