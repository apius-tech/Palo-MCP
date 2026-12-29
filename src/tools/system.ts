import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { executeOpCommand, formatResponse, resolveTarget, isApiError } from "../api/client.js";
import { firewallName } from "../schemas/panos.js";

export function registerSystemTools(server: McpServer) {
  server.registerTool(
    "get_firewall_info",
    {
      title: "Get Firewall Info",
      description: "[READ-ONLY] Retrieves system information (hostname, model, serial, software version) from the PanOS firewall. Executes: show system info.",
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
        result.data = result.data.system;
      }
      return formatResponse(result);
    },
  );

  server.registerTool(
    "get_ha_status",
    {
      title: "Get HA Status",
      description: "[READ-ONLY] Retrieves high-availability (HA) state and peer information from the firewall. Executes: show high-availability state.",
      inputSchema: z.object({
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await executeOpCommand("<show><high-availability><state></state></high-availability></show>", target);
      return formatResponse(result);
    },
  );

  server.registerTool(
    "get_active_sessions",
    {
      title: "Get Active Sessions",
      description: "[READ-ONLY] Retrieves active session count and summary from the firewall. Executes: show session info.",
      inputSchema: z.object({
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await executeOpCommand("<show><session><info></info></session></show>", target);
      return formatResponse(result);
    },
  );

  server.registerTool(
    "get_system_resources",
    {
      title: "Get System Resources",
      description: "[READ-ONLY] Retrieves system resource utilization including CPU, memory, and disk usage. Executes: show system resources.",
      inputSchema: z.object({
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await executeOpCommand("<show><system><resources></resources></system></show>", target);
      return formatResponse(result);
    },
  );
}
