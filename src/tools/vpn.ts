import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { executeOpCommand, getConfig, formatResponse, resolveTarget, isApiError } from "../api/client.js";
import { firewallName } from "../schemas/panos.js";

export function registerVpnTools(server: McpServer) {
  server.registerTool(
    "get_ipsec_tunnels",
    {
      title: "Get IPSec Tunnels",
      description: "[READ-ONLY] Retrieves IPSec VPN tunnel status and security associations. Executes: show vpn ipsec-sa.",
      inputSchema: z.object({
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await executeOpCommand("<show><vpn><ipsec-sa></ipsec-sa></vpn></show>", target);
      return formatResponse(result);
    },
  );

  server.registerTool(
    "get_globalprotect_users",
    {
      title: "Get GlobalProtect Users",
      description: "[READ-ONLY] Retrieves currently connected GlobalProtect VPN users. Executes: show global-protect-gateway current-user.",
      inputSchema: z.object({
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await executeOpCommand("<show><global-protect-gateway><current-user></current-user></global-protect-gateway></show>", target);
      return formatResponse(result);
    },
  );

  server.registerTool(
    "get_globalprotect_config",
    {
      title: "Get GlobalProtect Config",
      description: "[READ-ONLY] Retrieves GlobalProtect gateway and portal configuration. Reads config at: /config/.../vsys/entry/global-protect.",
      inputSchema: z.object({
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/global-protect", target);
      return formatResponse(result);
    },
  );
}
