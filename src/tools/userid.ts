import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { executeOpCommand, getConfig, formatResponse, resolveTarget, isApiError } from "../api/client.js";
import { firewallName } from "../schemas/panos.js";

export function registerUserIdTools(server: McpServer) {
  server.registerTool(
    "get_userid_mappings",
    {
      title: "Get User-ID Mappings",
      description:
        "[READ-ONLY] Retrieves IP-to-user mappings from User-ID, showing which users are mapped to which IP addresses. Executes: show user ip-user-mapping all.",
      inputSchema: z.object({
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await executeOpCommand("<show><user><ip-user-mapping><all></all></ip-user-mapping></user></show>", target);
      return formatResponse(result);
    },
  );

  server.registerTool(
    "get_userid_groups",
    {
      title: "Get User-ID Groups",
      description: "[READ-ONLY] Retrieves user groups known to the firewall via User-ID. Executes: show user group list.",
      inputSchema: z.object({
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await executeOpCommand("<show><user><group><list></list></group></user></show>", target);
      return formatResponse(result);
    },
  );

  server.registerTool(
    "get_userid_config",
    {
      title: "Get User-ID Config",
      description:
        "[READ-ONLY] Retrieves User-ID configuration settings including agent configuration and group mapping. Reads config at: /config/.../vsys/entry/user-id-agent.",
      inputSchema: z.object({
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/user-id-agent", target);
      return formatResponse(result);
    },
  );
}
