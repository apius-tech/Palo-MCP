import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { getConfig, formatResponse, resolveTarget, isApiError } from "../api/client.js";
import { firewallName } from "../schemas/panos.js";

export function registerAdminTools(server: McpServer) {
  server.registerTool(
    "get_admins",
    {
      title: "Get Admins",
      description: "[READ-ONLY] Retrieves all administrator accounts configured on the firewall. Reads config at: /config/mgt-config/users.",
      inputSchema: z.object({
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await getConfig("/config/mgt-config/users", target);
      return formatResponse(result);
    },
  );

  server.registerTool(
    "get_admin_roles",
    {
      title: "Get Admin Roles",
      description: "[READ-ONLY] Retrieves administrator role definitions and their permissions. Reads config at: /config/.../vsys/entry/admin-role.",
      inputSchema: z.object({
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await getConfig("/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/admin-role", target);
      return formatResponse(result);
    },
  );

  server.registerTool(
    "get_auth_profiles",
    {
      title: "Get Auth Profiles",
      description:
        "[READ-ONLY] Retrieves authentication profiles including RADIUS, LDAP, and TACACS+ configurations. Reads config at: /config/shared/authentication-profile.",
      inputSchema: z.object({
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await getConfig("/config/shared/authentication-profile", target);
      return formatResponse(result);
    },
  );
}
