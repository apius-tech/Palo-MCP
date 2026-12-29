import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { executeOpCommand, getConfig, formatResponse, resolveTarget, isApiError } from "../api/client.js";
import { firewallName } from "../schemas/panos.js";

export function registerThreatTools(server: McpServer) {
  server.registerTool(
    "get_wildfire_status",
    {
      title: "Get Wildfire Status",
      description: "[READ-ONLY] Retrieves WildFire cloud connection status and statistics. Executes: show wildfire status.",
      inputSchema: z.object({
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await executeOpCommand("<show><wildfire><status></status></wildfire></show>", target);
      return formatResponse(result);
    },
  );

  server.registerTool(
    "get_antivirus_version",
    {
      title: "Get Antivirus Version",
      description:
        "[READ-ONLY] Retrieves current antivirus, threat, and WildFire signature versions and release dates. Executes: show system info (extracts signature fields).",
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
          "av-version": system["av-version"],
          "av-release-date": system["av-release-date"],
          "threat-version": system["threat-version"],
          "threat-release-date": system["threat-release-date"],
          "wildfire-version": system["wildfire-version"],
          "wildfire-release-date": system["wildfire-release-date"],
        };
      }
      return formatResponse(result);
    },
  );

  server.registerTool(
    "get_content_versions",
    {
      title: "Get Content Versions",
      description: "[READ-ONLY] Retrieves available content update versions (antivirus, applications, threats). Executes: request content upgrade info.",
      inputSchema: z.object({
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await executeOpCommand("<request><content><upgrade><info></info></upgrade></content></request>", target);
      return formatResponse(result);
    },
  );

  server.registerTool(
    "get_url_categories",
    {
      title: "Get URL Categories",
      description: "[READ-ONLY] Retrieves predefined URL filtering categories. Reads config at: /config/predefined/pan-url-categories.",
      inputSchema: z.object({
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await getConfig("/config/predefined/pan-url-categories", target);
      return formatResponse(result);
    },
  );
}
