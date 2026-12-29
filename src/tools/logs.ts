import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { executeLogQuery, formatResponse, resolveTarget, isApiError } from "../api/client.js";
import { nlogsSchema, logQuery, firewallName } from "../schemas/panos.js";

export function registerLogsTools(server: McpServer) {
  server.registerTool(
    "get_traffic_logs",
    {
      title: "Get Traffic Logs",
      description:
        "[READ-ONLY] Retrieves recent traffic logs from the firewall using the PanOS log API (type=log). Supports filtering by query and limiting result count.",
      inputSchema: z.object({
        nlogs: nlogsSchema,
        query: logQuery.describe("Filter query (e.g., '( addr.src in 10.0.0.0/8 )')"),
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ nlogs, query, firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await executeLogQuery("traffic", nlogs || 20, query, target);
      return formatResponse(result);
    },
  );

  server.registerTool(
    "get_threat_logs",
    {
      title: "Get Threat Logs",
      description:
        "[READ-ONLY] Retrieves recent threat logs from the firewall using the PanOS log API (type=log). Supports filtering by query and limiting result count.",
      inputSchema: z.object({
        nlogs: nlogsSchema,
        query: logQuery.describe("Filter query (e.g., '( severity eq critical )')"),
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ nlogs, query, firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await executeLogQuery("threat", nlogs || 20, query, target);
      return formatResponse(result);
    },
  );

  server.registerTool(
    "get_system_logs",
    {
      title: "Get System Logs",
      description:
        "[READ-ONLY] Retrieves recent system logs from the firewall using the PanOS log API (type=log). Supports filtering by query and limiting result count.",
      inputSchema: z.object({
        nlogs: nlogsSchema,
        query: logQuery.describe("Filter query (e.g., '( severity eq critical )')"),
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ nlogs, query, firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await executeLogQuery("system", nlogs || 20, query, target);
      return formatResponse(result);
    },
  );

  server.registerTool(
    "get_config_logs",
    {
      title: "Get Config Logs",
      description:
        "[READ-ONLY] Retrieves recent configuration change logs from the firewall using the PanOS log API (type=log). Supports filtering by query and limiting result count.",
      inputSchema: z.object({
        nlogs: nlogsSchema,
        query: logQuery.describe("Filter query"),
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ nlogs, query, firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await executeLogQuery("config", nlogs || 20, query, target);
      return formatResponse(result);
    },
  );

  server.registerTool(
    "get_url_filter_logs",
    {
      title: "Get URL Filter Logs",
      description:
        "[READ-ONLY] Retrieves recent URL filtering logs from the firewall using the PanOS log API (type=log&log-type=url). Shows URLs visited and actions taken (allow/block/continue/override) by URL filtering policy.",
      inputSchema: z.object({
        nlogs: nlogsSchema,
        query: logQuery.describe("Filter query (e.g., '( action eq block )' or '( category eq malware )')"),
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ nlogs, query, firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await executeLogQuery("url", nlogs || 20, query, target);
      return formatResponse(result);
    },
  );
}
