import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { executeOpCommand, getConfig, formatResponse, resolveTarget, isApiError } from "../api/client.js";
import { configXpath, xmlCommand, firewallName } from "../schemas/panos.js";

export function registerUtilityTools(server: McpServer) {
  server.registerTool(
    "run_op_command",
    {
      title: "Run Op Command",
      description:
        "[ADVANCED] Executes an arbitrary PanOS operational XML command. The command will be sent directly to the firewall API. Use with caution — the command could be read-only or state-modifying depending on its content.",
      inputSchema: z.object({
        command: xmlCommand.describe("XML operational command to execute (e.g., '<show><system><info></info></system></show>')"),
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
    },
    async ({ command, firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await executeOpCommand(command, target);
      return formatResponse(result);
    },
  );

  server.registerTool(
    "get_config_xpath",
    {
      title: "Get Config XPath",
      description:
        "[READ-ONLY] Retrieves configuration at a specific XPath location. This is a flexible read tool for querying any part of the PanOS configuration tree.",
      inputSchema: z.object({
        xpath: configXpath.describe("XPath to the configuration element (e.g., '/config/devices/entry[@name=\"localhost.localdomain\"]/network')"),
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    },
    async ({ xpath, firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await getConfig(xpath, target);
      return formatResponse(result);
    },
  );
}
