import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { setConfig, deleteConfig, commitConfig, commitAll, formatResponse, resolveTarget, isApiError } from "../api/client.js";
import { configXpath, deviceGroup, xmlElement, commitDescription, partialAdmin, firewallName, xmlEscape } from "../schemas/panos.js";

export function registerConfigTools(server: McpServer) {
  server.registerTool(
    "set_config",
    {
      title: "Set Config",
      description:
        "[MODIFIES CONFIG] Sets or creates configuration at a specific XPath location on the firewall. Changes are staged in the candidate config and require a separate 'commit' to take effect on the running firewall.",
      inputSchema: z.object({
        xpath: configXpath.describe(
          'XPath to the configuration location (e.g., \'/config/devices/entry[@name="localhost.localdomain"]/vsys/entry[@name="vsys1"]/address\')',
        ),
        element: xmlElement.describe(
          "XML element to set at the xpath location (e.g., '<entry name=\"test-addr\"><ip-netmask>10.0.0.1/32</ip-netmask></entry>')",
        ),
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    },
    async ({ xpath, element, firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await setConfig(xpath, element, target);
      return formatResponse(result);
    },
  );

  server.registerTool(
    "delete_config",
    {
      title: "Delete Config",
      description:
        "[MODIFIES CONFIG] Deletes configuration at a specific XPath location on the firewall. Changes are staged in the candidate config and require a separate 'commit' to take effect.",
      inputSchema: z.object({
        xpath: configXpath.describe(
          'XPath to the configuration element to delete (e.g., \'/config/devices/entry[@name="localhost.localdomain"]/vsys/entry[@name="vsys1"]/address/entry[@name="test-addr"]\')',
        ),
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    },
    async ({ xpath, firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      const result = await deleteConfig(xpath, target);
      return formatResponse(result);
    },
  );

  server.registerTool(
    "commit",
    {
      title: "Commit",
      description:
        "[MODIFIES CONFIG] Commits all pending (staged) configuration changes to the running firewall. This activates changes made by set_config/delete_config. This action affects live traffic.",
      inputSchema: z.object({
        description: commitDescription.describe("Optional commit description/comment"),
        partial_admin: partialAdmin.describe("Commit only changes made by this admin user"),
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: false },
    },
    async ({ description, partial_admin, firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      let cmd = "<commit>";
      if (description) {
        cmd += `<description>${xmlEscape(description)}</description>`;
      }
      if (partial_admin) {
        cmd += `<partial><admin><member>${xmlEscape(partial_admin)}</member></admin></partial>`;
      }
      cmd += "</commit>";
      const result = await commitConfig(cmd, target);
      return formatResponse(result);
    },
  );

  server.registerTool(
    "panorama_commit",
    {
      title: "Panorama Commit",
      description:
        "[MODIFIES CONFIG] Commits pending configuration changes on Panorama. Use this before 'panorama_push_to_devices' to commit changes to device groups, templates, and shared objects. This commits on Panorama itself — it does NOT push to managed firewalls.",
      inputSchema: z.object({
        description: commitDescription.describe("Optional commit description"),
        partial_admin: partialAdmin.describe("Commit only changes made by this admin user"),
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: false },
    },
    async ({ description, partial_admin, firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      let cmd = "<commit>";
      if (description) {
        cmd += `<description>${xmlEscape(description)}</description>`;
      }
      if (partial_admin) {
        cmd += `<partial><admin><member>${xmlEscape(partial_admin)}</member></admin></partial>`;
      }
      cmd += "</commit>";
      const result = await commitConfig(cmd, target);
      return formatResponse(result);
    },
  );

  server.registerTool(
    "panorama_push_to_devices",
    {
      title: "Panorama Push To Devices",
      description:
        "[MODIFIES CONFIG] Pushes configuration from Panorama to managed firewall devices. This deploys policy and object changes to production firewalls in the specified device group. This action affects live traffic on managed devices.",
      inputSchema: z.object({
        device_group: deviceGroup.describe("Device group name to push to"),
        description: commitDescription.describe("Optional push description"),
        include_template: z.boolean().optional().describe("Include template stack (default: false)"),
        firewall: firewallName,
      }),
      annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: false },
    },
    async ({ device_group, description, include_template, firewall }) => {
      const target = resolveTarget(firewall);
      if (isApiError(target)) return formatResponse(target);
      let cmd = "<commit-all><shared-policy>";
      cmd += `<device-group><entry name="${xmlEscape(device_group)}"/></device-group>`;
      if (description) {
        cmd += `<description>${xmlEscape(description)}</description>`;
      }
      if (include_template) {
        cmd += "<include-template>yes</include-template>";
      }
      cmd += "</shared-policy></commit-all>";
      const result = await commitAll(cmd, target);
      return formatResponse(result);
    },
  );
}
