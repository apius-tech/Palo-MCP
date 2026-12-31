export const SETUP_GUIDE_URL = "https://github.com/apius-tech/PaloPANOS-MCP/blob/main/plugin/README.md#set-up";

/** Returned by tools instead of a bare error, so the model can walk a new user through the setup. */
export const NOT_CONFIGURED = `No firewall configured yet. Walk the user through connecting one, a step at a time. Never ask them to paste an API key or password into the conversation.

1. They need the hostname or IP of the firewall or Panorama, and a PAN-OS API key, best for a read-only admin. How to create the key: ${SETUP_GUIDE_URL}
2. They enter both where they installed this server:
   - Claude Code plugin: open /plugin, select "Palo PanOS MCP by Apius" and configure it.
   - Claude Desktop extension (.mcpb): Settings > Extensions > the PanOS extension > Configure.
   - Cowork, or several firewalls: ~/.config/panos-mcp/firewalls.json, described in the guide above.
   - Other MCP clients: PANOS_HOST and PANOS_API_KEY in the server's "env" settings.
3. They restart the app or start a new session. Then call get_firewall_info to check the connection.`;
