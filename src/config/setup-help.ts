export const SETUP_GUIDE_URL = "https://github.com/apius-tech/PaloPANOS-MCP/blob/main/plugin/README.md#set-up";

export const KEEP_SECRET = "Never ask for an API key or password in the conversation, and don't run a command that contains one.";

/** Returned by every tool that needs a firewall when none is configured. */
export const NOT_CONFIGURED = `No firewall configured yet. Call get_started and lead the user through its steps, one at a time. ${KEEP_SECRET}`;

const PREPARE = [
  "Have the hostname or IP of the firewall or Panorama ready. This computer must be able to reach it, over VPN if needed.",
  "Choose the admin account. A separate read-only one is the safest start: Claude can then look but not change anything. Its role must allow the XML API (Device > Admin Roles > XML API).",
  'Create an API key: in your own terminal, with your own values, run curl "https://FIREWALL/api/?type=keygen" --data-urlencode "user=USERNAME" --data-urlencode "password=PASSWORD" and copy the text between <key> and </key>. On Windows use curl.exe. The command stays in the shell history with the password in it, so remove it there afterwards.',
  "If curl rejects the firewall's certificate, which is usual for a self-signed one: add --cacert with the firewall's CA certificate. Adding -k instead skips the check, so whoever answers at that address gets the password: only on a management network you trust.",
];

const PLUGIN = 'Claude Code: open /plugin, select "Palo PanOS MCP by Apius", configure it with the host and key, then start a new session.';
const EXTENSION = "Claude Desktop: Settings > Extensions > Palo PanOS MCP by Apius > Configure. Enter the host and key, save, and start a new conversation.";
const OTHER = "Other MCP clients: set PANOS_HOST and PANOS_API_KEY in the server's \"env\" settings and restart the client.";
const SEVERAL = `Several firewalls: list them in ~/.config/panos-mcp/firewalls.json instead, as described in ${SETUP_GUIDE_URL}`;

/** Where the settings are. PANOS_MCP_INSTALL is set by the plugin and by the desktop extension; without it, all places. */
export function whereToConfigure(): string[] {
  switch (process.env.PANOS_MCP_INSTALL) {
    case "plugin":
      return [PLUGIN, SEVERAL];
    case "extension":
      return [EXTENSION];
    default:
      return [PLUGIN, EXTENSION, OTHER, SEVERAL];
  }
}

export function setupSteps(): string[] {
  return [...PREPARE, ...whereToConfigure()];
}

/** The likely cause of a failed connection, in words a new user can act on. */
export function explainFailure(error: string): string {
  if (/no API key available/i.test(error)) return "Add the missing key as the error says, then start a new session.";
  if (/invalid cred|HTTP 40[13]|code":"?(16|22|403)\b/i.test(error)) return "The API key is wrong or no longer valid (changing the admin's password invalidates it), or the admin's role doesn't allow the XML API. First check the role (Device > Admin Roles > XML API) or use an admin that has access: a new key doesn't add permissions. If the role is right, create a new key.";
  if (/not PAN-OS/.test(error)) return "Something else answered at this address, such as a login page or a proxy. Check that it is the management address of the firewall or Panorama.";
  if (/ENOTFOUND|EAI_AGAIN/.test(error)) return "The hostname can't be found: check it for typos, and whether it resolves only over VPN.";
  if (/certificate|self.signed|CERT_/i.test(error)) return "The firewall's certificate isn't trusted by this computer. Best install the CA that signed it. Turning off the certificate check for this firewall also works, but only do that on a management network you trust.";
  if (/timed? ?out|ETIMEDOUT|ECONNREFUSED|EHOSTUNREACH|ENETUNREACH|no answer/i.test(error)) return "This computer can't reach the management interface: check the address, VPN, a proxy, and the firewall's permitted IP addresses.";
  return "Check the host, the API key and the admin's role.";
}
