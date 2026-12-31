# Palo PanOS MCP by Apius

Inspect and manage Palo Alto Networks PA-Series firewalls and Panorama from a conversation with Claude. The plugin runs the open-source [PanOS MCP server](https://github.com/apius-tech/PaloPANOS-MCP) locally and gives Claude 118 tools across security and NAT policy, address and service objects, routing, User-ID, IPSec and GlobalProtect VPN, logs, WildFire, certificates and decryption, licenses, and Panorama device groups and templates. It also ships two skills: one leads you through the setup, the other makes Claude stage changes, show you the diff, and commit only after you confirm.

> **Warning:** this plugin gives Claude direct access to your firewall configuration through the PAN-OS XML API. Models make mistakes. Review every proposed change before it is committed, use an API key for a read-only admin role where you can, and don't point it at production firewalls without understanding the consequences.

## Which one do I need?

| You use | Install |
|---|---|
| **Claude Code**, in the terminal or an IDE | This plugin |
| **The Claude app** on your computer (chat and Cowork) | The desktop extension instead: download [`panos-mcp.mcpb`](https://github.com/apius-tech/PaloPANOS-MCP/releases/latest/download/panos-mcp.mcpb), double-click it, fill in the form. The app doesn't ask for a plugin's settings, so the plugin alone can't connect there |
| **claude.ai in a browser, or mobile** | Set up the desktop extension on a computer first. A plugin added here brings only its skills: its server can't run in a browser or on a phone |

The plugin's server is a local process, so you need [**Node.js**](https://nodejs.org) **22.19 or later**. The desktop extension doesn't need it: the Claude app brings its own. On Team and Enterprise plans an admin can restrict which extensions may be installed.

## Install

If you don't install it from Anthropic's plugin directory, use this repository's marketplace:

```bash
claude plugin marketplace add apius-tech/PaloPANOS-MCP
claude plugin install apius-palo-panos@apius-palo-panos
```

Then run `/plugin configure apius-palo-panos@apius-palo-panos` in Claude Code.

Then ask Claude: ***"Help me get started with Palo PanOS"***. It checks the setup, leads you through whatever is missing, and suggests first questions.

## Set up

### Get an API key

Use a separate admin for this, with a read-only role if you only want to inspect. The role must allow the XML API (**Device > Admin Roles > XML API**). In your own terminal, with your own values:

```bash
curl "https://FIREWALL/api/?type=keygen" --data-urlencode "user=USERNAME" --data-urlencode "password=PASSWORD"
```

The key is the text between `<key>` and `</key>`. If curl rejects the certificate, which is usual for a self-signed one, add `--cacert` with the firewall's CA certificate. `-k` skips the check instead, so whoever answers at that address gets the password: use it only on a management network you trust. The command stays in your shell history with the password in it, so remove it there afterwards. Changing that admin's password invalidates the key. More in the [PAN-OS documentation](https://docs.paloaltonetworks.com/ngfw/api/api-authentication-and-security/generate-api-key).

### Single firewall (Claude Code)

Enable the plugin and fill in:

- **Firewall host**: hostname or IP of the firewall or Panorama, for example `fw.example.com`
- **API key**: the key from the previous step. Claude Code keeps it in your system's secure credential store.
- **Verify TLS certificate** (optional): turn it on if the firewall has a certificate your system trusts. It's off by default because most firewalls use a self-signed one.
- **Proxy URL** (optional): only if the firewall is reachable through a proxy, for example `socks5h://user:password@proxy.example.com:1080`. It's kept in the secure credential store too.

### Several firewalls

Leave the host and API key empty and create `~/.config/panos-mcp/firewalls.json`:

```json
{
  "firewalls": [
    { "name": "hq-fw", "host": "fw-hq.example.com", "api_key": "<api-key-for-hq-fw>", "verify_ssl": true },
    { "name": "panorama", "host": "panorama.example.com", "api_key": "<api-key-for-panorama>" }
  ]
}
```

Restrict it with `chmod 600 ~/.config/panos-mcp/firewalls.json`, because the plugin's server can't reach the OS keychain and reads keys from this file in plaintext. For the same reason, keys that the standalone `panos-keygen` tool moved into your keychain aren't visible to the plugin: add `api_key` back to those entries. With more than one entry, every tool takes a `firewall` parameter. Ask Claude to run `list_firewalls` to see the configured targets. Set `PANOS_FIREWALLS_CONFIG` to use a different path.

If you set a host and API key in the plugin settings, they're used only when `firewalls.json` doesn't exist or has no usable key.

## Use it

Start with "Help me get started with Palo PanOS" to check the connection. Then ask in plain language, for example:

- "Show me the security rules that allow traffic from untrust to the DMZ"
- "Which GlobalProtect users are connected right now?"
- "Find threat log entries from the last hour with critical severity"
- "Create an address object lab-net for 10.0.1.0/24 and add it to the lab-hosts group"
- "Disable the temp-vendor-access rule"

Changes are staged in the candidate configuration and only reach the running firewall when Claude calls `commit` (or, on Panorama, `panorama_commit` then `panorama_push_to_devices`). Every tool carries a label in its description: `[READ-ONLY]`, `[MODIFIES CONFIG]`, or `[ADVANCED]` for arbitrary operational commands.

## What the plugin runs and sends

- **Runs**: `node server/index.mjs`, the [PanOS MCP server](https://github.com/apius-tech/PaloPANOS-MCP) built from this repository's `main` branch as readable, unminified JavaScript. `server/node_modules/` holds only the files of its npm dependencies that the server loads, with their licenses. They are unchanged except for two files of the MCP SDK, which say so in their first line: one has its comments removed, the other picks a smaller schema validator. It doesn't download or install anything.
- **Sends**: HTTPS requests to the PAN-OS XML API of the firewall hosts you configure, carrying your API key and the queries and changes Claude makes. They go through the proxy from the **Proxy URL** setting, or, without one, through the proxy in your `HTTPS_PROXY`, `HTTP_PROXY`, or `ALL_PROXY`. A user name and password in those environment variables are ignored and never sent: a proxy that needs a login goes in the setting.
- **Reads**: the plugin settings above and `~/.config/panos-mcp/firewalls.json` (or the path in `PANOS_FIREWALLS_CONFIG`).
- **Writes**: nothing.

## Privacy

- **Data collection**: none. The plugin and its authors collect no data. There is no telemetry or analytics.
- **Use and storage**: firewall responses exist only in memory to answer the current request and are passed to Claude in your conversation. API keys are stored locally, in Claude Code's secure credential store or in your `firewalls.json`.
- **Third-party sharing**: none. Requests go directly from your machine to your own firewall, or through a proxy you configured.
- **Retention**: the plugin retains nothing. Conversation data is handled by Claude under your Anthropic account's terms.
- **Contact**: [open a GitHub issue](https://github.com/apius-tech/PaloPANOS-MCP/issues) for privacy questions. Maintained by Apius Technologies SA.

Full policy: <https://github.com/apius-tech/PaloPANOS-MCP#privacy>. Security reports: <https://github.com/apius-tech/PaloPANOS-MCP#security>.

## License

MIT. See [LICENSE](LICENSE). Palo Alto Networks, PAN-OS, and Panorama are trademarks of Palo Alto Networks, Inc. This plugin is not affiliated with or endorsed by Palo Alto Networks.
