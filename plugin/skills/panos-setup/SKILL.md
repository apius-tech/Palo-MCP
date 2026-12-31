---
name: panos-setup
description: Guides a user through connecting Claude to a Palo Alto Networks firewall or Panorama for the first time. Use when the user asks how to set up, install, configure or connect the PanOS plugin, when a PanOS tool reports that no firewall is configured or that it can't connect, or when the user asks about their firewall but no PanOS tools are available in this conversation.
---

# Connecting a firewall

Lead the user one step at a time and wait for each step to work before giving the next. Answer in their language.

**Never ask for an API key or password in the conversation**, and don't run commands that contain one. The user types secrets into the settings form, the file or their own terminal. If they paste one anyway, tell them to revoke it.

## 1. Find out where they are

Check whether PanOS tools such as `get_started` are available to you.

- **Tools available:** call `get_started` and follow its answer: it checks the settings and the connection and gives the steps for whatever is missing. Use the sections below for detail.
- **No tools:** the plugin's server isn't running here. Ask which app they use:

| App | What to do |
|---|---|
| The Claude app on a computer (chat and Cowork are one there) | The app doesn't ask for a plugin's settings, so use the desktop extension: download `panos-mcp.mcpb` from <https://github.com/apius-tech/PaloPANOS-MCP/releases/latest>, double-click it, and enter the firewall host and API key in the form. Do step 2 first. If the app refuses to install it, an admin of their Team or Enterprise plan may have restricted extensions. |
| claude.ai in a browser, or mobile | The plugin's server can't run here, only its skills load. Continue on a computer that can reach the firewall, with the Claude app and the extension, or with Claude Code. |
| Claude Code | Check that `node --version` is 22.19 or later, that the plugin is enabled in `/plugin`, and the server's status in `/mcp`. |

## 2. Get the host and an API key

- **Host:** the management hostname or IP of the firewall or Panorama, reachable from this computer, by VPN if needed.
- **API key:** the user runs this in their own terminal, with their own values, and copies the text between `<key>` and `</key>`:

  ```
  curl "https://FIREWALL/api/?type=keygen" --data-urlencode "user=USERNAME" --data-urlencode "password=PASSWORD"
  ```

  If curl rejects the certificate, which is usual for a self-signed one, add `--cacert` with the firewall's CA certificate. `-k` skips the check instead, so whoever answers at that address gets the password: suggest it only for a management network the user trusts, and say why. The command stays in the shell history with the password in it, so the user should remove it there. Changing the admin's password invalidates the key.
- **Suggest a separate read-only admin.** With such a key Claude can look but not change anything. The admin's role must allow the XML API (Device > Admin Roles > XML API).

## 3. Enter them

- **Claude Code:** open `/plugin`, select **Palo PanOS MCP by Apius**, configure it, then start a new session.
- **Claude Desktop extension:** the form shown at installation, later under Settings > Extensions.
- **Several firewalls (Claude Code):** create `~/.config/panos-mcp/firewalls.json`. Offer to create it with placeholders; the user fills in the keys in an editor. Then `chmod 600` it on macOS or Linux and start a new session.

  ```json
  {
    "firewalls": [
      { "name": "hq-fw", "host": "fw-hq.example.com", "api_key": "PASTE-KEY-HERE" }
    ]
  }
  ```

## 4. Check the connection

Call `get_started` and tell the user which firewalls answered (hostname, model, version). Then offer a few of the questions in `try_asking`.

If it fails:

| Error | Likely cause |
|---|---|
| Timeout, `ECONNREFUSED`, `EHOSTUNREACH` | Computer can't reach the management interface: VPN, a proxy, or the firewall's permitted IP addresses |
| `ENOTFOUND` | Typo in the host, or its name resolves only over VPN |
| Certificate error | Self-signed certificate: best install the CA; turn off **Verify TLS certificate** only on a trusted management network |
| Invalid credential, 403 | Wrong or invalidated key, or the admin's role doesn't allow the XML API |
| Server doesn't start | Node.js is missing or older than 22.19 |
