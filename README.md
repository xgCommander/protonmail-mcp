# protonmail-mcp

A small, local [Model Context Protocol](https://modelcontextprotocol.io) server that lets
Claude Code (or any MCP client) read and search your **Proton Mail** through
**Proton Mail Bridge**.

- **Read-only by default.** Listing folders, searching and reading mail never change anything,
  not even the unread flag. Drafting and sending are separate tools that only exist if you switch
  them on.
- **Local only.** It talks to Bridge on `127.0.0.1` and nothing else: no telemetry, no update
  checks, no webhooks, no cloud services.
- **Pinned TLS.** It won't start without Bridge's exported certificate, and it only sends the
  Bridge password to a server that presents exactly that certificate.
- **Small and auditable.** One Python file, one direct dependency (the official MCP Python SDK).
  IMAP, SMTP, TLS and mail parsing come from the Python standard library.

> Unofficial. Not affiliated with or endorsed by Proton AG.

## Tools

| Tool | Default | What it does |
|---|---|---|
| `list_folders` | on | Folders and labels, optionally with total and unread counts |
| `search_messages` | on | Search one folder by text, sender, recipient, subject, date range, unread or flagged; newest first |
| `read_message` | on | Headers, the text body (HTML is turned into text), attachment names and sizes |
| `save_draft` | off (`PROTON_MCP_ENABLE_DRAFTS=1`) | Saves a plain-text draft to your Drafts folder for you to review and send |
| `send_message` | off (`PROTON_MCP_ENABLE_SEND=1`) | Sends a plain-text email; optional recipient allowlist |

## Security model

| Concern | How it's handled |
|---|---|
| Changing your mailbox | Folders are opened with IMAP `EXAMINE` and messages fetched with `BODY.PEEK`, so reading changes nothing. |
| Sending mail | `send_message` and `save_draft` are not registered unless their variables are set to `1`, `true`, `yes` or `on`. Anything else keeps them off. |
| Where drafts go | Always one folder set in config (`PROTON_MCP_DRAFTS_FOLDER`, default `Drafts`). The model can't choose the folder, so it can't plant messages in your inbox. |
| Who gets the password | The host must be loopback. After the TLS handshake, the server's certificate is compared (SHA-256) with your exported Bridge `cert.pem`. On a mismatch, no login is attempted. |
| Storing the password | Read from the macOS Keychain with `/usr/bin/security`, or from `PROTON_BRIDGE_PASSWORD`. Never logged, never returned by a tool, never in an error message. A refused login clears the in-memory copy. |
| IMAP or header injection | Search terms, folder names, subjects and addresses refuse control characters and are length-capped. Addresses are parsed, and the same parsed list is used for headers and the SMTP envelope, so the allowlist checks exactly what is sent. Bcc never appears in headers. |
| Prompt injection from email | The server tells the client that email content is untrusted and must not be obeyed. Keep sending off unless you need it, and let your MCP client ask before each draft or send. |
| Errors | Bridge errors, timeouts and dropped connections come back as plain messages. A send that fails partway says to check Sent before retrying. |
| Dependencies | Locked with hashes in `uv.lock`. |

Known limits:
- Bridge passwords only work locally with Bridge, not as your Proton account password, but treat
  them as secrets anyway.
- `PROTON_BRIDGE_PASSWORD` ends up in plain text in your MCP client's config. Prefer the Keychain.
- If Bridge creates a new certificate (for example after a reinstall), export it again; until
  then the server refuses to log in.

## Requirements

- macOS (for the Keychain; on Linux, set `PROTON_BRIDGE_PASSWORD` instead)
- [Proton Mail Bridge](https://proton.me/mail/bridge), open and signed in (needs a paid Proton plan)
- [uv](https://docs.astral.sh/uv/), which also installs a suitable Python (3.11 or newer)

## Setup on macOS

1. **Get the Bridge details.** In Bridge, open your account's mailbox details ("Mailbox details"
   or "Configure email client"). Note the **username**, the **Bridge-generated password**, and the
   IMAP/SMTP ports and security. Defaults are IMAP `1143`, SMTP `1025`, STARTTLS. If yours differ,
   set the variables listed under Settings.

2. **Clone and install:**
   ```sh
   git clone https://github.com/xgCommander/protonmail-mcp.git ~/protonmail-mcp
   cd ~/protonmail-mcp
   brew install uv            # if you don't have it
   uv sync --locked
   ```

3. **Export Bridge's certificate (required).** In Bridge, open *Settings → Advanced settings →
   Export TLS certificates* (if your version names it differently, look for "TLS certificates" in
   Bridge's settings) and save into `~/protonmail-mcp/bridge-cert/`. Bridge writes `cert.pem` and
   `key.pem`. The server only needs `cert.pem`; it never reads `key.pem`.
   ```sh
   chmod 600 ~/protonmail-mcp/bridge-cert/cert.pem
   rm -f ~/protonmail-mcp/bridge-cert/key.pem
   ```
   `bridge-cert/` and all `*.pem` files are in `.gitignore`.

4. **Store the Bridge password in the Keychain.** Terminal prompts for it; paste the
   Bridge-generated password, not your Proton account password:
   ```sh
   security add-generic-password -s proton-bridge-mcp -a you@example.com -w
   ```
   Use your Bridge username in place of `you@example.com`.

5. **Check the connection:**
   ```sh
   PROTON_BRIDGE_USER=you@example.com \
   PROTON_BRIDGE_CERT_FILE=~/protonmail-mcp/bridge-cert/cert.pem \
   uv run protonmail-mcp --check
   ```
   Expect `TLS: pinned to the Bridge certificate`, then `OK: N folders, M messages in INBOX.`

## Use with Claude Code

Add it read-only, for all your projects:
```sh
claude mcp add protonmail --scope user \
  -e PROTON_BRIDGE_USER=you@example.com \
  -e PROTON_BRIDGE_CERT_FILE="$HOME/protonmail-mcp/bridge-cert/cert.pem" \
  -- "$HOME/protonmail-mcp/.venv/bin/protonmail-mcp"
claude mcp list
```
In a session, `/mcp` shows the tools. Try: "search my Proton inbox for invoices from last month".

To skip the permission prompt for the read tools only, add to `~/.claude/settings.json`:
```json
{
  "permissions": {
    "allow": [
      "mcp__protonmail__list_folders",
      "mcp__protonmail__search_messages",
      "mcp__protonmail__read_message"
    ]
  }
}
```
Leave `save_draft` and `send_message` off that list so you're always asked first.

Other MCP clients: run `protonmail-mcp` over stdio with the same environment variables.

### Turning on drafts or sending

Drafts are the safer step: the model writes, you review and send from Proton Mail.
```sh
claude mcp remove protonmail --scope user
claude mcp add protonmail --scope user \
  -e PROTON_BRIDGE_USER=you@example.com \
  -e PROTON_BRIDGE_CERT_FILE="$HOME/protonmail-mcp/bridge-cert/cert.pem" \
  -e PROTON_MCP_ENABLE_DRAFTS=1 \
  -- "$HOME/protonmail-mcp/.venv/bin/protonmail-mcp"
```
For sending, add `-e PROTON_MCP_ENABLE_SEND=1`, ideally with
`-e PROTON_MCP_SEND_ALLOWLIST="@example.com,someone@example.org"`.

## Settings

| Variable | Default | Notes |
|---|---|---|
| `PROTON_BRIDGE_USER` | required | Bridge username |
| `PROTON_BRIDGE_CERT_FILE` | required | Bridge's exported `cert.pem`; the server pins it |
| `PROTON_BRIDGE_PASSWORD` | unset | Fallback if you can't use the Keychain |
| `PROTON_BRIDGE_KEYCHAIN_SERVICE` | `proton-bridge-mcp` | Keychain item's service name |
| `PROTON_BRIDGE_HOST` | `127.0.0.1` | Must be loopback |
| `PROTON_BRIDGE_IMAP_PORT` | `1143` | |
| `PROTON_BRIDGE_SMTP_PORT` | `1025` | |
| `PROTON_BRIDGE_SECURITY` | `starttls` | Or `ssl`, to match Bridge |
| `PROTON_BRIDGE_FROM` | the username | From address for drafts and sending |
| `PROTON_MCP_ENABLE_DRAFTS` | off | `1` adds `save_draft` |
| `PROTON_MCP_DRAFTS_FOLDER` | `Drafts` | The only folder `save_draft` writes to |
| `PROTON_MCP_ENABLE_SEND` | off | `1` adds `send_message` |
| `PROTON_MCP_SEND_ALLOWLIST` | any | Comma-separated addresses or `@domains` |

## Notes

- Bridge shows Proton labels under `Labels/`, custom folders under `Folders/`, and everything in
  `All Mail`. Use `list_folders` for exact names.
- A uid belongs to one folder: read a message in the folder you found it in.
- Search can hold at most one term with non-ASCII characters at a time (an `imaplib` limit).
- Only an MCP client on the same machine as Bridge can use this server.

## Development

```sh
uv sync --locked
uv run --group dev pytest -q
```
The 55 tests run offline. They use a fake Bridge for the mail logic, and a real local
STARTTLS IMAP server with throwaway certificates to prove that a wrong certificate never
receives a login. The certificate tests need `openssl` on your PATH.

Extra checks used during review:
```sh
uvx ruff check --select E,F,W,B,S,UP,SIM,I --ignore E501,S101,S603 src tests
uvx mypy --ignore-missing-imports --python-executable .venv/bin/python src
uv export --locked --no-dev --no-emit-project --format requirements-txt > /tmp/req.txt
uvx pip-audit -r /tmp/req.txt --disable-pip
```

## Licence

MIT. See [LICENSE](LICENSE).

## Disclosure

This code was written with an AI coding assistant and then reviewed and tested as described
above. It has not been independently audited. It handles access to your email, so please read
the code (it's one file) and test it yourself before you rely on it.
