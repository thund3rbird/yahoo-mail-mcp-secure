# yahoo-mail-mcp-secure

A local-first, MIT-licensed Yahoo Mail connector for GitHub Copilot and other
MCP clients. It preserves the upstream UID-based mail tools and adds working
attachments, editable drafts, and SMTP sending. Mail modification and sending
are disabled by default. The original project is
[`jtokib/yahoo-mail-mcp-server`](https://github.com/jtokib/yahoo-mail-mcp-server);
the original copyright and MIT license are retained.

## Quick start

Requires Node.js 22 or newer and **either** a Yahoo Mail app password **or**
Yahoo OAuth2 (`XOAUTH2`) for accounts where Yahoo hides or disables app
passwords. This project does not require a paid connector subscription.

```bash
npm ci
cp .env.example .env
```

Never use your regular Yahoo password, put credentials in chat, or commit `.env`.

### Option A: Yahoo App Password

Set `YAHOO_EMAIL` and `YAHOO_APP_PASSWORD` in `.env`. Create the app password at
[Yahoo Account Security](https://login.yahoo.com/account/security) under
**External connections > Create app password**.

### Option B: Yahoo OAuth2 (XOAUTH2) — if App Passwords are not available on your account

Yahoo hides **Create app password** on many accounts, for VPN or unrecognized
sessions, or when Account Key is active
([Yahoo Help](https://help.yahoo.com/kb/account/setting-up-yahoo-account-sln15241.html)).
OAuth2 is the alternative.

Note: self-service apps on `developer.yahoo.com` need
[Yahoo Sender Hub](https://senders.yahooinc.com/developer/documentation/)
approval for the `mail-r`/`mail-w` scopes. Alternatively use an approved OAuth2
mail client ID configured for PKCE. No client ID is bundled; supply your own.

```env
YAHOO_EMAIL=you@yahoo.com
YAHOO_OAUTH_CLIENT_ID=
# YAHOO_OAUTH_CLIENT_SECRET=
YAHOO_OAUTH_REDIRECT_URI=https://127.0.0.1
YAHOO_OAUTH_SCOPE=mail-w
```

Leave `YAHOO_APP_PASSWORD` empty (it takes precedence if set), then:

1. Run `npm run auth`.
2. Open the printed PKCE URL and click **Agree**.
3. Copy the full `https://127.0.0.1/?code=...&state=...` URL from the browser
   address bar (*Unable to connect* on `127.0.0.1` is expected) and paste it
   into the prompt. `YAHOO_OAUTH_REFRESH_TOKEN` is saved privately to `.env`
   (never printed). Use `YAHOO_OAUTH_REDIRECT_URI=oob` to paste a raw code.

Access tokens are refreshed in memory.
Start locally:

```bash
npm start
```

### GitHub Copilot

In VS Code, run **MCP: Add Server > Command (stdio)** and enter `node`, then
provide these arguments (replace the paths with absolute paths):

```text
--env-file=/absolute/path/to/yahoo-mail-mcp-secure/.env
/absolute/path/to/yahoo-mail-mcp-secure/server.js
```

Alternatively, in the Copilot CLI (`server.js` loads `.env` from its own package directory, so no secrets go in the MCP config):

```bash
copilot mcp add --timeout 60000 yahoo-mail -- node /absolute/path/to/yahoo-mail-mcp-secure/server.js
```

The MCP process is launched by your client. The Yahoo connection is made only
when you invoke a mail tool; listing tools does not require credentials.
Messages are returned to the AI client you choose. Do not grant write tools
unless you want the client to modify your mailbox.

## Tools and permissions

| Tool | Default | Purpose |
| --- | --- | --- |
| `list_emails` | Enabled | List headers, UIDs, sizes, flags and attachment presence; newest first |
| `read_email` | Enabled | Read one UID or a batch; missing UIDs and parse errors are reported separately |
| `search_emails` | Enabled | Search subject/sender, date range and unread status; offset is applied after sorting |
| `list_folders` | Enabled | List mailbox names, flags and special-use folders |
| `get_attachments` | Enabled | List metadata; optionally return base64 for files up to 1 MiB |
| `save_attachments` | If `YAHOO_ATTACHMENT_DIR` is set | Save selected files locally without overwriting existing files |
| `mark_as_read`, `mark_as_unread` | `YAHOO_ENABLE_WRITES=true` | Change read/unread flags |
| `flag_emails`, `unflag_emails` | `YAHOO_ENABLE_WRITES=true` | Change importance flags |
| `delete_emails` | `YAHOO_ENABLE_WRITES=true` | Move to Trash; does not permanently delete |
| `archive_emails`, `move_emails` | `YAHOO_ENABLE_WRITES=true` | Move messages to existing folders |
| `create_draft` | `YAHOO_ENABLE_WRITES=true` | Save an editable Yahoo Draft, even if incomplete; Bcc is retained |
| `send_email` | `YAHOO_ENABLE_SEND=true` | Send via Yahoo SMTP; confirm explicitly before invoking |

`search_emails` supports `offset` and `count` (1–50). `dateFrom` and `dateTo`
are inclusive UTC calendar dates. Yahoo may also match body text when a
subject/sender query is provided. `read_email` awaits MIME parsing and
preserves raw bytes for non-UTF-8 messages. `get_attachments` returns stable
IDs that can be passed to `save_attachments`.

For drafts and sending, `to`, `cc` and `bcc` accept strings or arrays. `subject`
and `body` are strings. `attachments` accepts file paths inside the explicitly
configured `YAHOO_ATTACHMENT_DIR`; it never accepts arbitrary paths from email
or elsewhere on disk. The attachment directory is created with private
permissions if needed. Each attachment and the combined total for an outgoing
message are limited to 25 MiB; mail reads are limited to 50 MiB. Sending
reports accepted, rejected and pending recipients.

Email subjects, senders, filenames and bodies are explicitly marked as
**untrusted data**. This is not a guarantee that an AI will ignore malicious
instructions; keep write and send tools disabled unless needed, and confirm
each send yourself.

## Optional remote SSE mode

.env is read only from this package directory, never the working directory. YAHOO_IMAP_HOST/YAHOO_SMTP_HOST overrides must be official *.mail.yahoo.com hosts.

Remote mode is off by default. It is not needed for local GitHub Copilot.
It refuses to start without strong OAuth credentials and an HTTPS public
origin (HTTP is only allowed on loopback).

```env
TRANSPORT_MODE=sse
HOST=127.0.0.1
PORT=3000
PUBLIC_URL=https://your-host.example
OAUTH_CLIENT_ID=
OAUTH_CLIENT_SECRET=
OAUTH_REDIRECT_URIS=https://your-client.example/callback
```

Fill in a unique client ID and a secret generated with `openssl rand -hex 32` (placeholder values and secrets under 32 characters are rejected). Set `OAUTH_REDIRECT_URIS` to your client callback; a loopback `http://127.0.0.1/...`, `[::1]` or `localhost` URL also accepts any port (RFC 8252). `OAUTH_ALLOWED_ORIGINS` lists browser origins for CORS; redirect URIs are not added automatically. A non-loopback `HOST` requires an HTTPS `PUBLIC_URL`. For a cloud container set
`HOST=0.0.0.0` and configure HTTPS at your reverse proxy or hosting provider.
Only exact, configured redirect URLs are accepted. Authorization-code flow
requires S256 PKCE and owner approval: the browser prompts for `owner` and
`OAUTH_CLIENT_SECRET` (or the separate `OAUTH_CONSENT_SECRET`), then displays a
confirmation form. The owner username can be changed with `OAUTH_CONSENT_USER`.
Trusted integrations can use the `client_credentials` grant with the static
client ID and secret. Tokens and codes expire and are stored only in process
memory; restarting the server invalidates them. The service is single-instance.

The Streamable HTTP endpoint is `/mcp` (POST, GET, DELETE). The legacy endpoints are `GET /mcp/sse` and `POST /mcp/message?sessionId=...`.
Each SSE session has its own MCP server and is bound to its bearer token; a
missing or unknown session never falls back to another connection. The
`/health` endpoint does not expose credentials. The current MCP SDK is pinned
and the lockfile includes patched transitive dependencies.

## Development

```bash
npm ci
npm test
npm run check
npm audit
```

Tests use fake IMAP/SMTP and local HTTP; they do not connect to Yahoo. No live
Yahoo account was used for this implementation.

See [SECURITY-REVIEW.md](SECURITY-REVIEW.md) for the historical upstream
findings and their fixes. The project is derived from the upstream MIT-licensed
source; see [LICENSE](LICENSE).
