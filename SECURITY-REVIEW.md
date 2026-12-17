# Yahoo Mail MCP Server security review

Review date: 2026-12-17

Reviewed upstream: `jtokib/yahoo-mail-mcp-server`, branch `main`, commit
[`40a021dfbd7c231492b48f4a67975745d1f33bdf`](https://github.com/jtokib/yahoo-mail-mcp-server/commit/40a021dfbd7c231492b48f4a67975745d1f33bdf).
The project identifies itself as version `3.0.0`.

This is the historical review of upstream. The separate `yahoo-mail-mcp-secure`
implementation addresses findings 1-4 and mitigates finding 5 as described
below. It is not a statement that this repository still contains the upstream
vulnerabilities.

This was a static review of public source and dependency metadata. The project
was not installed or run, no Yahoo account was connected, and no deployed
instance was tested. The dependency review was not an exhaustive transitive
advisory audit.

## Findings

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | HIGH | `server.js` | 1301-1347 | Remote mode allows unauthenticated access when OAuth credentials are missing | 10/10 |
| 2 | HIGH | `server.js` | 1595-1647 | Concurrent remote clients can receive another client's mail results | 9/10 |
| 3 | MEDIUM | `server.js` | 38-44, 1531-1557 | OAuth bearer tokens never expire despite advertising a one-hour lifetime | 10/10 |
| 4 | MEDIUM | `server.js` | 1418-1457, 1498-1529 | OAuth redirect validation can send codes to attacker-controlled URLs | 9/10 |
| 5 | MEDIUM | `server.js` | 956-974, 1001-1019 | Email bodies are passed to the AI client without an untrusted-data boundary | 8/10 |

### 1. Remote mode fails open when OAuth is absent (HIGH)

[Authentication middleware](https://github.com/jtokib/yahoo-mail-mcp-server/blob/40a021dfbd7c231492b48f4a67975745d1f33bdf/server.js#L1301-L1347)
calls `next()` when either OAuth client credential is missing. The supplied
[Render configuration](https://github.com/jtokib/yahoo-mail-mcp-server/blob/40a021dfbd7c231492b48f4a67975745d1f33bdf/render.yaml#L16-L30)
selects SSE but does not define either credential. Anyone who can reach a
deployment in that state can invoke the mail tools, including reading and
modifying mail. The public placeholder values in `.env.example` also satisfy
the configuration check if not replaced. The
[README](https://github.com/jtokib/yahoo-mail-mcp-server/blob/40a021dfbd7c231492b48f4a67975745d1f33bdf/README.md#L291-L307)
instructs users to add credentials manually. **Not reachable in local stdio
mode.**

Suggested fix: fail closed in SSE mode, reject missing or placeholder OAuth
credentials, and require a strong configuration before starting.

### 2. Concurrent SSE clients can receive another client's mail results (HIGH)

Every [SSE connection](https://github.com/jtokib/yahoo-mail-mcp-server/blob/40a021dfbd7c231492b48f4a67975745d1f33bdf/server.js#L1595-L1647)
connects the same global MCP `Server` to a new transport. The
[locked MCP SDK version](https://github.com/jtokib/yahoo-mail-mcp-server/blob/40a021dfbd7c231492b48f4a67975745d1f33bdf/package-lock.json#L27-L30)
is `1.24.3`; it overwrites the current transport. If client A connects, then B
connects, A's later tool requests can still be routed through A's session, but
their responses can reach B's stream. B does not need A's session ID. With
OAuth configured, B still needs a valid token; if finding 1 applies, access
can be unauthenticated. See
[GHSA-345p-7cg4-v4c7](https://github.com/advisories/GHSA-345p-7cg4-v4c7),
fixed in SDK `1.26.0`. **Not reachable in local stdio mode.**

Suggested fix: create a separate MCP server and transport for each SSE
session and upgrade to a patched SDK.

### 3. OAuth bearer tokens never expire (MEDIUM)

[Token generation and storage](https://github.com/jtokib/yahoo-mail-mcp-server/blob/40a021dfbd7c231492b48f4a67975745d1f33bdf/server.js#L1531-L1557)
uses `Math.random()` and a bare `Set`. The token endpoint advertises a
one-hour lifetime, but the
[middleware](https://github.com/jtokib/yahoo-mail-mcp-server/blob/40a021dfbd7c231492b48f4a67975745d1f33bdf/server.js#L1331-L1339)
checks only set membership. A stolen token remains usable until the process
restarts. Authorization codes also use `Math.random()` and have no expiry
check. No token leak from the application itself was identified. **Remote/SSE
only.**

Suggested fix: generate tokens and codes with cryptographically secure
randomness, store expiry timestamps, enforce them, and provide revocation.

### 4. OAuth redirect validation accepts attacker-controlled hosts (MEDIUM)

The [authorize endpoint](https://github.com/jtokib/yahoo-mail-mcp-server/blob/40a021dfbd7c231492b48f4a67975745d1f33bdf/server.js#L1418-L1457)
checks whether `redirect_uri` contains `claude.ai`, `claude.com`, or
`localhost`, rather than checking an exact allowlist. For example, a URL with
an attacker-controlled host and `?next=claude.ai` passes and receives the
authorization code and state. The endpoint requires the configured client ID
but has no user-consent step. The
[token endpoint](https://github.com/jtokib/yahoo-mail-mcp-server/blob/40a021dfbd7c231492b48f4a67975745d1f33bdf/server.js#L1498-L1529)
does not compare the supplied redirect URI with the stored URI; PKCE is
optional. The client secret is still required to exchange the code, and
correctly supplied PKCE protects against an intercepted code. This confirms an
open redirect and code disclosure, **not** standalone mailbox takeover.
**Remote/SSE only.**

Suggested fix: register exact redirect URIs, require S256 PKCE, bind the
redirect URI to each code, and require explicit user consent.

### 5. Incoming mail has no untrusted-data boundary (MEDIUM)

[`read_email`](https://github.com/jtokib/yahoo-mail-mcp-server/blob/40a021dfbd7c231492b48f4a67975745d1f33bdf/server.js#L956-L974)
returns `parsed.text || parsed.html` verbatim as ordinary MCP text. The
[tool dispatcher](https://github.com/jtokib/yahoo-mail-mcp-server/blob/40a021dfbd7c231492b48f4a67975745d1f33bdf/server.js#L320-L352)
exposes mail-modification operations. A malicious sender could embed
instructions asking the AI to move or trash messages. Whether Copilot follows
these instructions or requires approval was not tested. **Reachable in local
stdio mode.**

Suggested fix: mark email bodies explicitly as untrusted data, separate them
from metadata, and require confirmation for modification operations. Until
then, enable only `list_emails`, `search_emails`, and `read_email` if using
the server locally; do not enable deletion or other modification tools.

## Other observations

- No hard-coded credential exfiltration was identified. The only configured
  mail destination found was `imap.mail.yahoo.com:993`, with TLS certificate
  and hostname verification and a TLS 1.2 minimum. It uses a Yahoo app
  password, not Yahoo OAuth.
- The lockfile records 187 npm registry packages, all with integrity hashes;
  no Git/URL dependencies or project install scripts were found. This was not
  an exhaustive transitive advisory audit. The lockfile root says `1.0.0`,
  while `package.json` says `3.0.0`.
- Local stdio can be disrupted by a non-JSON startup line:
  [`server.js:19`](https://github.com/jtokib/yahoo-mail-mcp-server/blob/40a021dfbd7c231492b48f4a67975745d1f33bdf/server.js#L16-L19)
  calls `dotenv.config()` without `quiet: true`; locked `dotenv@17.2.1`
  prints to stdout by default. `DOTENV_CONFIG_QUIET=true` suppresses it.
  The printed `dotenvx.com` tips are not network calls. Whether Copilot
  tolerates the startup line was not tested.
- Local stdio removes exposure to findings 1-4; it does not remove finding 5
  or the risk of granting the connector modification tools. Do not deploy the
  remote mode as currently implemented.

## Fixes in this repository

- Remote mode refuses to start without strong OAuth credentials; it never
  falls open if configuration is absent.
- Every SSE session has its own MCP server and is bound to its bearer token.
  Unknown sessions never fall back to another client's transport.
- OAuth uses cryptographically random tokens, stores expiry, enforces expiry,
  requires S256 PKCE, and binds authorization codes to exact redirect URLs.
- Redirects are explicitly allowlisted; owner consent is required for
  authorization-code flow. Client-credentials flow requires the static secret.
- Email data is explicitly marked untrusted; write and send tools are disabled
  by default. The MCP client must still treat untrusted email safely.
- The MCP SDK is pinned to a patched version, the legacy IMAP package is
  replaced, and npm audit reports zero known vulnerabilities at implementation
  time.
