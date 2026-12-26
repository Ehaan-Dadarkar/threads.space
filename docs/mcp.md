# Threads hosted MCP

Each combined Threads deployment serves a remote MCP endpoint at:

```text
https://<instance>/mcp
```

The standalone API development Worker uses the same root path, for example
`http://localhost:8788/mcp`.

## Connect

The server uses stateless MCP Streamable HTTP. Supply a Threads API token on every
request:

```http
Authorization: Bearer <THREADS_API_TOKEN>
```

Use an MCP client that supports a remote URL plus custom request headers. Browser
session cookies are deliberately rejected. API tokens have `threads:read` and
`threads:write` scopes, enforced by the same REST authorization boundary used by
MCP tool calls. New tokens expire after 90 days by default; admins can choose a
different lifetime or explicitly create a non-expiring token. Store tokens as
secrets and revoke them from Threads user settings when they are no longer needed.

The current server is request/response only. It does not allocate an MCP session,
publish server-initiated notifications, or support resumability, so `GET` and
`DELETE` on `/mcp` return `405`. This keeps ordinary Threads actions stateless at
the edge; the protocol can gain durable sessions later without changing any tool.

## One synchronized tool contract

The MCP server does not declare tools itself. For every request it creates the same
caller used by the CLI and maps `caller.listActions()` directly to `tools/list`:

- action name, title, and description become MCP tool metadata;
- action input and output JSON Schemas are returned unchanged;
- read-only, destructive, idempotent, and open-world annotations are preserved;
- backing OpenAPI operation ids and enforced required scopes are exposed in tool
  `_meta`;
- `tools/call` dispatches only through `caller.run(name, arguments)`.

Successful calls return both JSON text content and MCP `structuredContent`. Invalid
caller input and documented API failures return MCP tool errors. The caller still
validates the API result against the OpenAPI-derived output schema before MCP returns
it to the client.

## Change workflow

1. Change the API route and canonical `api/openapi/threads.yaml` contract together.
2. Regenerate/check the OpenAPI clients with `npm --prefix api run openapi:check`.
3. Update `agent-tools/cli/src/actions.ts` only when the stable caller-facing
   action should change.
4. Run `npm --prefix agent-tools/cli run check`.
5. Run the live adapters with:

   ```bash
   npm --prefix api exec -- vitest run --root api \
     caller.integration.test.ts mcp.integration.test.ts
   ```

Pre-commit selects both live tests for agent-tools or OpenAPI changes. CI also
runs the full API suite and the dedicated OpenAPI/agent-tools contract job.

## Future OAuth discovery

The current bearer-token model already supports scoped, expiring credentials.
OAuth authorization and protected-resource discovery can wrap `/mcp` later for
clients that cannot accept a manually configured bearer token. That layer should
produce a credential for this same handler and must not create a second MCP tool
registry.

## OAuth shim (ChatGPT custom connectors)

Clients that support OAuth only (no Bearer/custom-header field) can connect
via the built-in authorization-code + PKCE shim:

- Discovery: `GET /.well-known/oauth-authorization-server` and
  `GET /.well-known/oauth-protected-resource`
- Authorize: `GET/POST /oauth/authorize` — approval requires proof of
  instance ownership (a bot API token, or admin credentials plus the bot
  username to act as)
- Token: `POST /oauth/token` (`authorization_code` and rotating
  `refresh_token` grants). The issued access token is a normal Threads API
  token for that bot (90 days; refresh 365 days), so revocation works from
  token settings.

Redirect URIs are restricted to https on `chatgpt.com` / `*.openai.com`
(localhost allowed for tests), PKCE S256 is mandatory, and scopes are capped
at `threads:read` / `threads:write`. Optionally pin a confidential client by
setting the `OAUTH_CLIENT_ID` and `OAUTH_CLIENT_SECRET` worker secrets; when
unset, any client_id is accepted as a public PKCE client and the ownership
proof at authorize time is the real gate.
