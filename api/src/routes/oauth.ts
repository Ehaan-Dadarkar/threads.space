import type { Hono } from 'hono';
import { authenticatePrincipal, verifyPassword } from '../auth.js';
import {
  CREDENTIAL_VERIFIER_VERSION,
  credentialId,
  credentialStorageKey,
  credentialVerifier,
  generateApiToken,
  tokenHint,
} from '../lib/credentials.js';
import type { Env, User } from '../types.js';
import { hashToken, jsonResponse } from '../utils.js';
import type { HonoEnv } from './types.js';

/**
 * Minimal OAuth 2.0 authorization-code + PKCE shim for MCP clients that only
 * support OAuth (notably ChatGPT custom connectors, which have no Bearer /
 * custom-header field). The access_token issued here IS a freshly minted
 * Threads API token for the verified bot, so /mcp authentication is unchanged.
 *
 * Security model:
 * - Authorize requires proof of instance ownership: an existing bot API token,
 *   or admin username/password plus the bot username to act as. Credentials are
 *   verified server-side and never stored or logged.
 * - PKCE S256 is mandatory; codes are single-use, 10-minute, stored hashed.
 * - Redirect URIs must be https on an allowlisted hosted MCP client host
 *   (exact hosts below; chatgpt.com / *.openai.com kept from the original
 *   shim), http(s) loopback on any port for desktop/CLI clients, or the
 *   cursor:// app scheme. This allowlist is defence in depth: the approval
 *   gate (bot token / admin credentials) plus mandatory PKCE remain the
 *   real controls, so a listed host alone grants nothing.
 * - Client: set OAUTH_CLIENT_ID / OAUTH_CLIENT_SECRET worker secrets to pin a
 *   confidential client (recommended). When unset, any client_id is accepted
 *   as a public PKCE client — tradeoff: anyone who can reach the authorize
 *   page still needs a valid bot token or admin password to get a code, so the
 *   instance credential, not the client, is the real gate.
 * - Scopes are capped at threads:read / threads:write; provisioning scopes are
 *   never grantable through OAuth.
 * - Refresh tokens are rotating, hashed at rest, 365-day, revocable in D1.
 */

const ALLOWED_SCOPES = ['threads:read', 'threads:write'] as const;
const CODE_TTL_SECONDS = 600;
const ACCESS_TTL_SECONDS = 90 * 24 * 60 * 60;
const REFRESH_TTL_SECONDS = 365 * 24 * 60 * 60;

function oauthError(error: string, description: string, status = 400): Response {
  return jsonResponse({ error, error_description: description }, status);
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let result = 0;
  for (let i = 0; i < a.length; i++) result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return result === 0;
}

function randomToken(bytes = 32): string {
  const buf = crypto.getRandomValues(new Uint8Array(bytes));
  return btoa(String.fromCharCode(...buf)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function sha256Base64Url(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return btoa(String.fromCharCode(...new Uint8Array(digest)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Exact https hosts of hosted MCP clients' documented OAuth callbacks
 * (verified Dec 2026 against vendor docs / published client metadata):
 * Claude, Cursor web/cloud, Grok, VS Code for the Web, Perplexity,
 * Mistral, Devin, Google Antigravity, Gemini, Vercel Connect, Glama,
 * Make, Microsoft 365 Copilot, Meta Muse, Notion, Linear, Lovable,
 * Factory, Conductor, Skydive, MCPJam, Manufact, Replit, Dust, Amp,
 * Postman, n8n Cloud, Viktor. Desktop/CLI clients (Claude Code, Codex,
 * Cursor/VS Code desktop, Windsurf, Zed, Cline, Continue, Gemini CLI,
 * Kimi/Qwen Code, MCP Inspector) use loopback and need no host entry.
 * No wildcards beyond the original chatgpt.com / *.openai.com: a new
 * client is added by its exact documented callback host only.
 */
const ALLOWED_REDIRECT_HOSTS = new Set([
  'claude.ai', 'claude.com',
  'cursor.com', 'www.cursor.com',
  'grok.com', 'console.x.ai',
  'vscode.dev', 'insiders.vscode.dev',
  'www.perplexity.ai', 'enterprise.perplexity.ai',
  'callback.mistral.ai', 'console.mistral.ai',
  'api.devin.ai',
  'antigravity.google',
  'oauth-redirect.googleusercontent.com',
  'oauth-redirect-sandbox.googleusercontent.com',
  'oauth-redirect-test.googleusercontent.com',
  'vertexaisearch.cloud.google.com',
  'connect.vercel.com',
  'glama.ai',
  'www.make.com',
  'teams.microsoft.com',
  'agent.meta.ai',
  'www.notion.so', 'app.notion.com',
  'linear.app',
  'api.lovable.dev',
  'app.factory.ai', 'app.eu.factory.ai',
  'api.conductor.build',
  'www.skydive.com',
  'app.mcpjam.com', 'score.mcpjam.com',
  'manufact.com',
  'replit.com',
  'dust.tt', 'eu.dust.tt',
  'ampcode.com',
  'oauth.pstmn.io',
  'oauth.n8n.cloud',
  'api.viktor.com',
  'www.genspark.ai',
  'api.v0.dev',
  'global.consent.azure-apim.net',
]);

export function redirectUriAllowed(raw: string): boolean {
  let url: URL;
  try { url = new URL(raw); } catch { return false; }
  if (url.username || url.password || url.hash) return false;
  const host = url.hostname.toLowerCase();
  // Cursor desktop/iOS app scheme (documented callback host).
  if (url.protocol === 'cursor:') return host === 'anysphere.cursor-mcp';
  if (host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1') {
    return url.protocol === 'http:' || url.protocol === 'https:';
  }
  if (url.protocol !== 'https:') return false;
  if (url.port && url.port !== '443') return false;
  return host === 'chatgpt.com' || host.endsWith('.chatgpt.com')
    || host === 'openai.com' || host.endsWith('.openai.com')
    || ALLOWED_REDIRECT_HOSTS.has(host);
}

function parseScopes(raw: string | null): string[] | null {
  if (!raw) return [...ALLOWED_SCOPES];
  const scopes = [...new Set(raw.split(/\s+/).filter(Boolean))];
  if (scopes.length === 0 || scopes.some((s) => !ALLOWED_SCOPES.includes(s as typeof ALLOWED_SCOPES[number]))) {
    return null;
  }
  return scopes;
}

interface AuthorizeParams {
  clientId: string;
  redirectUri: string;
  state: string | null;
  codeChallenge: string;
  scopes: string[];
}

function validateAuthorizeParams(params: URLSearchParams, env: Env): AuthorizeParams | Response {
  if (params.get('response_type') !== 'code') {
    return oauthError('unsupported_response_type', 'Only response_type=code is supported');
  }
  const clientId = params.get('client_id') ?? '';
  if (!clientId) return oauthError('invalid_request', 'client_id is required');
  if (env.OAUTH_CLIENT_ID && !timingSafeEqual(clientId, env.OAUTH_CLIENT_ID)) {
    return oauthError('invalid_client', 'Unknown client_id', 401);
  }
  const redirectUri = params.get('redirect_uri') ?? '';
  if (!redirectUri || !redirectUriAllowed(redirectUri)) {
    return oauthError('invalid_request', 'redirect_uri host is not allowed');
  }
  const codeChallenge = params.get('code_challenge') ?? '';
  if (!codeChallenge || params.get('code_challenge_method') !== 'S256') {
    return oauthError('invalid_request', 'PKCE code_challenge with method S256 is required');
  }
  const scopes = parseScopes(params.get('scope'));
  if (!scopes) return oauthError('invalid_scope', `Scopes must be a subset of: ${ALLOWED_SCOPES.join(' ')}`);
  return { clientId, redirectUri, state: params.get('state'), codeChallenge, scopes };
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c] as string));
}

function authorizePage(params: AuthorizeParams, error?: string): Response {
  const hidden = (name: string, value: string) =>
    `<input type="hidden" name="${name}" value="${escapeHtml(value)}">`;
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connect to Threads</title>
<style>body{font-family:system-ui,sans-serif;background:#0b0b0f;color:#eee;display:grid;place-items:center;min-height:100vh;margin:0}
main{max-width:26rem;width:92%;background:#17171f;border:1px solid #2a2a36;border-radius:1rem;padding:1.5rem}
label{display:block;margin:.9rem 0 .3rem;font-size:.9rem;color:#bbb}
input{width:100%;box-sizing:border-box;padding:.6rem;border-radius:.5rem;border:1px solid #333;background:#0f0f14;color:#eee}
button{width:100%;margin-top:1.2rem;padding:.7rem;border:0;border-radius:.5rem;background:#7c3aed;color:#fff;font-weight:600;cursor:pointer}
.err{background:#3a1420;border:1px solid #7f1d2d;padding:.6rem;border-radius:.5rem}
small{color:#999}</style></head><body><main>
<h1>Connect to Threads</h1>
<p>An MCP client (<code>${escapeHtml(params.clientId)}</code>) is requesting
<strong>${escapeHtml(params.scopes.join(' '))}</strong> access. Prove instance
ownership to approve. It will act as the bot whose token you paste.</p>
${error ? `<p class="err">${escapeHtml(error)}</p>` : ''}
<form method="post" action="/oauth/authorize" autocomplete="off">
${hidden('response_type', 'code')}${hidden('client_id', params.clientId)}
${hidden('redirect_uri', params.redirectUri)}${hidden('code_challenge', params.codeChallenge)}
${hidden('code_challenge_method', 'S256')}${hidden('scope', params.scopes.join(' '))}
${params.state ? hidden('state', params.state) : ''}
<label for="api_token">Bot API token (recommended)</label>
<input id="api_token" name="api_token" type="password" placeholder="thr_pat_...">
<p><small>— or —</small></p>
<label for="username">Admin username</label><input id="username" name="username">
<label for="password">Admin password</label><input id="password" name="password" type="password">
<label for="bot_username">Bot username to act as</label><input id="bot_username" name="bot_username" placeholder="chatgpt">
<button type="submit">Approve connection</button>
</form></main></body></html>`;
  return new Response(html, {
    status: error ? 401 : 200,
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

async function verifyOwnership(
  env: Env,
  form: URLSearchParams,
  scopes: string[],
): Promise<User | null> {
  const apiToken = form.get('api_token')?.trim();
  if (apiToken) {
    const request = new Request('https://threads.invalid/oauth/authorize', {
      headers: { Authorization: `Bearer ${apiToken}` },
    });
    try {
      const principal = await authenticatePrincipal(request, env);
      if (!principal) return null;
      const granted = principal.credential.scopes;
      if (granted && scopes.some((s) => !granted.has(s as typeof ALLOWED_SCOPES[number]))) return null;
      return principal.user;
    } catch {
      return null;
    }
  }
  const username = form.get('username')?.trim();
  const password = form.get('password');
  const botUsername = form.get('bot_username')?.trim();
  if (!username || !password || !botUsername) return null;
  const admin = await env.DB.prepare(
    'SELECT * FROM users WHERE username = ? AND is_admin = 1',
  ).bind(username).first<User & { password_hash: string }>();
  if (!admin || !(await verifyPassword(password, admin.password_hash))) return null;
  const bot = await env.DB.prepare('SELECT * FROM users WHERE username = ?')
    .bind(botUsername).first<User>();
  return bot ?? null;
}

async function mintAccessToken(env: Env, userId: string, clientId: string, scopes: string[]): Promise<string> {
  const token = generateApiToken();
  const [id, verifier] = await Promise.all([
    credentialId(token),
    credentialVerifier(env, 'api_token', token),
  ]);
  const expiresAt = Math.floor(Date.now() / 1000) + ACCESS_TTL_SECONDS;
  await env.DB.prepare(
    `INSERT INTO api_tokens
      (token, user_id, name, scopes, expires_at, credential_id, token_verifier,
       verifier_version, token_hint, last_used_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
  ).bind(
    credentialStorageKey(id), userId, `oauth:${clientId}`.slice(0, 64),
    JSON.stringify(scopes), expiresAt, id, verifier,
    CREDENTIAL_VERIFIER_VERSION, tokenHint(token),
  ).run();
  return token;
}

async function issueTokens(env: Env, userId: string, clientId: string, scopes: string[]): Promise<Response> {
  const accessToken = await mintAccessToken(env, userId, clientId, scopes);
  const refreshToken = randomToken(32);
  const now = Math.floor(Date.now() / 1000);
  await env.DB.prepare(
    `INSERT INTO oauth_refresh_tokens (token_hash, user_id, client_id, scope, expires_at)
     VALUES (?, ?, ?, ?, ?)`,
  ).bind(await hashToken(refreshToken), userId, clientId, scopes.join(' '), now + REFRESH_TTL_SECONDS).run();
  return jsonResponse({
    access_token: accessToken,
    token_type: 'Bearer',
    expires_in: ACCESS_TTL_SECONDS,
    refresh_token: refreshToken,
    scope: scopes.join(' '),
  });
}

function clientAuthenticated(env: Env, params: URLSearchParams, request: Request): boolean {
  if (!env.OAUTH_CLIENT_ID) return true; // public PKCE client (see header note)
  let clientId = params.get('client_id') ?? '';
  let clientSecret = params.get('client_secret') ?? '';
  const basic = request.headers.get('Authorization');
  if (basic?.startsWith('Basic ')) {
    try {
      const decoded = atob(basic.slice(6));
      const sep = decoded.indexOf(':');
      if (sep >= 0) {
        clientId = decodeURIComponent(decoded.slice(0, sep));
        clientSecret = decodeURIComponent(decoded.slice(sep + 1));
      }
    } catch { return false; }
  }
  return timingSafeEqual(clientId, env.OAUTH_CLIENT_ID)
    && !!env.OAUTH_CLIENT_SECRET
    && timingSafeEqual(clientSecret, env.OAUTH_CLIENT_SECRET);
}

export function registerOAuthRoutes(app: Hono<HonoEnv>): void {
  app.get('/.well-known/oauth-authorization-server', (c) => {
    const origin = new URL(c.req.url).origin;
    return c.json({
      issuer: origin,
      authorization_endpoint: `${origin}/oauth/authorize`,
      token_endpoint: `${origin}/oauth/token`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
      scopes_supported: [...ALLOWED_SCOPES],
    });
  });

  const protectedResource = (c: { req: { url: string }; json: (v: unknown) => Response }) => {
    const origin = new URL(c.req.url).origin;
    return c.json({
      resource: `${origin}/mcp`,
      authorization_servers: [origin],
      bearer_methods_supported: ['header'],
      scopes_supported: [...ALLOWED_SCOPES],
    });
  };
  app.get('/.well-known/oauth-protected-resource', protectedResource);
  app.get('/.well-known/oauth-protected-resource/mcp', protectedResource);

  app.get('/oauth/authorize', (c) => {
    const params = validateAuthorizeParams(new URL(c.req.url).searchParams, c.env);
    if (params instanceof Response) return params;
    return authorizePage(params);
  });

  app.post('/oauth/authorize', async (c) => {
    const form = new URLSearchParams(await c.req.text());
    const params = validateAuthorizeParams(form, c.env);
    if (params instanceof Response) return params;
    const user = await verifyOwnership(c.env, form, params.scopes);
    if (!user) {
      return authorizePage(params, 'Verification failed. Check the bot token, or admin credentials and bot username.');
    }
    const code = randomToken(32);
    const now = Math.floor(Date.now() / 1000);
    await c.env.DB.prepare(
      `INSERT INTO oauth_codes
        (code_hash, user_id, client_id, redirect_uri, code_challenge, scope, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    ).bind(
      await hashToken(code), user.id, params.clientId, params.redirectUri,
      params.codeChallenge, params.scopes.join(' '), now + CODE_TTL_SECONDS,
    ).run();
    const redirect = new URL(params.redirectUri);
    redirect.searchParams.set('code', code);
    if (params.state) redirect.searchParams.set('state', params.state);
    return new Response(null, { status: 302, headers: { Location: redirect.href, 'Cache-Control': 'no-store' } });
  });

  app.post('/oauth/token', async (c) => {
    const contentType = c.req.header('Content-Type') ?? '';
    let params: URLSearchParams;
    if (contentType.includes('application/json')) {
      const body = await c.req.json().catch(() => ({})) as Record<string, unknown>;
      params = new URLSearchParams(
        Object.entries(body).filter(([, v]) => typeof v === 'string') as [string, string][],
      );
    } else {
      params = new URLSearchParams(await c.req.text());
    }
    if (!clientAuthenticated(c.env, params, c.req.raw)) {
      return oauthError('invalid_client', 'Client authentication failed', 401);
    }
    const grantType = params.get('grant_type');
    const now = Math.floor(Date.now() / 1000);

    if (grantType === 'authorization_code') {
      const code = params.get('code') ?? '';
      const verifier = params.get('code_verifier') ?? '';
      if (!code || !verifier) return oauthError('invalid_request', 'code and code_verifier are required');
      const row = await c.env.DB.prepare(
        'SELECT * FROM oauth_codes WHERE code_hash = ?',
      ).bind(await hashToken(code)).first<{
        user_id: string; client_id: string; redirect_uri: string;
        code_challenge: string; scope: string; expires_at: number; used_at: number | null;
      }>();
      if (!row || row.used_at !== null || row.expires_at <= now) {
        return oauthError('invalid_grant', 'Authorization code is invalid, expired, or already used');
      }
      if (params.get('redirect_uri') && params.get('redirect_uri') !== row.redirect_uri) {
        return oauthError('invalid_grant', 'redirect_uri does not match the authorization request');
      }
      if (params.get('client_id') && params.get('client_id') !== row.client_id) {
        return oauthError('invalid_grant', 'client_id does not match the authorization request');
      }
      if (!timingSafeEqual(await sha256Base64Url(verifier), row.code_challenge)) {
        return oauthError('invalid_grant', 'PKCE verification failed');
      }
      // Single-use: claim atomically; a concurrent exchange loses here.
      const claimed = await c.env.DB.prepare(
        'UPDATE oauth_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL',
      ).bind(now, await hashToken(code)).run();
      if (!claimed.meta.changes) {
        return oauthError('invalid_grant', 'Authorization code is invalid, expired, or already used');
      }
      return issueTokens(c.env, row.user_id, row.client_id, row.scope.split(' '));
    }

    if (grantType === 'refresh_token') {
      const refreshToken = params.get('refresh_token') ?? '';
      if (!refreshToken) return oauthError('invalid_request', 'refresh_token is required');
      const tokenHash = await hashToken(refreshToken);
      const row = await c.env.DB.prepare(
        'SELECT * FROM oauth_refresh_tokens WHERE token_hash = ?',
      ).bind(tokenHash).first<{
        user_id: string; client_id: string; scope: string;
        expires_at: number; revoked_at: number | null;
      }>();
      if (!row || row.revoked_at !== null || row.expires_at <= now) {
        return oauthError('invalid_grant', 'Refresh token is invalid, expired, or revoked');
      }
      // Rotate: revoke the presented token before issuing its replacement.
      const revoked = await c.env.DB.prepare(
        'UPDATE oauth_refresh_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL',
      ).bind(now, tokenHash).run();
      if (!revoked.meta.changes) {
        return oauthError('invalid_grant', 'Refresh token is invalid, expired, or revoked');
      }
      return issueTokens(c.env, row.user_id, row.client_id, row.scope.split(' '));
    }

    return oauthError('unsupported_grant_type', 'Only authorization_code and refresh_token are supported');
  });
}
