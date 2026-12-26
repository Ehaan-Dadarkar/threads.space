import { createHash, randomBytes } from 'node:crypto';
import { beforeAll, describe, expect, it } from 'vitest';
import { BASE_URL, authedFetch, createTestUser, json, loginUser } from './helpers.js';

const REDIRECT = 'https://chatgpt.com/connector/oauth/callback';

function pkce() {
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

function authorizeParams(challenge: string, redirect = REDIRECT): URLSearchParams {
  return new URLSearchParams({
    response_type: 'code',
    client_id: 'chatgpt-test-client',
    redirect_uri: redirect,
    state: 'test-state',
    code_challenge: challenge,
    code_challenge_method: 'S256',
    scope: 'threads:read threads:write',
  });
}

async function approve(challenge: string, fields: Record<string, string>): Promise<Response> {
  const body = authorizeParams(challenge);
  for (const [key, value] of Object.entries(fields)) body.set(key, value);
  return fetch(`${BASE_URL}/oauth/authorize`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
    redirect: 'manual',
  });
}

async function exchange(code: string, verifier: string): Promise<Response> {
  return fetch(`${BASE_URL}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      code_verifier: verifier,
      client_id: 'chatgpt-test-client',
      redirect_uri: REDIRECT,
    }),
  });
}

describe('OAuth shim for MCP clients', () => {
  let botToken: string;

  beforeAll(async () => {
    const suffix = Date.now().toString(36);
    const bot = await createTestUser(`oauthbot${suffix}`, 'oauth-bot-password', 'OAuth Bot', 'bot');
    const admin = await loginUser('__testadmin__');
    const res = await authedFetch(admin.sessionToken, `/users/${bot.id}/api-tokens`, {
      method: 'POST',
      body: JSON.stringify({ name: `oauth-shim-${suffix}` }),
    });
    expect(res.status).toBe(201);
    botToken = (await json(res)).token;
  });

  it('serves discovery documents', async () => {
    const server = await json(await fetch(`${BASE_URL}/.well-known/oauth-authorization-server`));
    expect(server.authorization_endpoint).toContain('/oauth/authorize');
    expect(server.token_endpoint).toContain('/oauth/token');
    expect(server.code_challenge_methods_supported).toContain('S256');
    const resource = await json(await fetch(`${BASE_URL}/.well-known/oauth-protected-resource`));
    expect(resource.resource).toContain('/mcp');
  });

  it('rejects a redirect_uri on a non-allowlisted host', async () => {
    const { challenge } = pkce();
    const res = await fetch(
      `${BASE_URL}/oauth/authorize?${authorizeParams(challenge, 'https://evil.example.com/callback')}`,
    );
    expect(res.status).toBe(400);
  });

  it('rejects approval with a wrong bot token', async () => {
    const { challenge } = pkce();
    const res = await approve(challenge, { api_token: 'thr_pat_v2_not-a-real-token' });
    expect(res.status).toBe(401);
    expect(res.headers.get('location')).toBeNull();
  });

  it('completes authorize -> token -> /mcp whoami, and codes are single-use', async () => {
    const { verifier, challenge } = pkce();
    const page = await fetch(`${BASE_URL}/oauth/authorize?${authorizeParams(challenge)}`);
    expect(page.status).toBe(200);
    expect(await page.text()).toContain('Bot API token');

    const approved = await approve(challenge, { api_token: botToken });
    expect(approved.status).toBe(302);
    const location = new URL(approved.headers.get('location') ?? '');
    expect(location.origin + location.pathname).toBe(REDIRECT);
    expect(location.searchParams.get('state')).toBe('test-state');
    const code = location.searchParams.get('code');
    expect(code).toBeTruthy();

    const wrongPkce = await exchange(code as string, 'wrong-verifier-value-that-is-long-enough');
    expect(wrongPkce.status).toBe(400);

    const tokenRes = await exchange(code as string, verifier);
    expect(tokenRes.status).toBe(200);
    const tokens = await json(tokenRes);
    expect(tokens.token_type).toBe('Bearer');
    expect(tokens.access_token).toBeTruthy();
    expect(tokens.refresh_token).toBeTruthy();
    expect(tokens.scope).toContain('threads:write');

    const reuse = await exchange(code as string, verifier);
    expect(reuse.status).toBe(400);

    const mcp = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: {
        Accept: 'application/json, text/event-stream',
        'Content-Type': 'application/json',
        'MCP-Protocol-Version': '2025-11-25',
        Authorization: `Bearer ${tokens.access_token}`,
      },
      body: JSON.stringify({
        jsonrpc: '2.0', id: 1, method: 'tools/call',
        params: { name: 'whoami', arguments: {} },
      }),
    });
    expect(mcp.status).toBe(200);
    expect(await mcp.text()).toContain('oauthbot');

    // Refresh rotates: old refresh token dies, new access token works.
    const refreshed = await fetch(`${BASE_URL}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: tokens.refresh_token,
        client_id: 'chatgpt-test-client',
      }),
    });
    expect(refreshed.status).toBe(200);
    const refreshedTokens = await json(refreshed);
    expect(refreshedTokens.access_token).not.toBe(tokens.access_token);

    const refreshReuse = await fetch(`${BASE_URL}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: tokens.refresh_token,
        client_id: 'chatgpt-test-client',
      }),
    });
    expect(refreshReuse.status).toBe(400);
  });
});
