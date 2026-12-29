import { describe, expect, it } from 'vitest';
import { redirectUriAllowed } from '../routes/oauth.js';

describe('redirectUriAllowed', () => {
  it('accepts documented hosted MCP client callbacks', () => {
    const allowed = [
      'https://claude.ai/api/mcp/auth_callback',
      'https://claude.com/api/mcp/auth_callback',
      'https://chatgpt.com/connector_platform_oauth_redirect',
      'https://chatgpt.com/connector/oauth/abc123',
      'https://www.cursor.com/agents/mcp/oauth/callback',
      'https://www.cursor.com/bot/mcp/oauth/callback',
      'https://grok.com/connectors-oauth-exchange-code/',
      'https://console.x.ai/connectors-oauth-exchange-code/',
      'https://vscode.dev/redirect',
      'https://insiders.vscode.dev/redirect',
      'https://www.perplexity.ai/rest/connections/oauth_callback',
      'https://enterprise.perplexity.ai/rest/connections/oauth_callback',
      'https://callback.mistral.ai/v1/integrations_auth/oauth2_callback',
      'https://api.devin.ai/mcp/oauth/callback',
      'https://antigravity.google/oauth-callback',
      'https://oauth-redirect.googleusercontent.com/r/abc123',
      'https://connect.vercel.com/callback',
      'https://glama.ai/api/app/mcp/oauth/callback',
      'https://www.make.com/oauth/cb/mcp',
      'https://teams.microsoft.com/api/platform/v1.0/oAuthRedirect',
      'https://agent.meta.ai/api/hatch/oauth/callback',
      'https://www.notion.so/workflows/mcp/oauth/callback',
      'https://linear.app/connect/mcp/callback',
      'https://api.lovable.dev/workspaces/connectors/mcp/oauth/callback',
      'https://replit.com/connectors/oauth/callback',
      'https://dust.tt/oauth/mcp/finalize',
      'https://ampcode.com/auth/mcp/callback',
      'https://oauth.pstmn.io/v1/callback',
      'https://oauth.n8n.cloud/oauth2/callback',
      'cursor://anysphere.cursor-mcp/oauth/callback',
    ];
    for (const uri of allowed) expect(redirectUriAllowed(uri), uri).toBe(true);
  });

  it('accepts loopback on any port for desktop/CLI clients', () => {
    for (const uri of [
      'http://localhost:3118/callback',
      'http://127.0.0.1:33418/',
      'http://127.0.0.1:1456/mcp/oauth/callback',
      'http://localhost:8787/callback',
      'http://[::1]:8080/callback',
    ]) expect(redirectUriAllowed(uri), uri).toBe(true);
  });

  it('rejects unknown hosts, lookalikes, and insecure redirects', () => {
    for (const uri of [
      'https://evil.example.com/callback',
      'https://claude.ai.evil.example.com/api/mcp/auth_callback',
      'https://notclaude.ai/api/mcp/auth_callback',
      'https://sub.claude.ai/api/mcp/auth_callback',
      'http://claude.ai/api/mcp/auth_callback',
      'https://claude.ai:8443/api/mcp/auth_callback',
      'https://user@claude.ai/api/mcp/auth_callback',
      'https://claude.ai/api/mcp/auth_callback#fragment',
      'cursor://evil.example.com/oauth/callback',
      'javascript:alert(1)',
      'not a url',
    ]) expect(redirectUriAllowed(uri), uri).toBe(false);
  });
});
