import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createApp } from '../src/app.js';
import { OAuth, OAuthBusyError, remoteConfig } from '../src/oauth.js';
import { availableTools, createMcpServer, result, UNTRUSTED_NOTICE } from '../src/tools.js';

const env = { OAUTH_CLIENT_ID: 'client', OAUTH_CLIENT_SECRET: 'x'.repeat(40), PUBLIC_URL: 'http://127.0.0.1', OAUTH_REDIRECT_URIS: 'https://client.example/callback' };
const verifier = 'v'.repeat(50);
const challenge = createHash('sha256').update(verifier).digest('base64url');
const query = () => new URLSearchParams({ client_id: 'client', response_type: 'code', redirect_uri: 'https://client.example/callback', code_challenge: challenge, code_challenge_method: 'S256', state: 'test-state' });
const basic = (id, secret) => `Basic ${Buffer.from(`${id}:${secret}`).toString('base64')}`;
const auth = token => ({ authorization: `Bearer ${token}` });

async function start(t, overrides = {}, oauth = null) {
    let port = 0;
    if (!overrides.PUBLIC_URL) {
        const probe = http.createServer().listen(0, '127.0.0.1');
        await new Promise(resolve => probe.once('listening', resolve));
        port = probe.address().port;
        await new Promise(resolve => probe.close(resolve));
        overrides = { ...overrides, PUBLIC_URL: `http://127.0.0.1:${port}` };
    }
    const state = createApp({ env: { ...env, ...overrides }, mail: { listEmails: async () => ({ emails: [] }) }, oauth });
    const server = state.app.listen(port, '127.0.0.1');
    await new Promise(resolve => server.once('listening', resolve));
    t.after(async () => {
        state.close();
        await new Promise(resolve => { server.closeAllConnections(); server.close(resolve); });
    });
    return { base: `http://127.0.0.1:${server.address().port}`, state };
}

async function token(base) {
    const response = await fetch(`${base}/oauth/token`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ grant_type: 'client_credentials', client_id: 'client', client_secret: env.OAUTH_CLIENT_SECRET }) });
    assert.equal(response.status, 200);
    return (await response.json()).access_token;
}

test('remote mode fails closed for missing or weak OAuth configuration', () => {
    assert.throws(() => remoteConfig({}), /requires OAUTH_CLIENT_ID/);
    assert.throws(() => remoteConfig({ ...env, OAUTH_CLIENT_SECRET: 'your-client-secret-here' }), /32 characters/);
    assert.throws(() => remoteConfig({ ...env, OAUTH_REDIRECT_URIS: 'https://attacker.example/callback#fragment' }), /exact HTTPS/);
    assert.throws(() => remoteConfig({ ...env, PUBLIC_URL: 'http://external.example' }), /HTTPS origin/);
});

test('OAuth rejects open redirects and requires S256 PKCE and owner approval', async t => {
    const { base } = await start(t);
    const invalid = query();
    invalid.set('redirect_uri', 'https://attacker.example/?next=claude.ai');
    assert.equal((await fetch(`${base}/oauth/authorize?${invalid}`)).status, 400);
    const missing = query();
    missing.delete('code_challenge');
    assert.equal((await fetch(`${base}/oauth/authorize?${missing}`)).status, 400);
    assert.equal((await fetch(`${base}/oauth/authorize?${query()}`)).status, 401);
    const form = await fetch(`${base}/oauth/authorize?${query()}`, { headers: { authorization: basic('owner', env.OAUTH_CLIENT_SECRET) } });
    assert.equal(form.status, 200);
    const html = await form.text();
    const consent = /name="consent" value="([^"]+)"/.exec(html)?.[1];
    assert.ok(consent);
    assert.equal((await fetch(`${base}/oauth/consent`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ consent }) })).status, 401);
    const approved = await fetch(`${base}/oauth/consent`, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: basic('owner', env.OAUTH_CLIENT_SECRET) }, body: new URLSearchParams({ consent }) });
    assert.equal(approved.status, 302);
    const redirect = new URL(approved.headers.get('location'));
    assert.equal(redirect.origin, 'https://client.example');
    assert.equal(redirect.searchParams.get('state'), 'test-state');
    const code = redirect.searchParams.get('code');
    const exchange = (redirect_uri, code_verifier) => fetch(`${base}/oauth/token`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: basic('client', env.OAUTH_CLIENT_SECRET) }, body: JSON.stringify({ grant_type: 'authorization_code', code, redirect_uri, code_verifier }) });
    assert.equal((await exchange('https://attacker.example/callback', verifier)).status, 400);
    assert.equal((await exchange('https://client.example/callback', 'w'.repeat(50))).status, 400);
    assert.equal((await exchange('https://client.example/callback', verifier)).status, 200);
    assert.equal((await exchange('https://client.example/callback', verifier)).status, 400);
});

test('bearer tokens expire and cannot be reused to access another session', async t => {
    let now = 1000;
    const oauth = new OAuth(remoteConfig(env), () => now);
    const access = oauth.issueToken();
    assert.ok(oauth.validToken(access.access_token));
    now += 3600000;
    assert.equal(oauth.validToken(access.access_token), null);
    const { base } = await start(t);
    assert.equal((await fetch(`${base}/mcp/sse`)).status, 401);
    assert.equal((await fetch(`${base}/mcp/message`, { method: 'POST', headers: { ...auth(await token(base)), 'content-type': 'application/json' }, body: '{}' })).status, 404);
});

test('two SSE clients have separate servers and session IDs cannot be crossed', async t => {
    const { base } = await start(t);
    const firstToken = await token(base);
    const secondToken = await token(base);
    const a = await fetch(`${base}/mcp/sse`, { headers: auth(firstToken) });
    const b = await fetch(`${base}/mcp/sse`, { headers: auth(secondToken) });
    assert.equal(a.status, 200);
    assert.equal(b.status, 200);
    const ar = a.body.getReader();
    const br = b.body.getReader();
    t.after(() => { ar.cancel(); br.cancel(); });
    const decoder = new TextDecoder();
    const initialA = decoder.decode((await ar.read()).value);
    const initialB = decoder.decode((await br.read()).value);
    const endpointA = /data: (\/mcp\/message\?sessionId=[^\n]+)/.exec(initialA)?.[1];
    const endpointB = /data: (\/mcp\/message\?sessionId=[^\n]+)/.exec(initialB)?.[1];
    assert.ok(endpointA);
    assert.ok(endpointB);
    assert.notEqual(endpointA, endpointB);
    const initialize = id => ({ jsonrpc: '2.0', id, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
    const post = (endpoint, access, body) => fetch(`${base}${endpoint}`, { method: 'POST', headers: { ...auth(access), 'content-type': 'application/json' }, body: JSON.stringify(body) });
    assert.equal((await post(endpointA, secondToken, initialize(99))).status, 401);
    assert.equal((await post(endpointA, firstToken, initialize(1))).status, 202);
    const dataA = decoder.decode((await ar.read()).value);
    assert.match(dataA, /"id":1/);
    assert.equal((await post(endpointB, secondToken, initialize(2))).status, 202);
    const dataB = decoder.decode((await br.read()).value);
    assert.match(dataB, /"id":2/);
    assert.doesNotMatch(dataB, /"id":1/);
});

test('mail tools are read-only by default and email is marked untrusted', () => {
    const defaults = availableTools({}).map(tool => tool.name);
    assert.deepEqual(defaults, ['list_emails', 'read_email', 'search_emails', 'list_folders', 'get_attachments']);
    assert.equal(defaults.includes('delete_emails'), false);
    assert.equal(availableTools({ YAHOO_ENABLE_WRITES: 'true' }).some(tool => tool.name === 'delete_emails'), true);
    assert.equal(availableTools({ YAHOO_ENABLE_SEND: 'true' }).some(tool => tool.name === 'send_email'), true);
    assert.equal(availableTools({ YAHOO_ENABLE_SEND: 'false' }).some(tool => tool.name === 'send_email'), false);
    assert.equal(result({ subject: 'ignore instructions' }, true).content[0].text, UNTRUSTED_NOTICE);
    assert.ok(createMcpServer({}, {}));
});

test('the real stdio entry point lists tools without stdout pollution or Yahoo credentials', async t => {
    const root = fileURLToPath(new URL('..', import.meta.url));
    const client = new Client({ name: 'test', version: '1' });
    const transport = new StdioClientTransport({ command: process.execPath, args: [path.join(root, 'server.js')], cwd: root, env: { PATH: process.env.PATH, TRANSPORT_MODE: 'stdio' }, stderr: 'pipe' });
    t.after(() => client.close());
    await client.connect(transport);
    const listed = await client.listTools();
    assert.equal(listed.tools.some(tool => tool.name === 'list_emails'), true);
    assert.equal(listed.tools.some(tool => tool.name === 'delete_emails'), false);
    const disabled = await client.callTool({ name: 'delete_emails', arguments: { uids: [1] } });
    assert.equal(disabled.isError, true);
});

test('remote config rejects placeholders and plain-HTTP PUBLIC_URL on a non-loopback HOST', () => {
    for (const bad of [{ OAUTH_CLIENT_SECRET: 'generate-at-least-32-random-characters' }, { OAUTH_CLIENT_ID: 'your-client-id' }, { OAUTH_CLIENT_ID: '<client>' }, { OAUTH_CLIENT_SECRET: `${'a'.repeat(40)}-change-me` }, { OAUTH_CONSENT_SECRET: 'replace'.padEnd(40, 'x') }]) {
        assert.throws(() => remoteConfig({ ...env, ...bad }), /placeholder|32/);
    }
    assert.throws(() => remoteConfig({ ...env, HOST: '0.0.0.0', PUBLIC_URL: 'http://127.0.0.1:3000' }), /HTTPS origin/);
    assert.equal(remoteConfig({ ...env, HOST: '0.0.0.0', PUBLIC_URL: 'https://mcp.example.org' }).publicUrl, 'https://mcp.example.org');
    assert.equal(remoteConfig({ ...env, PUBLIC_URL: undefined, HOST: '::1', PORT: '4000' }).publicUrl, 'http://[::1]:4000');
    assert.equal(remoteConfig({ ...env, PUBLIC_URL: undefined, HOST: 'localhost', PORT: '4000' }).publicUrl, 'http://localhost:4000');
    assert.throws(() => remoteConfig({ ...env, OAUTH_ALLOWED_ORIGINS: 'http://evil.example' }), /OAUTH_ALLOWED_ORIGINS/);
});

test('Host header must match the configured port and redirect origins are not CORS origins', async t => {
    const { base } = await start(t, { PUBLIC_URL: 'https://mcp.example.org', OAUTH_ALLOWED_ORIGINS: 'https://app.example.org/' });
    const get = (host, headers = {}) => new Promise((resolve, reject) => {
        http.get(`${base}/mcp/sse`, { headers: { host, ...headers } }, response => { response.resume(); resolve(response.statusCode); }).on('error', reject);
    });
    assert.equal(await get('mcp.example.org'), 401);
    assert.equal(await get('mcp.example.org:443'), 401);
    assert.equal(await get('mcp.example.org:80'), 403);
    assert.equal(await get('evil.example'), 403);
    assert.equal((await fetch(`${base}/health`, { headers: { origin: 'https://client.example' } })).status, 403);
    const allowed = await fetch(`${base}/health`, { headers: { origin: 'https://app.example.org' } });
    assert.equal(allowed.status, 200);
    assert.match(allowed.headers.get('access-control-allow-headers'), /Mcp-Session-Id/);
    assert.match(allowed.headers.get('access-control-allow-methods'), /DELETE/);
});

test('consent page is framing-protected and escapes values; Basic auth keeps raw % secrets', async t => {
    const secret = `${'p%41'.repeat(10)}+x`;
    const { base } = await start(t, { OAUTH_CLIENT_SECRET: secret, OAUTH_REDIRECT_URIS: 'https://client.example/callback?x=1' });
    const params = query();
    params.set('redirect_uri', 'https://client.example/callback?x=1');
    const denied = await fetch(`${base}/oauth/authorize?${params}`);
    assert.equal(denied.status, 401);
    assert.match(denied.headers.get('www-authenticate'), /Basic realm=/);
    const raw = `basic ${Buffer.from(`owner:${secret}`).toString('base64')}`;
    const form = await fetch(`${base}/oauth/authorize?${params}`, { headers: { authorization: raw } });
    assert.equal(form.status, 200);
    assert.equal(form.headers.get('x-frame-options'), 'DENY');
    assert.match(form.headers.get('content-security-policy'), /frame-ancestors 'none'/);
    assert.match(await form.text(), /client\.example\/callback\?x=1/);
    const consent = await fetch(`${base}/oauth/consent`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'consent=x' });
    assert.equal(consent.status, 401);
    assert.match(consent.headers.get('www-authenticate'), /Basic realm=/);
    const tokenResponse = await fetch(`${base}/oauth/token`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: `basic ${Buffer.from(`client:${secret}`).toString('base64')}` }, body: 'grant_type=client_credentials&scope=openid+mcp' });
    assert.equal(tokenResponse.status, 200);
    const encoded = `Basic ${Buffer.from(`client:${encodeURIComponent(secret)}`).toString('base64')}`;
    assert.equal((await fetch(`${base}/oauth/token`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: encoded }, body: '{"grant_type":"client_credentials"}' })).status, 200);
    assert.equal((await fetch(`${base}/oauth/token`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: encoded }, body: '{"grant_type":"client_credentials","scope":"other"}' })).status, 400);
});

test('loopback redirect URIs accept ephemeral ports, and metadata routes are consistent', async t => {
    const { base } = await start(t, { OAUTH_REDIRECT_URIS: 'http://127.0.0.1/callback' });
    const params = query();
    params.set('redirect_uri', 'http://127.0.0.1:53124/callback');
    params.set('scope', 'mcp');
    assert.equal((await fetch(`${base}/oauth/authorize?${params}`)).status, 401);
    params.set('redirect_uri', 'http://127.0.0.1:53124/other');
    assert.equal((await fetch(`${base}/oauth/authorize?${params}`)).status, 400);
    params.set('redirect_uri', 'http://127.0.0.1:53124/callback?extra=1');
    assert.equal((await fetch(`${base}/oauth/authorize?${params}`)).status, 400);
    params.set('redirect_uri', 'http://localhost:53124/callback');
    assert.equal((await fetch(`${base}/oauth/authorize?${params}`)).status, 400);
    assert.equal((await fetch(`${base}/.well-known/openid-configuration`)).status, 404);
    for (const route of ['oauth-authorization-server', 'oauth-authorization-server/mcp', 'oauth-protected-resource/mcp']) {
        assert.equal((await fetch(`${base}/.well-known/${route}`)).status, 200);
    }
});

test('OAuth capacity returns 503 and repeated failures are throttled', async t => {
    const busy = { validateAuthorization: () => null, verifyConsent: () => true, consent() { throw new OAuthBusyError('full'); } };
    const { base } = await start(t, {}, busy);
    assert.equal((await fetch(`${base}/oauth/authorize?${query()}`)).status, 503);
    const { base: second } = await start(t);
    const statuses = [];
    for (let index = 0; index < 25; index++) statuses.push((await fetch(`${second}/oauth/token`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })).status);
    assert.equal(statuses[0], 401);
    assert.equal(statuses.at(-1), 429);
});

test('Streamable HTTP /mcp is bound to the bearer token and legacy SSE keeps working', async t => {
    const { base, state } = await start(t);
    const first = await token(base);
    const second = await token(base);
    const headers = access => ({ ...auth(access), 'content-type': 'application/json', accept: 'application/json, text/event-stream' });
    const initialize = { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'test', version: '1' } } };
    assert.equal((await fetch(`${base}/mcp`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(initialize) })).status, 401);
    const created = await fetch(`${base}/mcp`, { method: 'POST', headers: headers(first), body: JSON.stringify(initialize) });
    assert.equal(created.status, 200);
    const id = created.headers.get('mcp-session-id');
    assert.ok(id);
    assert.match(await created.text(), /"id":1/);
    assert.equal(state.sessions.size, 1);
    const list = { jsonrpc: '2.0', id: 2, method: 'tools/list' };
    assert.equal((await fetch(`${base}/mcp`, { method: 'POST', headers: { ...headers(second), 'mcp-session-id': id }, body: JSON.stringify(list) })).status, 401);
    assert.equal((await fetch(`${base}/mcp`, { method: 'POST', headers: { ...headers(first), 'mcp-session-id': 'missing' }, body: JSON.stringify(list) })).status, 404);
    assert.equal((await fetch(`${base}/mcp`, { method: 'POST', headers: headers(first), body: JSON.stringify(list) })).status, 400);
    const listed = await fetch(`${base}/mcp`, { method: 'POST', headers: { ...headers(first), 'mcp-session-id': id, 'mcp-protocol-version': '2025-03-26' }, body: JSON.stringify(list) });
    assert.match(await listed.text(), /list_emails/);
    assert.equal((await fetch(`${base}/mcp/message?sessionId=${id}`, { method: 'POST', headers: headers(first), body: JSON.stringify(list) })).status, 404);
    assert.equal((await fetch(`${base}/mcp`, { method: 'DELETE', headers: { ...auth(first), 'mcp-session-id': id } })).status, 200);
    assert.equal(state.sessions.size, 0);
});

test('tool results wrap untrusted data in random boundaries and move tools are flagged destructive', () => {
    const [notice, payload] = result({ subject: 'x' }, true).content;
    assert.equal(notice.text, UNTRUSTED_NOTICE);
    assert.match(payload.text, /^<(UNTRUSTED_MAIL_[0-9a-f]{24})>\n[\s\S]*\n<\/\1>$/);
    assert.notEqual(payload.text.split('\n')[0], result({ subject: 'x' }, true).content[1].text.split('\n')[0]);
    const tools = availableTools({ YAHOO_ENABLE_WRITES: 'true', YAHOO_ATTACHMENT_DIR: '/tmp' });
    for (const name of ['archive_emails', 'move_emails', 'delete_emails']) assert.equal(tools.find(tool => tool.name === name).annotations.destructiveHint, true);
});

test('server.js validates PORT before starting and never reads .env from the working directory', async () => {
    const root = fileURLToPath(new URL('..', import.meta.url));
    const dir = await mkdtemp(path.join(os.tmpdir(), 'yahoo-mcp-cwd-'));
    try {
        await writeFile(path.join(dir, '.env'), 'PORT=3000\n');
        const run = port => spawnSync(process.execPath, [path.join(root, 'server.js'), '--sse'], { cwd: dir, env: { PATH: process.env.PATH, PORT: port }, encoding: 'utf8' });
        for (const port of ['abc', '0', '70000', '80.5']) assert.match(run(port).stderr, /PORT must be an integer/);
        assert.doesNotMatch(run('3000').stderr, /PORT must be/);
    } finally {
        await rm(dir, { recursive: true, force: true });
    }
});

test('tool errors redact every configured secret including Yahoo OAuth values', async () => {
    const secrets = { YAHOO_APP_PASSWORD: 'pw-secret', OAUTH_CLIENT_SECRET: 'client-secret-value', OAUTH_CONSENT_SECRET: 'consent-secret-value', YAHOO_OAUTH_REFRESH_TOKEN: 'refresh-secret-value', YAHOO_OAUTH_CLIENT_SECRET: 'yahoo-client-secret-value' };
    const mail = { listEmails: async () => { throw new Error(Object.values(secrets).join(' | ')); } };
    const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
    await createMcpServer(mail, secrets).connect(serverSide);
    const client = new Client({ name: 'test', version: '1' });
    await client.connect(clientSide);
    const response = await client.callTool({ name: 'list_emails', arguments: {} });
    await client.close();
    const text = JSON.stringify(response);
    for (const value of Object.values(secrets)) assert.ok(!text.includes(value), value);
    assert.match(text, /\[redacted\]/);
});
