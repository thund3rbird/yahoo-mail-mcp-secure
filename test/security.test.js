import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { createApp } from '../src/app.js';
import { OAuth, remoteConfig } from '../src/oauth.js';
import { availableTools, createMcpServer, result, UNTRUSTED_NOTICE } from '../src/tools.js';

const env = { OAUTH_CLIENT_ID: 'client', OAUTH_CLIENT_SECRET: 'x'.repeat(40), PUBLIC_URL: 'http://127.0.0.1', OAUTH_REDIRECT_URIS: 'https://client.example/callback' };
const verifier = 'v'.repeat(50);
const challenge = createHash('sha256').update(verifier).digest('base64url');
const query = () => new URLSearchParams({ client_id: 'client', response_type: 'code', redirect_uri: 'https://client.example/callback', code_challenge: challenge, code_challenge_method: 'S256', state: 'test-state' });
const basic = (id, secret) => `Basic ${Buffer.from(`${id}:${secret}`).toString('base64')}`;
const auth = token => ({ authorization: `Bearer ${token}` });

async function start(t, overrides = {}) {
    const state = createApp({ env: { ...env, ...overrides }, mail: { listEmails: async () => ({ emails: [] }) } });
    const server = state.app.listen(0, '127.0.0.1');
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
