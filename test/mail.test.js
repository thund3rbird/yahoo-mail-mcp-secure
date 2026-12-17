import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { setTimeout } from 'node:timers/promises';
import test from 'node:test';
import { YahooMail, hasAttachments, pageUIDs, searchCriteria } from '../src/mail.js';
import { buildYahooAuthRequest, exchangeYahooAuthCode } from '../src/yahoo-oauth.js';

const env = { YAHOO_EMAIL: 'owner@example.test', YAHOO_APP_PASSWORD: 'test-password' };
const mime = (subject, text = 'body') => Buffer.from(`From: sender@example.test\r\nTo: owner@example.test\r\nSubject: ${subject}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n${text}`);
const multipart = Buffer.from('From: sender@example.test\r\nTo: owner@example.test\r\nSubject: attachment\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nbody\r\n--x\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename="invoice.pdf"\r\nContent-Transfer-Encoding: base64\r\n\r\ncGRmLWNvbnRlbnQ=\r\n--x--\r\n');

function fakeClient(messages = []) {
    const calls = { fetch: [], fetchOne: [], search: [], locks: [], append: [], move: [], flags: [] };
    const client = {
        calls,
        async connect() {},
        close() {},
        async getMailboxLock(folder, options) { calls.locks.push({ folder, options }); return { release() {} }; },
        async list() { return [{ path: 'INBOX', flags: new Set() }, { path: 'Draft', flags: new Set(), specialUse: '\\Drafts' }, { path: 'Trash', flags: new Set(), specialUse: '\\Trash' }]; },
        async search(criteria, options) {
            calls.search.push({ criteria, options });
            return criteria.seen === false ? [1, 3, 5] : messages.map(message => message.uid);
        },
        async fetchAll(uids, query, options) {
            calls.fetch.push({ uids, query, options });
            return messages.filter(message => uids.includes(message.uid));
        },
        async fetchOne(uid, query, options) {
            calls.fetchOne.push({ uid, query, options });
            const message = messages.find(item => item.uid === uid);
            return message || false;
        },
        async append(folder, source, flags) { calls.append.push({ folder, source, flags }); return { uid: 101 }; },
        async messageMove(uid, folder, options) { calls.move.push({ uid, folder, options }); return { uid }; },
        async messageFlagsAdd(uid, flags, options) { calls.flags.push({ uid, flags, options }); return true; },
        async messageFlagsRemove(uid, flags, options) { calls.flags.push({ uid, flags, options }); return true; }
    };
    return client;
}

const summary = uid => ({ uid, seq: uid, size: 123, flags: new Set(['\\Seen']), envelope: { from: [{ address: 'sender@example.test' }], subject: `subject ${uid}`, date: new Date('2026-01-01') } });
const message = (uid, source = mime(`subject ${uid}`)) => ({ uid, seq: uid, size: source.length, flags: new Set(), source });

test('pagination is applied after sorting, including unread searches and offsets past the end', async () => {
    const client = fakeClient([summary(1), summary(2), summary(3), summary(4), summary(5)]);
    const mail = new YahooMail({ env, clientFactory: () => client });
    assert.deepEqual(pageUIDs([1, 5, 3], 1, 1), { uids: [3], total: 3, hasMore: true });
    const first = await mail.searchEmails({ unreadOnly: true, count: 1, offset: 0 });
    const second = await mail.searchEmails({ unreadOnly: true, count: 1, offset: 1 });
    assert.equal(first.emails[0].uid, 5);
    assert.equal(second.emails[0].uid, 3);
    assert.equal(second.totalMatches, 3);
    assert.equal(second.hasMore, true);
    assert.deepEqual((await mail.listEmails({ offset: 100 })).emails, []);
    assert.equal(client.calls.locks[0].options.readOnly, true);
    assert.deepEqual(client.calls.search[0].options, { uid: true });
    assert.equal(client.calls.fetch[0].query.size, true);
    assert.equal(first.emails[0].size, 123);
});

test('date search is inclusive, validates invalid dates, and uses UID-safe OR criteria', () => {
    const criteria = searchCriteria({ query: 'hello', sender: 'sender@example.test', dateFrom: '2026-08-03', dateTo: '2026-08-03', unreadOnly: true });
    assert.deepEqual(criteria.or, [{ subject: 'hello' }, { from: 'hello' }]);
    assert.equal(criteria.from, 'sender@example.test');
    assert.equal(criteria.seen, false);
    assert.equal(criteria.before.toISOString(), '2026-08-04T00:00:00.000Z');
    assert.throws(() => searchCriteria({ dateFrom: 'not a date' }), /dateFrom/);
    assert.throws(() => searchCriteria({ dateTo: '2026-02-30' }), /valid calendar date/);
    assert.throws(() => searchCriteria({ dateFrom: '2026-08-05', dateTo: '2026-08-03' }), /later/);
});

test('read waits for MIME parsing, preserves charset bytes, and returns partial batch data', async () => {
    const latin = Buffer.concat([Buffer.from('Subject: latin\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: 8bit\r\n\r\n'), Buffer.from([0x63, 0x61, 0x66, 0xe9])]);
    const client = fakeClient([message(1, latin), message(2)]);
    const mail = new YahooMail({ env, clientFactory: () => client, parser: async source => {
        await setTimeout(5);
        const { simpleParser } = await import('mailparser');
        return simpleParser(source);
    } });
    const result = await mail.readEmails({ uids: [1, 2, 3] });
    assert.deepEqual(result.emails.map(email => email.uid), [1, 2]);
    assert.equal(result.emails[0].content, 'café');
    assert.deepEqual(result.missingUIDs, [3]);
    assert.deepEqual(client.calls.fetchOne.map(item => item.uid), [1, 1, 2, 2, 3]);
    assert.equal(client.calls.fetchOne[0].query.source, undefined);
    assert.equal(client.calls.fetchOne[1].query.source.maxLength, 50 * 1024 * 1024 + 1);
    await assert.rejects(mail.readEmails({ uids: [99] }), /UIDs not found: 99/);
});

test('parse failures are explicit and do not silently return empty email', async () => {
    const mail = new YahooMail({ env, clientFactory: () => fakeClient([message(1)]), parser: async () => { throw new Error('broken MIME'); } });
    await assert.rejects(mail.readEmails({ uids: [1, 2] }), /UID 1: broken MIME; UIDs not found: 2/);
    assert.throws(() => { new YahooMail({ env: {} }).credentials(); }, /YAHOO_EMAIL/);
});

test('oversized UIDs are rejected before source download and sources are fetched individually', async () => {
    const client = fakeClient([{ uid: 1, size: 50 * 1024 * 1024 + 1, source: Buffer.alloc(1) }, message(2)]);
    const mail = new YahooMail({ env, clientFactory: () => client });
    const result = await mail.readEmails({ uids: [1, 2] });
    assert.deepEqual(result.emails.map(email => email.uid), [2]);
    assert.deepEqual(result.parseErrors, [{ uid: 1, error: 'message exceeds the 50 MiB read limit' }]);
    assert.deepEqual(client.calls.fetchOne.filter(call => call.query.source).map(call => call.uid), [2]);
});

test('attachment metadata and saving use raw MIME bytes and prevent path traversal', async t => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'yahoo-mcp-test-'));
    t.after(() => rm(root, { recursive: true, force: true }));
    const output = path.join(root, 'attachments');
    const mail = new YahooMail({ env: { ...env, YAHOO_ATTACHMENT_DIR: output }, clientFactory: () => fakeClient([message(1, multipart)]) });
    const attachments = await mail.getAttachments({ uids: [1], includeContent: true });
    const metadata = attachments.emails[0].attachments[0];
    assert.equal(metadata.filename, 'invoice.pdf');
    assert.equal(metadata.contentBase64, 'cGRmLWNvbnRlbnQ=');
    const saved = await mail.saveAttachments({ uids: [1], attachmentIds: [metadata.id] });
    assert.equal(await readFile(saved.files[0].path, 'utf8'), 'pdf-content');
    assert.equal(saved.files[0].path, path.join(await realpath(output), 'invoice.pdf'));
    await assert.rejects(mail.attachmentFiles([path.join(root, 'outside')]), /inside YAHOO_ATTACHMENT_DIR/);
    assert.equal(hasAttachments({ childNodes: [{ disposition: 'attachment' }] }), true);
    assert.equal(hasAttachments({ childNodes: [{ disposition: 'inline', dispositionParameters: { filename: 'logo.png' } }] }), true);
});

test('attachment paths cannot escape through links and work when the directory itself is a link', async t => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'yahoo-mcp-link-'));
    t.after(() => rm(root, { recursive: true, force: true }));
    const output = path.join(root, 'attachments');
    const outside = path.join(root, 'outside');
    const real = path.join(root, 'real');
    await Promise.all([mkdir(output), mkdir(outside), mkdir(real)]);
    await writeFile(path.join(outside, 'secret.txt'), 'outside');
    await writeFile(path.join(real, 'ok.txt'), 'ok');
    // 'junction' needs no privileges on Windows and is ignored on POSIX, where it is a normal directory symlink.
    await symlink(outside, path.join(output, 'escape'), 'junction');
    const mail = new YahooMail({ env: { ...env, YAHOO_ATTACHMENT_DIR: output } });
    await assert.rejects(mail.attachmentFiles([path.join(output, 'escape', 'secret.txt')]), /symlinks/);
    const linked = path.join(root, 'linked');
    await symlink(real, linked, 'junction');
    const viaLink = new YahooMail({ env: { ...env, YAHOO_ATTACHMENT_DIR: linked } });
    for (const input of ['ok.txt', path.join(linked, 'ok.txt'), path.join(real, 'ok.txt')]) {
        assert.equal((await viaLink.attachmentFiles([input]))[0].filename, 'ok.txt');
    }
});

test('save_attachments never overwrites and survives repeated filename collisions', async t => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'yahoo-mcp-save-'));
    t.after(() => rm(root, { recursive: true, force: true }));
    const mail = new YahooMail({ env: { ...env, YAHOO_ATTACHMENT_DIR: root }, clientFactory: () => fakeClient([message(1, multipart)]) });
    const paths = new Set();
    for (let index = 0; index < 4; index++) paths.add((await mail.saveAttachments({ uids: [1] })).files[0].path);
    assert.equal(paths.size, 4);
});

test('Yahoo host and port overrides are restricted and late IMAP errors are handled', async () => {
    for (const bad of [{ YAHOO_IMAP_HOST: 'evil.example' }, { YAHOO_IMAP_HOST: 'imap.mail.yahoo.com.evil.example' }, { YAHOO_IMAP_PORT: '0' }, { YAHOO_IMAP_PORT: '99999' }]) {
        await assert.rejects(new YahooMail({ env: { ...env, ...bad }, clientFactory: () => fakeClient() }).listFolders(), /YAHOO_IMAP/);
    }
    await assert.rejects(new YahooMail({ env: { ...env, YAHOO_SMTP_HOST: 'evil.example' }, transportFactory: () => ({}) }).sendEmail({ to: 'a@example.test', subject: 's', body: 'b' }), /YAHOO_SMTP_HOST/);
    let handler;
    const client = { ...fakeClient(), on: (event, callback) => { if (event === 'error') handler = callback; } };
    await new YahooMail({ env: { ...env, YAHOO_IMAP_HOST: 'imap2.mail.yahoo.com' }, clientFactory: () => client }).listFolders();
    assert.equal(typeof handler, 'function');
});

test('input validation: IMAP SEARCH refusal, ISO dates, recipients, and self-moves', async () => {
    const refusing = fakeClient();
    refusing.search = async () => false;
    await assert.rejects(new YahooMail({ env, clientFactory: () => refusing }).listEmails(), /SEARCH/);
    for (const value of ['August 3 2026', '2026-08-03 10:00', '2026-08-03T10:00', '1']) assert.throws(() => searchCriteria({ dateFrom: value }), /dateFrom/);
    assert.doesNotThrow(() => searchCriteria({ dateFrom: '2026-08-03T10:00:00Z', dateTo: '2026-08-04T10:00+10:00' }));
    const mail = new YahooMail({ env, clientFactory: () => fakeClient() });
    await assert.rejects(mail.compose({ to: { 0: 'a@example.test' }, subject: 's', body: 'b' }), /to must be/);
    await assert.rejects(mail.compose({ to: ['  '], subject: 's', body: 'b' }), /empty/);
    await assert.rejects(mail.compose({ to: 'a@example.test', body: 'b' }), /subject and body/);
    await assert.rejects(mail.compose({ to: 'a@example.test', subject: 's' }), /subject and body/);
    assert.equal((await mail.compose({ to: 'a@example.test' }, true)).subject, '');
    await assert.rejects(mail.modify({ uids: [1], folder: 'INBOX', folderName: 'INBOX', operation: 'move' }), /already in/);
    const failing = fakeClient();
    failing.messageMove = async () => { throw new Error('nope'); };
    await assert.rejects(new YahooMail({ env, clientFactory: () => failing }).modify({ uids: [1, 2], folderName: 'Other', operation: 'move' }), /UID 1: nope; UID 2: nope/);
});

test('attachment detection and image-free reading', async () => {
    assert.equal(hasAttachments({ type: 'multipart/mixed', childNodes: [{ type: 'text/plain' }, { type: 'application/pdf' }] }), true);
    assert.equal(hasAttachments({ type: 'multipart/mixed', childNodes: [{ type: 'text/plain', parameters: { name: 'a.txt' } }] }), true);
    assert.equal(hasAttachments({ type: 'multipart/alternative', childNodes: [{ type: 'text/plain' }, { type: 'text/html' }] }), false);
    const source = Buffer.from('From: a@example.test\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/related; boundary=x\r\n\r\n--x\r\nContent-Type: text/html\r\n\r\n<img src="cid:logo">\r\n--x\r\nContent-Type: image/png\r\nContent-ID: <logo>\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo=\r\n--x--\r\n');
    const read = await new YahooMail({ env, clientFactory: () => fakeClient([message(1, source)]) }).readEmails({ uids: [1] });
    assert.doesNotMatch(read.emails[0].content, /data:/);
});

test('drafts preserve incomplete fields and Bcc and are appended to the special draft folder', async () => {
    const client = fakeClient();
    const mail = new YahooMail({ env, clientFactory: () => client });
    const empty = await mail.createDraft({});
    assert.equal(empty.folder, 'Draft');
    assert.deepEqual(client.calls.append[0].flags, ['\\Draft']);
    assert.doesNotMatch(client.calls.append[0].source.toString(), /^To:/m);
    await mail.createDraft({ to: 'to@example.test', bcc: 'hidden@example.test', subject: 'draft', body: 'unfinished' });
    assert.match(client.calls.append[1].source.toString(), /^Bcc: hidden@example\.test$/m);
    assert.match(client.calls.append[1].source.toString(), /unfinished/);
});

test('SMTP sends with TLS and reports accepted and rejected recipients', async () => {
    let options;
    const mail = new YahooMail({ env, transportFactory: value => {
        options = value;
        return { async sendMail(data) { assert.equal(data.to[0], 'to@example.test'); return { messageId: 'id', accepted: ['to@example.test'], rejected: ['bad@example.test'] }; } };
    } });
    const sent = await mail.sendEmail({ to: 'to@example.test', subject: 'hello', body: 'body' });
    assert.deepEqual(sent.accepted, ['to@example.test']);
    assert.deepEqual(sent.rejected, ['bad@example.test']);
    assert.equal(options.host, 'smtp.mail.yahoo.com');
    assert.equal(options.secure, true);
    assert.equal(options.requireTLS, true);
    assert.equal(options.tls.rejectUnauthorized, true);
    await assert.rejects(mail.sendEmail({ subject: 'hello', body: 'body' }), /recipient/);
});

test('listEmails uses one sequence-range FETCH when the mailbox size is known, and no UIDONLY mode', async () => {
    const client = fakeClient();
    client.mailbox = { exists: 5 };
    const ranges = [];
    client.fetchAll = async range => { ranges.push(range); return [summary(3), summary(4), summary(5)].map(item => ({ ...item, bodyStructure: { type: 'text/plain' } })); };
    let options;
    const mail = new YahooMail({ env, clientFactory: opts => { options = opts; return client; } });
    const page = await mail.listEmails({ count: 3 });
    assert.equal(options.uidOnly, false);
    assert.deepEqual(ranges, ['3:5']);
    assert.deepEqual(page.emails.map(item => item.uid), [5, 4, 3]);
    assert.equal(page.totalCount, 5);
    assert.equal(page.hasMore, true);
    assert.equal(client.calls.search.length, 0);
    assert.equal((await mail.listEmails({ count: 3, offset: 3 })).emails.length, 3);
    assert.deepEqual(ranges.at(-1), '1:2');
    assert.equal((await mail.listEmails({ offset: 5 })).emails.length, 0);
    client.mailbox.exists = 0;
    assert.deepEqual((await mail.listEmails()).emails, []);
});

const oauthEnv = { YAHOO_EMAIL: 'owner@example.test', YAHOO_OAUTH_CLIENT_ID: 'test-client', YAHOO_OAUTH_REFRESH_TOKEN: 'refresh-1' };
const tokenFetch = (calls, replies) => async (url, init) => {
    calls.push({ url, body: new URLSearchParams(init.body) });
    const reply = replies[Math.min(calls.length - 1, replies.length - 1)];
    return { ok: reply.status === undefined, status: reply.status || 200, json: async () => reply };
};

test('OAuth2 uses XOAUTH2 auth for IMAP and SMTP with cached, single-flight, rotating tokens', async () => {
    const calls = [];
    const fetchImpl = tokenFetch(calls, [{ access_token: 'access-1', refresh_token: 'refresh-2', expires_in: 3600 }, { access_token: 'access-2', expires_in: 3600 }]);
    const seen = [];
    const mail = new YahooMail({ env: { ...oauthEnv, YAHOO_OAUTH_CLIENT_SECRET: 'cs' }, fetchImpl, clientFactory: options => { seen.push(options.auth); return fakeClient(); }, transportFactory: options => ({ sendMail: async () => { seen.push(options.auth); return { accepted: ['a@example.test'] }; } }) });
    await Promise.all([mail.listFolders(), mail.listFolders()]);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, 'https://api.login.yahoo.com/oauth2/get_token');
    assert.equal(calls[0].body.get('grant_type'), 'refresh_token');
    assert.equal(calls[0].body.get('refresh_token'), 'refresh-1');
    assert.equal(calls[0].body.get('client_secret'), 'cs');
    assert.deepEqual(seen[0], { user: 'owner@example.test', accessToken: 'access-1' });
    await mail.sendEmail({ to: 'a@example.test', subject: 's', body: 'b' });
    assert.equal(calls.length, 1);
    assert.deepEqual(seen.at(-1), { type: 'OAuth2', user: 'owner@example.test', accessToken: 'access-1' });
    mail.tokens.cached.expires = 0;
    await mail.listFolders();
    assert.equal(calls.length, 2);
    assert.equal(calls[1].body.get('refresh_token'), 'refresh-2');
    assert.deepEqual(seen.at(-1), { user: 'owner@example.test', accessToken: 'access-2' });
});

test('OAuth2 refresh failures are sanitized and credentials are validated', async () => {
    const failing = new YahooMail({ env: oauthEnv, fetchImpl: tokenFetch([], [{ status: 400, error: 'invalid_grant' }]), clientFactory: () => fakeClient() });
    await assert.rejects(failing.listFolders(), /token request failed: invalid_grant$/);
    await assert.rejects(new YahooMail({ env: { YAHOO_EMAIL: 'a@example.test', YAHOO_OAUTH_CLIENT_ID: 'x' }, clientFactory: () => fakeClient() }).listFolders(), /YAHOO_OAUTH_REFRESH_TOKEN/);
    const bad = new YahooMail({ env: oauthEnv, fetchImpl: tokenFetch([], [{ access_token: 'a\r\nb' }]), clientFactory: () => fakeClient() });
    await assert.rejects(bad.listFolders(), /token request failed/);
});

test('Yahoo PKCE login builds an S256 request, verifies state, and exchanges the code', async () => {
    const cfg = { YAHOO_OAUTH_CLIENT_ID: 'test-client' };
    assert.throws(() => buildYahooAuthRequest({}), /YAHOO_OAUTH_CLIENT_ID/);
    const request = buildYahooAuthRequest(cfg);
    const url = new URL(request.url);
    assert.equal(url.origin + url.pathname, 'https://api.login.yahoo.com/oauth2/request_auth');
    assert.equal(url.searchParams.get('code_challenge_method'), 'S256');
    assert.equal(url.searchParams.get('code_challenge'), createHash('sha256').update(request.verifier).digest('base64url'));
    assert.equal(url.searchParams.get('redirect_uri'), 'https://127.0.0.1');
    assert.equal(url.searchParams.get('scope'), 'mail-w');
    assert.equal(url.searchParams.get('state'), request.state);
    assert.equal(Buffer.from(request.verifier, 'base64url').length, 48);
    const calls = [];
    const fetchImpl = tokenFetch(calls, [{ access_token: 'a', refresh_token: 'r', expires_in: 100 }]);
    await assert.rejects(exchangeYahooAuthCode('https://127.0.0.1/?code=c&state=wrong', request, cfg, fetchImpl), /state mismatch/);
    await assert.rejects(exchangeYahooAuthCode(`https://127.0.0.1/?error=access_denied&state=${request.state}`, request, cfg, fetchImpl), /access_denied/);
    await assert.rejects(exchangeYahooAuthCode('rawcode', request, cfg, fetchImpl), /redirected URL/);
    assert.equal(calls.length, 0);
    const done = await exchangeYahooAuthCode(`https://127.0.0.1/?code=c&state=${request.state}`, request, cfg, fetchImpl);
    assert.deepEqual(done, { refreshToken: 'r', accessToken: 'a', expiresIn: 100 });
    assert.equal(calls[0].body.get('grant_type'), 'authorization_code');
    assert.equal(calls[0].body.get('code_verifier'), request.verifier);
    assert.equal(calls[0].body.has('client_secret'), false);
    const oob = { ...cfg, YAHOO_OAUTH_REDIRECT_URI: 'oob' };
    assert.equal((await exchangeYahooAuthCode('rawcode', buildYahooAuthRequest(oob), oob, fetchImpl)).refreshToken, 'r');
});
