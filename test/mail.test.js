import assert from 'node:assert/strict';
import { mkdtemp, readFile, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { setTimeout } from 'node:timers/promises';
import test from 'node:test';
import { YahooMail, hasAttachments, pageUIDs, searchCriteria } from '../src/mail.js';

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
    const outside = path.join(root, 'outside');
    await writeFile(outside, 'outside');
    await symlink(outside, path.join(output, 'escape'));
    await assert.rejects(mail.attachmentFiles([path.join(output, 'escape')]), /symlinks/);
    assert.equal(hasAttachments({ childNodes: [{ disposition: 'attachment' }] }), true);
    assert.equal(hasAttachments({ childNodes: [{ disposition: 'inline', dispositionParameters: { filename: 'logo.png' } }] }), true);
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
