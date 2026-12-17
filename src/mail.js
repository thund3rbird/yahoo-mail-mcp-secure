import { createHash } from 'node:crypto';
import { mkdir, realpath, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { ImapFlow } from 'imapflow';
import { simpleParser } from 'mailparser';
import nodemailer from 'nodemailer';
import { YahooTokens } from './yahoo-oauth.js';

const UID_OPTIONS = { uid: true };
const SUMMARY_QUERY = { uid: true, envelope: true, flags: true, size: true, bodyStructure: true };
const META_QUERY = { uid: true, flags: true, size: true };
const MESSAGE_QUERY = { uid: true, flags: true, size: true, source: { maxLength: 50 * 1024 * 1024 + 1 } };
const MAX_MESSAGE_BYTES = 50 * 1024 * 1024;
const MAX_BATCH_BYTES = 100 * 1024 * 1024;
const MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2}))?$/;
const YAHOO_HOST = /^(?:[a-z0-9-]+\.)+mail\.yahoo\.com$/;

function yahooHost(value, fallback, label) {
    const host = String(value ?? fallback).trim().toLowerCase();
    if (!YAHOO_HOST.test(host)) throw new Error(`${label} must be an official Yahoo Mail host (*.mail.yahoo.com)`);
    return host;
}

function portValue(value, fallback, label) {
    const text = String(value ?? fallback).trim();
    const number = /^\d+$/.test(text) ? Number(text) : NaN;
    if (!Number.isInteger(number) || number < 1 || number > 65535) throw new Error(`${label} must be an integer between 1 and 65535`);
    return number;
}

export function validateUIDs(value) {
    const uids = Array.isArray(value) ? value : [value];
    if (!uids.length || uids.length > 50 || uids.some(uid => !Number.isSafeInteger(uid) || uid <= 0 || uid > 4294967295)) {
        throw new Error('uids must contain 1 to 50 positive IMAP UIDs');
    }
    return [...new Set(uids)];
}

export function validatePage(count = 10, offset = 0) {
    if (!Number.isSafeInteger(count) || count < 1 || count > 50) {
        throw new Error('count must be an integer between 1 and 50');
    }
    if (!Number.isSafeInteger(offset) || offset < 0) {
        throw new Error('offset must be a non-negative integer');
    }
    return { count, offset };
}

function folderName(folder = 'INBOX') {
    if (typeof folder !== 'string' || !folder.trim() || /[\r\n\0]/.test(folder)) {
        throw new Error('folder must be a non-empty string without control characters');
    }
    return folder;
}

function dateValue(value, label) {
    if (value === undefined || value === null || value === '') return undefined;
    if (typeof value !== 'string' || !ISO_DATE.test(value)) throw new Error(`${label} must be an ISO 8601 date`);
    const date = new Date(value);
    if (!Number.isFinite(date.getTime())) throw new Error(`${label} must be an ISO 8601 date`);
    if (/^\d{4}-\d{2}-\d{2}$/.test(value) && date.toISOString().slice(0, 10) !== value) {
        throw new Error(`${label} must be a valid calendar date`);
    }
    return date;
}

export function searchCriteria(options = {}) {
    const criteria = {};
    if (options.query !== undefined && typeof options.query !== 'string') {
        throw new Error('query must be a string');
    }
    if (options.sender !== undefined && options.sender !== null && typeof options.sender !== 'string') {
        throw new Error('sender must be a string');
    }
    if (options.unreadOnly !== undefined && typeof options.unreadOnly !== 'boolean') {
        throw new Error('unreadOnly must be a boolean');
    }
    if (options.query?.trim()) {
        criteria.or = [{ subject: options.query }, { from: options.query }];
    }
    if (options.sender?.trim()) criteria.from = options.sender;
    if (options.unreadOnly) criteria.seen = false;
    const from = dateValue(options.dateFrom, 'dateFrom');
    const to = dateValue(options.dateTo, 'dateTo');
    if (from) criteria.since = from;
    if (to) {
        const next = new Date(to);
        next.setUTCHours(0, 0, 0, 0);
        next.setUTCDate(next.getUTCDate() + 1);
        criteria.before = next;
    }
    if (from && to && from.getTime() > to.getTime() && !(options.dateFrom === options.dateTo)) {
        if (from.toISOString().slice(0, 10) > to.toISOString().slice(0, 10)) {
            throw new Error('dateFrom cannot be later than dateTo');
        }
    }
    return Object.keys(criteria).length ? criteria : { all: true };
}

export function pageUIDs(uids, count, offset) {
    const sorted = [...new Set(uids)].sort((a, b) => b - a);
    return { uids: sorted.slice(offset, offset + count), total: sorted.length, hasMore: offset + count < sorted.length };
}

function flags(value) {
    return (typeof value === 'string' ? [value] : Array.from(value || [])).sort();
}

function address(value) {
    if (!value) return 'Unknown';
    if (typeof value === 'string') return value;
    if (Array.isArray(value)) return value.map(address).filter(item => item !== 'Unknown').join(', ') || 'Unknown';
    return value.name && value.address ? `${value.name} <${value.address}>` : value.address || value.name || 'Unknown';
}

export function hasAttachments(structure) {
    if (!structure || typeof structure !== 'object') return false;
    if (Array.isArray(structure)) return structure.some(hasAttachments);
    const disposition = typeof structure.disposition === 'string' ? structure.disposition : structure.disposition?.type;
    if (disposition?.toLowerCase() === 'attachment') return true;
    if (disposition?.toLowerCase() === 'inline' && (structure.dispositionParameters?.filename || structure.dispositionParameters?.name || structure.parameters?.filename)) return true;
    if (structure.parameters?.name) return true;
    const type = String(structure.type || '').toLowerCase();
    if (!disposition && !structure.childNodes?.length && !type.startsWith('multipart/') && type.startsWith('application/')) return true;
    return hasAttachments(structure.childNodes);
}

function summary(message, folder) {
    return {
        uid: message.uid,
        sequenceNumber: message.seq,
        folder,
        from: address(message.envelope?.from),
        to: address(message.envelope?.to),
        subject: message.envelope?.subject || 'No Subject',
        date: message.envelope?.date || message.internalDate || null,
        size: message.size || 0,
        flags: flags(message.flags),
        hasAttachments: hasAttachments(message.bodyStructure)
    };
}

function messageSource(message) {
    if (Buffer.isBuffer(message.source)) return message.source;
    if (message.source instanceof Uint8Array) return Buffer.from(message.source);
    if (typeof message.source === 'string') return Buffer.from(message.source);
    throw new Error(`UID ${message.uid} returned no MIME source`);
}

function failures(errors, missing = []) {
    const details = errors.map(item => `UID ${item.uid}: ${item.error}`);
    if (missing.length) details.push(`UIDs not found: ${missing.join(', ')}`);
    return details.join('; ');
}

function attachmentData(attachment, index) {
    const content = Buffer.isBuffer(attachment.content) ? attachment.content : Buffer.from(attachment.content || '');
    const hash = createHash('sha256').update(content).digest('hex').slice(0, 16);
    return {
        id: `${hash}-${index}`,
        filename: attachment.filename || `attachment-${index + 1}`,
        contentType: attachment.contentType || 'application/octet-stream',
        size: content.length,
        contentId: attachment.contentId || null,
        content
    };
}

function safeFilename(name) {
    const base = path.basename(String(name).replace(/\\/g, '/')).replace(/[<>:"/\\|?*\x00-\x1f]/g, '_').replace(/^[. ]+|[. ]+$/g, '');
    const shortened = base.slice(0, 150) || 'attachment';
    return /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(shortened) ? `_${shortened}` : shortened;
}

function inside(directory, file) {
    const relative = path.relative(directory, file);
    return relative !== '' && relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
}

export class YahooMail {
    constructor({ env = process.env, clientFactory = options => new ImapFlow(options), transportFactory = options => nodemailer.createTransport(options), parser = source => simpleParser(source, { skipImageLinks: true }), fetchImpl = globalThis.fetch } = {}) {
        this.env = env;
        this.clientFactory = clientFactory;
        this.transportFactory = transportFactory;
        this.parser = parser;
        this.fetchImpl = fetchImpl;
        this.tokens = null;
    }

    oauth() {
        return !this.env.YAHOO_APP_PASSWORD && Boolean(this.env.YAHOO_OAUTH_CLIENT_ID && this.env.YAHOO_OAUTH_REFRESH_TOKEN);
    }

    credentials() {
        if (!this.env.YAHOO_EMAIL || (!this.env.YAHOO_APP_PASSWORD && !this.oauth())) {
            throw new Error('YAHOO_EMAIL and either YAHOO_APP_PASSWORD or YAHOO_OAUTH_CLIENT_ID and YAHOO_OAUTH_REFRESH_TOKEN must be set in the local environment');
        }
    }

    async accessToken() {
        if (!this.oauth()) return null;
        this.tokens ??= new YahooTokens(this.env, this.fetchImpl);
        return this.tokens.get();
    }

    async withClient(operation) {
        this.credentials();
        const accessToken = await this.accessToken();
        const client = this.clientFactory({
            host: yahooHost(this.env.YAHOO_IMAP_HOST, 'imap.mail.yahoo.com', 'YAHOO_IMAP_HOST'),
            port: portValue(this.env.YAHOO_IMAP_PORT, 993, 'YAHOO_IMAP_PORT'),
            secure: true,
            uidOnly: false,
            auth: accessToken ? { user: this.env.YAHOO_EMAIL, accessToken } : { user: this.env.YAHOO_EMAIL, pass: this.env.YAHOO_APP_PASSWORD },
            logger: false,
            emitLogs: false,
            maxLiteralSize: MAX_MESSAGE_BYTES + 1,
            maxResponseSize: MAX_MESSAGE_BYTES + 1024 * 1024,
            tls: { rejectUnauthorized: true, minVersion: 'TLSv1.2' }
        });
        // Late socket/TLS errors must reject the active operation instead of crashing Node.
        client.on?.('error', () => {});
        try {
            await client.connect();
            return await operation(client);
        } finally {
            client.close();
        }
    }

    async withMailbox(folder, readOnly, operation) {
        folder = folderName(folder);
        return this.withClient(async client => {
            const lock = await client.getMailboxLock(folder, { readOnly });
            try {
                return await operation(client, lock);
            } finally {
                lock.release();
            }
        });
    }

    async summaries(client, uids, folder) {
        if (!uids.length) return [];
        const messages = await client.fetchAll(uids, SUMMARY_QUERY, UID_OPTIONS);
        return messages.map(message => summary(message, folder)).sort((a, b) => b.uid - a.uid);
    }

    async *fetchSources(client, requested) {
        let total = 0;
        for (const uid of requested) {
            try {
                const metadata = await client.fetchOne(uid, META_QUERY, UID_OPTIONS);
                if (!metadata) {
                    yield { missing: uid };
                    continue;
                }
                if (metadata.size > MAX_MESSAGE_BYTES) {
                    yield { error: { uid, error: 'message exceeds the 50 MiB read limit' } };
                    continue;
                }
                if (metadata.size && total + metadata.size > MAX_BATCH_BYTES) {
                    yield { error: { uid, error: 'batch exceeds the 100 MiB read limit' } };
                    continue;
                }
                const message = await client.fetchOne(uid, MESSAGE_QUERY, UID_OPTIONS);
                if (!message) {
                    yield { missing: uid };
                    continue;
                }
                const source = messageSource(message);
                if (source.length > MAX_MESSAGE_BYTES) {
                    yield { error: { uid, error: 'message exceeds the 50 MiB read limit' } };
                    continue;
                }
                if (total + source.length > MAX_BATCH_BYTES) {
                    yield { error: { uid, error: 'batch exceeds the 100 MiB read limit' } };
                    continue;
                }
                total += source.length;
                yield { message: { uid, seq: message.seq ?? metadata.seq, size: message.size || metadata.size || source.length, flags: message.flags ?? metadata.flags, source } };
            } catch (error) {
                yield { error: { uid, error: error.message } };
            }
        }
    }

    async search(client, criteria) {
        const result = await client.search(criteria, UID_OPTIONS);
        if (result === false) throw new Error('Yahoo refused the IMAP SEARCH request');
        return Array.isArray(result) ? result : [];
    }

    async listEmails({ count = 10, offset = 0, folder = 'INBOX' } = {}) {
        ({ count, offset } = validatePage(count, offset));
        return this.withMailbox(folder, true, async client => {
            const total = client.mailbox?.exists;
            if (Number.isInteger(total)) {
                // One sequence-range FETCH avoids paging a huge UID SEARCH on large mailboxes.
                const end = total - offset;
                const emails = total === 0 || offset >= total ? [] : (await client.fetchAll(`${Math.max(1, end - count + 1)}:${end}`, SUMMARY_QUERY)).map(message => summary(message, folder)).sort((a, b) => b.uid - a.uid);
                return { emails, totalCount: total, offset, limit: count, hasMore: offset + count < total, folder };
            }
            const page = pageUIDs(await this.search(client, { all: true }), count, offset);
            return { emails: await this.summaries(client, page.uids, folder), totalCount: page.total, offset, limit: count, hasMore: page.hasMore, folder };
        });
    }

    async searchEmails({ query = '', count = 10, offset = 0, folder = 'INBOX', ...options } = {}) {
        ({ count, offset } = validatePage(count, offset));
        const criteria = searchCriteria({ query, ...options });
        return this.withMailbox(folder, true, async client => {
            const page = pageUIDs(await this.search(client, criteria), count, offset);
            return {
                emails: await this.summaries(client, page.uids, folder),
                totalMatches: page.total, returned: page.uids.length, offset, limit: count, hasMore: page.hasMore,
                query, filters: options, folder
            };
        });
    }

    async readEmails({ uids, folder = 'INBOX' } = {}) {
        const requested = validateUIDs(uids);
        return this.withMailbox(folder, true, async client => {
            const emails = [];
            const errors = [];
            const missing = [];
            for await (const item of this.fetchSources(client, requested)) {
                if (item.missing) { missing.push(item.missing); continue; }
                if (item.error) { errors.push(item.error); continue; }
                const { message } = item;
                try {
                    const parsed = await this.parser(message.source);
                    emails.push({
                        uid: message.uid, sequenceNumber: message.seq, folder,
                        from: parsed.from?.text || 'Unknown', to: parsed.to?.text || 'Unknown',
                        cc: parsed.cc?.text || null, subject: parsed.subject || 'No Subject',
                        date: parsed.date || null, size: message.size, flags: flags(message.flags),
                        hasAttachments: Boolean(parsed.attachments?.length), content: parsed.text?.trim() ? parsed.text : (parsed.html || 'No content available')
                    });
                } catch (error) {
                    errors.push({ uid: message.uid, error: error.message });
                }
            }
            if (!emails.length && (errors.length || missing.length)) throw new Error(failures(errors, missing));
            return { emails: emails.sort((a, b) => a.uid - b.uid), missingUIDs: missing, parseErrors: errors };
        });
    }

    async listFolders() {
        return this.withClient(async client => {
            const entries = await client.list();
            return { folders: entries.map(entry => ({
                name: entry.path, delimiter: entry.delimiter || '/', flags: flags(entry.flags),
                selectable: !flags(entry.flags).includes('\\Noselect'), specialUse: entry.specialUse || null
            })), count: entries.length };
        });
    }

    async destination(client, type) {
        const configured = type === 'drafts' ? this.env.YAHOO_DRAFT_FOLDER : undefined;
        if (configured) return folderName(configured);
        const folders = await client.list();
        const names = type === 'drafts' ? ['Draft', 'Drafts'] : type === 'trash' ? ['Trash', 'Deleted Items'] : ['Archive'];
        const flag = type === 'drafts' ? '\\Drafts' : type === 'trash' ? '\\Trash' : '\\Archive';
        const byFlag = folders.find(folder => folder.specialUse === flag || flags(folder.flags).includes(flag));
        if (byFlag) return byFlag.path;
        const byName = folders.find(folder => names.some(name => folder.path.toLowerCase() === name.toLowerCase() || folder.name?.toLowerCase() === name.toLowerCase()));
        return byName?.path || names[0];
    }

    async modify({ uids, folder = 'INBOX', operation, folderName: target } = {}) {
        const requested = validateUIDs(uids);
        if (operation === 'move' && !target) throw new Error('folderName is required');
        return this.withMailbox(folder, false, async client => {
            const destination = operation === 'move' ? folderName(target) : operation === 'delete' ? await this.destination(client, 'trash') : operation === 'archive' ? await this.destination(client, 'archive') : null;
            if (destination && destination === folderName(folder)) throw new Error('Emails are already in the destination folder');
            const successful = [];
            const failed = [];
            for (const uid of requested) {
                try {
                    let result;
                    if (operation === 'read' || operation === 'unread') {
                        result = await (operation === 'read' ? client.messageFlagsAdd(uid, ['\\Seen'], UID_OPTIONS) : client.messageFlagsRemove(uid, ['\\Seen'], UID_OPTIONS));
                    } else if (operation === 'flag' || operation === 'unflag') {
                        result = await (operation === 'flag' ? client.messageFlagsAdd(uid, ['\\Flagged'], UID_OPTIONS) : client.messageFlagsRemove(uid, ['\\Flagged'], UID_OPTIONS));
                    } else if (destination) {
                        result = await client.messageMove(uid, destination, UID_OPTIONS);
                    } else {
                        throw new Error('Unknown modification operation');
                    }
                    if (result === false) failed.push({ uid, error: 'Yahoo did not confirm the operation' });
                    else successful.push(uid);
                } catch (error) {
                    failed.push({ uid, error: error.message });
                }
            }
            if (!successful.length && failed.length) throw new Error(failures(failed));
            return { operation, successfulUIDs: successful, failedUIDs: failed, destination };
        });
    }

    async parsedMessages(uids, folder) {
        const requested = validateUIDs(uids);
        return this.withMailbox(folder, true, async client => {
            const result = [];
            const errors = [];
            const missing = [];
            for await (const item of this.fetchSources(client, requested)) {
                if (item.missing) { missing.push(item.missing); continue; }
                if (item.error) { errors.push(item.error); continue; }
                const { message } = item;
                try {
                    const parsed = await this.parser(message.source);
                    result.push({ uid: message.uid, attachments: (parsed.attachments || []).map(attachmentData) });
                } catch (error) {
                    errors.push({ uid: message.uid, error: error.message });
                }
            }
            if (!result.length && errors.length) throw new Error(failures(errors, missing));
            return { messages: result, missingUIDs: missing, parseErrors: errors };
        });
    }

    async getAttachments({ uids, folder = 'INBOX', includeContent = false } = {}) {
        if (typeof includeContent !== 'boolean') throw new Error('includeContent must be a boolean');
        const result = await this.parsedMessages(uids, folder);
        return {
            missingUIDs: result.missingUIDs,
            parseErrors: result.parseErrors,
            emails: result.messages.map(message => ({ uid: message.uid, attachments: message.attachments.map(attachment => {
                const { content, ...metadata } = attachment;
                if (includeContent && content.length <= 1024 * 1024) metadata.contentBase64 = content.toString('base64');
                else if (includeContent) metadata.contentOmitted = 'Attachment exceeds the 1 MiB inline limit; use save_attachments';
                return metadata;
            }) }))
        };
    }

    async attachmentDirectory() {
        if (!this.env.YAHOO_ATTACHMENT_DIR) throw new Error('Set YAHOO_ATTACHMENT_DIR to a private directory before saving or attaching files');
        return path.resolve(this.env.YAHOO_ATTACHMENT_DIR);
    }

    async saveAttachments({ uids, folder = 'INBOX', attachmentIds } = {}) {
        const directory = await this.attachmentDirectory();
        if (attachmentIds !== undefined && (!Array.isArray(attachmentIds) || attachmentIds.some(id => typeof id !== 'string'))) {
            throw new Error('attachmentIds must be an array of strings');
        }
        const selection = attachmentIds === undefined ? null : new Set(attachmentIds);
        const result = await this.parsedMessages(uids, folder);
        await mkdir(directory, { recursive: true, mode: 0o700 });
        const root = await realpath(directory);
        const files = [];
        for (const message of result.messages) {
            for (const attachment of message.attachments) {
                if (selection && !selection.has(attachment.id)) continue;
                if (attachment.content.length > MAX_ATTACHMENT_BYTES) throw new Error(`Attachment ${attachment.id} exceeds 25 MiB`);
                const filename = safeFilename(attachment.filename);
                const extension = path.extname(filename);
                const stem = filename.slice(0, filename.length - extension.length);
                let target = path.join(root, filename);
                for (let attempt = 0; ; attempt++) {
                    try {
                        await writeFile(target, attachment.content, { flag: 'wx', mode: 0o600 });
                        break;
                    } catch (error) {
                        if (error.code !== 'EEXIST') throw error;
                        target = path.join(root, `${stem}-${attachment.id}${attempt ? `-${attempt}` : ''}${extension}`);
                    }
                }
                files.push({ uid: message.uid, attachmentId: attachment.id, path: target, size: attachment.content.length });
            }
        }
        return { files, missingUIDs: result.missingUIDs, parseErrors: result.parseErrors };
    }

    async attachmentFiles(attachments = []) {
        if (!Array.isArray(attachments) || attachments.length > 10) throw new Error('attachments must contain at most 10 file paths');
        if (!attachments.length) return [];
        const directory = await this.attachmentDirectory();
        const root = await realpath(directory);
        const results = [];
        let total = 0;
        for (const input of attachments) {
            if (typeof input !== 'string' || !input.trim()) throw new Error('attachment paths must be strings');
            const resolved = path.resolve(directory, input);
            if (!inside(directory, resolved) && !inside(root, resolved)) throw new Error('attachment paths must be inside YAHOO_ATTACHMENT_DIR');
            const real = await realpath(resolved);
            if (!inside(root, real)) throw new Error('attachment paths must not escape YAHOO_ATTACHMENT_DIR through symlinks');
            const details = await stat(real);
            if (!details.isFile()) throw new Error('attachments must be regular files');
            total += details.size;
            if (details.size > MAX_ATTACHMENT_BYTES || total > MAX_ATTACHMENT_BYTES) throw new Error('attachments exceed the 25 MiB Yahoo limit');
            results.push({ filename: path.basename(real), path: real });
        }
        return results;
    }

    async compose({ to, cc, bcc, subject, body, attachments = [] } = {}, draft = false) {
        const recipients = value => typeof value === 'string' ? [value] : value;
        for (const [key, value] of Object.entries({ to, cc, bcc })) {
            if (value === undefined) continue;
            const items = typeof value === 'string' ? [value] : value;
            if (!Array.isArray(items) || items.some(item => typeof item !== 'string')) {
                throw new Error(`${key} must be a string or an array of strings`);
            }
            if (items.some(item => !item.trim())) throw new Error(`${key} must not contain empty recipients`);
            if (items.some(item => /[\r\n]/.test(item))) throw new Error(`${key} must not contain newlines`);
        }
        if (!draft && (typeof subject !== 'string' || typeof body !== 'string')) throw new Error('subject and body must be strings');
        subject ??= '';
        body ??= '';
        if (typeof subject !== 'string' || /[\r\n]/.test(subject)) throw new Error('subject must be a single-line string');
        if (typeof body !== 'string') throw new Error('body must be a string');
        if (!draft && ![to, cc, bcc].some(value => value && (!Array.isArray(value) || value.length))) throw new Error('at least one recipient is required');
        const files = await this.attachmentFiles(attachments);
        const options = { from: this.env.YAHOO_EMAIL, to: recipients(to), cc: recipients(cc), bcc: recipients(bcc), subject, text: body, attachments: files };
        if (draft) options.envelope = { from: this.env.YAHOO_EMAIL, to: this.env.YAHOO_EMAIL };
        return options;
    }

    async createDraft(options = {}) {
        this.credentials();
        const data = await this.compose(options, true);
        const transport = this.transportFactory({ streamTransport: true, buffer: true, newline: '\r\n' });
        const built = await transport.sendMail(data);
        if (!Buffer.isBuffer(built.message)) throw new Error('Could not generate the draft MIME message');
        return this.withClient(async client => {
            const folder = options.folder ? folderName(options.folder) : await this.destination(client, 'drafts');
            const result = await client.append(folder, built.message, ['\\Draft']);
            if (!result) throw new Error(`Yahoo did not confirm saving the draft in ${folder}`);
            return { folder, uid: result.uid || null, size: built.message.length };
        });
    }

    async sendEmail(options = {}) {
        this.credentials();
        const data = await this.compose(options);
        const port = portValue(this.env.YAHOO_SMTP_PORT, 465, 'YAHOO_SMTP_PORT');
        const accessToken = await this.accessToken();
        const transport = this.transportFactory({
            host: yahooHost(this.env.YAHOO_SMTP_HOST, 'smtp.mail.yahoo.com', 'YAHOO_SMTP_HOST'), port, secure: port === 465,
            requireTLS: true,
            auth: accessToken ? { type: 'OAuth2', user: this.env.YAHOO_EMAIL, accessToken } : { user: this.env.YAHOO_EMAIL, pass: this.env.YAHOO_APP_PASSWORD },
            tls: { rejectUnauthorized: true, minVersion: 'TLSv1.2' }
        });
        const result = await transport.sendMail(data);
        if (!result.accepted?.length) throw new Error('Yahoo did not accept any recipients');
        return { messageId: result.messageId || null, accepted: result.accepted, rejected: result.rejected || [], pending: result.pending || [] };
    }
}
