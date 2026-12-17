import { randomUUID } from 'node:crypto';
import express from 'express';
import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { isInitializeRequest } from '@modelcontextprotocol/sdk/types.js';
import { OAuth, OAuthBusyError, bearer, basic, remoteConfig, scopeAllowed } from './oauth.js';
import { createMcpServer } from './tools.js';

const loopback = new Set(['localhost', '127.0.0.1', '[::1]']);

function hostAllowed(host, publicUrl) {
    if (typeof host !== 'string') return false;
    try {
        const configured = new URL(publicUrl);
        const incoming = new URL(`${configured.protocol}//${host}`);
        if (incoming.username || incoming.password || incoming.pathname !== '/') return false;
        if (loopback.has(configured.hostname)) return loopback.has(incoming.hostname) && incoming.port === configured.port;
        return incoming.host === configured.host;
    } catch {
        return false;
    }
}

function error(res, status, code, description) {
    return res.status(status).json({ error: code, error_description: description });
}

const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);

function consentForm(token, query) {
    return `<!doctype html><html><head><meta charset="utf-8"><title>Approve Yahoo Mail access</title></head><body><h1>Approve Yahoo Mail access</h1><p>Only approve a client you recognize. It will have access to the tools enabled on this server.</p><p>Client: <code>${escapeHtml(query.client_id)}</code><br>Redirect: <code>${escapeHtml(query.redirect_uri)}</code></p><form method="post" action="/oauth/consent"><input type="hidden" name="consent" value="${escapeHtml(token)}"><button type="submit">Approve access</button></form></body></html>`;
}

export function createApp({ mail, env = process.env, now = () => Date.now(), oauth = null } = {}) {
    const config = remoteConfig(env);
    const auth = oauth || new OAuth(config, now);
    const app = express();
    app.disable('x-powered-by');
    const sessions = new Map();
    const publicOrigin = new URL(config.publicUrl).origin;
    const origins = new Set([publicOrigin, ...config.origins]);
    const failuresByClient = new Map();
    const LIMIT = 20;
    const WINDOW = 60000;

    const throttled = req => {
        const entry = failuresByClient.get(req.ip);
        return Boolean(entry && entry.reset > now() && entry.count >= LIMIT);
    };
    const recordFailure = req => {
        const time = now();
        for (const [key, value] of failuresByClient) if (value.reset <= time) failuresByClient.delete(key);
        if (failuresByClient.size >= 10000) return;
        const entry = failuresByClient.get(req.ip);
        if (entry && entry.reset > time) entry.count++;
        else failuresByClient.set(req.ip, { count: 1, reset: time + WINDOW });
    };

    app.use((req, res, next) => {
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('Referrer-Policy', 'no-referrer');
        const origin = req.headers.origin;
        if (origin && origins.has(origin)) {
            res.setHeader('Access-Control-Allow-Origin', origin);
            res.setHeader('Vary', 'Origin');
            res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, Accept, X-Session-Id, MCP-Protocol-Version, Mcp-Session-Id');
            res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
            res.setHeader('Access-Control-Expose-Headers', 'Mcp-Session-Id');
        }
        if (req.method === 'OPTIONS') return res.sendStatus(origin && !origins.has(origin) ? 403 : 204);
        if (origin && !origins.has(origin)) return error(res, 403, 'invalid_origin', 'Origin is not allowed');
        if ((req.path === '/mcp' || req.path.startsWith('/mcp/')) && !hostAllowed(req.headers.host, config.publicUrl)) return error(res, 403, 'invalid_host', 'Host is not allowed');
        next();
    });

    app.use('/oauth', (req, res, next) => {
        if (throttled(req)) {
            res.setHeader('Retry-After', String(WINDOW / 1000));
            return error(res, 429, 'too_many_requests', 'Too many failed attempts; try again later');
        }
        next();
    });

    const page = res => {
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('X-Frame-Options', 'DENY');
        res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'; form-action 'self'");
    };

    const busy = (res, failure) => {
        if (failure instanceof OAuthBusyError) return error(res, 503, 'temporarily_unavailable', 'The server is busy; try again later');
        throw failure;
    };

    const authenticate = (req, res, next) => {
        const token = bearer(req.headers.authorization);
        const valid = auth.validToken(token);
        if (!valid) {
            res.setHeader('WWW-Authenticate', `Bearer resource_metadata="${config.publicUrl}/.well-known/oauth-protected-resource"`);
            return error(res, 401, 'invalid_token', 'A valid bearer token is required');
        }
        req.auth = { token: auth.tokenId(token), expires: valid.expires };
        next();
    };

    app.get('/health', (req, res) => res.json({ status: 'ok', service: 'yahoo-mail-mcp-secure', version: '1.0.0' }));
    app.get('/', (req, res) => res.json({ name: 'Yahoo Mail MCP Secure', version: '1.0.0', endpoints: { health: '/health', mcp: '/mcp', sse: '/mcp/sse', message: '/mcp/message' } }));

    const metadata = {
        issuer: config.publicUrl,
        authorization_endpoint: `${config.publicUrl}/oauth/authorize`,
        token_endpoint: `${config.publicUrl}/oauth/token`,
        grant_types_supported: ['authorization_code', 'client_credentials'],
        response_types_supported: ['code'],
        token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
        code_challenge_methods_supported: ['S256'],
        scopes_supported: ['mcp']
    };
    for (const route of ['/.well-known/oauth-authorization-server', '/.well-known/oauth-authorization-server/mcp', '/.well-known/oauth-authorization-server/mcp/sse']) {
        app.get(route, (req, res) => res.json(metadata));
    }
    app.get('/.well-known/oauth-protected-resource', (req, res) => res.json({ resource: config.publicUrl, authorization_servers: [config.publicUrl], scopes_supported: ['mcp'] }));
    app.get('/.well-known/oauth-protected-resource/mcp', (req, res) => res.json({ resource: `${config.publicUrl}/mcp`, authorization_servers: [config.publicUrl], scopes_supported: ['mcp'] }));
    app.get('/.well-known/oauth-protected-resource/mcp/sse', (req, res) => res.json({ resource: `${config.publicUrl}/mcp/sse`, authorization_servers: [config.publicUrl], scopes_supported: ['mcp'] }));

    const consentRequired = (req, res, description) => {
        recordFailure(req);
        res.setHeader('WWW-Authenticate', 'Basic realm="Yahoo Mail MCP approval"');
        return error(res, 401, 'consent_required', description);
    };

    app.get('/oauth/authorize', (req, res) => {
        page(res);
        const invalid = auth.validateAuthorization(req.query);
        if (invalid) return error(res, 400, invalid, 'Invalid OAuth authorization request');
        if (!auth.verifyConsent(req.headers.authorization)) return consentRequired(req, res, 'Enter the owner credentials to approve this client');
        try {
            res.type('html').send(consentForm(auth.consent(req.query), req.query));
        } catch (failure) {
            return busy(res, failure);
        }
    });

    app.post('/oauth/consent', express.urlencoded({ extended: false, limit: '8kb' }), (req, res) => {
        page(res);
        if (!auth.verifyConsent(req.headers.authorization)) return consentRequired(req, res, 'Owner approval is required');
        try {
            const target = typeof req.body?.consent === 'string' ? auth.approve(req.body.consent) : null;
            if (!target) return error(res, 400, 'invalid_grant', 'Consent expired or was already used');
            res.redirect(302, target);
        } catch (failure) {
            return busy(res, failure);
        }
    });

    app.post('/oauth/token', express.json({ limit: '8kb' }), express.urlencoded({ extended: false, limit: '8kb' }), (req, res) => {
        res.setHeader('Cache-Control', 'no-store');
        const header = basic(req.headers.authorization);
        const valid = header
            ? auth.verifyClient(header.id, header.secret) || Boolean(header.form && auth.verifyClient(header.form.id, header.form.secret))
            : auth.verifyClient(req.body?.client_id, req.body?.client_secret);
        if (!valid) {
            recordFailure(req);
            return error(res, 401, 'invalid_client', 'Invalid client credentials');
        }
        if (!scopeAllowed(req.body?.scope)) return error(res, 400, 'invalid_scope', 'Only mcp is supported');
        try {
            const token = auth.exchange(req.body || {});
            if (!token) return error(res, 400, 'invalid_grant', 'Invalid, expired, or unsupported grant');
            res.json(token);
        } catch (failure) {
            return busy(res, failure);
        }
    });

    app.post('/register', (req, res) => error(res, 404, 'unsupported_operation', 'Use the configured static OAuth client'));

    function remove(id) {
        const record = sessions.get(id);
        if (!record) return;
        sessions.delete(id);
        clearTimeout(record.timer);
        record.server.close().catch(error => console.error('[MCP] Unable to close session:', error.message));
    }

    function track(id, transport, server, req) {
        const record = { transport, server, token: req.auth.token, expires: req.auth.expires, timer: null };
        sessions.set(id, record);
        const previous = transport.onclose;
        transport.onclose = () => { previous?.(); remove(id); };
        record.timer = setTimeout(() => remove(id), Math.max(1, record.expires - now()));
        record.timer.unref?.();
        return record;
    }

    let pending = 0;

    app.all('/mcp', authenticate, express.json({ limit: '4mb' }), async (req, res) => {
        if (!['POST', 'GET', 'DELETE'].includes(req.method)) {
            res.setHeader('Allow', 'GET, POST, DELETE');
            return error(res, 405, 'method_not_allowed', 'Use POST, GET, or DELETE');
        }
        const id = req.headers['mcp-session-id'];
        try {
            if (typeof id === 'string') {
                const record = sessions.get(id);
                if (!record || !(record.transport instanceof StreamableHTTPServerTransport)) return error(res, 404, 'invalid_session', 'MCP session was not found');
                if (record.token !== req.auth.token || record.expires <= now()) return error(res, 401, 'invalid_token', 'This MCP session belongs to another or expired token');
                return await record.transport.handleRequest(req, res, req.body);
            }
            if (req.method !== 'POST' || !isInitializeRequest(req.body)) return error(res, 400, 'invalid_session', 'Initialize a session with a POST request first');
            if (sessions.size + pending >= 100) return error(res, 503, 'server_busy', 'Too many active MCP sessions');
            const server = createMcpServer(mail, env);
            pending++;
            let released = false;
            const release = () => { if (!released) { released = true; pending--; } };
            const transport = new StreamableHTTPServerTransport({
                sessionIdGenerator: () => randomUUID(),
                onsessioninitialized: sessionId => { track(sessionId, transport, server, req); release(); }
            });
            try {
                await server.connect(transport);
                await transport.handleRequest(req, res, req.body);
            } finally {
                release();
            }
        } catch (failure) {
            console.error('[MCP] Streamable HTTP error:', failure.message);
            if (!res.headersSent) error(res, 500, 'server_error', 'Unable to process MCP request');
        }
    });

    app.get('/mcp/sse', authenticate, async (req, res) => {
        if (sessions.size + pending >= 100) return error(res, 503, 'server_busy', 'Too many active MCP sessions');
        const transport = new SSEServerTransport('/mcp/message', res);
        const server = createMcpServer(mail, env);
        const id = transport.sessionId;
        track(id, transport, server, req);
        try {
            await server.connect(transport);
        } catch (failure) {
            console.error('[MCP] Unable to start session:', failure.message);
            remove(id);
            if (!res.headersSent) error(res, 500, 'server_error', 'Unable to start MCP session');
        }
    });

    app.post('/mcp/message', authenticate, async (req, res) => {
        const id = req.query.sessionId || req.headers['x-session-id'];
        const record = typeof id === 'string' ? sessions.get(id) : null;
        if (!record || !(record.transport instanceof SSEServerTransport)) return error(res, 404, 'invalid_session', 'MCP session was not found');
        if (record.token !== req.auth.token || record.expires <= now()) return error(res, 401, 'invalid_token', 'This MCP session belongs to another or expired token');
        try {
            await record.transport.handlePostMessage(req, res);
        } catch {
            if (!res.headersSent) error(res, 400, 'invalid_message', 'Invalid MCP message');
        }
    });

    app.use((err, req, res, next) => {
        if (res.headersSent) return next(err);
        if (err.status === 400 || err.status === 413) return error(res, err.status, 'invalid_request', 'Invalid request body');
        console.error('[HTTP] Unexpected server error:', err.message);
        return error(res, 500, 'server_error', 'Unexpected server error');
    });

    return { app, sessions, oauth: auth, close: () => { for (const id of sessions.keys()) remove(id); } };
}
