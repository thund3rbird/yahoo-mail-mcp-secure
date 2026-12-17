import express from 'express';
import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';
import { OAuth, bearer, basic, remoteConfig } from './oauth.js';
import { createMcpServer } from './tools.js';

const loopback = new Set(['localhost', '127.0.0.1', '[::1]']);

function hostAllowed(host, publicUrl) {
    if (typeof host !== 'string') return false;
    try {
        const incoming = new URL(`http://${host}`);
        const configured = new URL(publicUrl);
        return incoming.hostname === configured.hostname && (loopback.has(configured.hostname) || incoming.host === configured.host);
    } catch {
        return false;
    }
}

function error(res, status, code, description) {
    return res.status(status).json({ error: code, error_description: description });
}

function consentForm(token) {
    return `<!doctype html><html><head><meta charset="utf-8"><title>Approve Yahoo Mail access</title></head><body><h1>Approve Yahoo Mail access</h1><p>Only approve a client you recognize. It will have access to the tools enabled on this server.</p><form method="post" action="/oauth/consent"><input type="hidden" name="consent" value="${token}"><button type="submit">Approve access</button></form></body></html>`;
}

export function createApp({ mail, env = process.env, now = () => Date.now(), oauth = null } = {}) {
    const config = remoteConfig(env);
    const auth = oauth || new OAuth(config, now);
    const app = express();
    app.disable('x-powered-by');
    const sessions = new Map();
    const publicOrigin = new URL(config.publicUrl).origin;
    const origins = new Set([publicOrigin, ...[...config.redirects].map(value => new URL(value).origin), ...(env.OAUTH_ALLOWED_ORIGINS || '').split(',').map(value => value.trim()).filter(Boolean)]);

    app.use((req, res, next) => {
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('Referrer-Policy', 'no-referrer');
        const origin = req.headers.origin;
        if (origin && origins.has(origin)) {
            res.setHeader('Access-Control-Allow-Origin', origin);
            res.setHeader('Vary', 'Origin');
            res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, Accept');
            res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
        }
        if (req.method === 'OPTIONS') return res.sendStatus(origin && !origins.has(origin) ? 403 : 204);
        if (origin && !origins.has(origin)) return error(res, 403, 'invalid_origin', 'Origin is not allowed');
        if (req.path.startsWith('/mcp/') && !hostAllowed(req.headers.host, config.publicUrl)) return error(res, 403, 'invalid_host', 'Host is not allowed');
        next();
    });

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
    app.get('/', (req, res) => res.json({ name: 'Yahoo Mail MCP Secure', version: '1.0.0', endpoints: { health: '/health', sse: '/mcp/sse', message: '/mcp/message' } }));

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
    for (const route of ['/.well-known/openid-configuration', '/.well-known/oauth-authorization-server', '/.well-known/oauth-authorization-server/mcp/sse']) {
        app.get(route, (req, res) => res.json(metadata));
    }
    app.get('/.well-known/oauth-protected-resource', (req, res) => res.json({ resource: config.publicUrl, authorization_servers: [config.publicUrl], scopes_supported: ['mcp'] }));
    app.get('/.well-known/oauth-protected-resource/mcp/sse', (req, res) => res.json({ resource: `${config.publicUrl}/mcp/sse`, authorization_servers: [config.publicUrl], scopes_supported: ['mcp'] }));

    app.get('/oauth/authorize', (req, res) => {
        res.setHeader('Cache-Control', 'no-store');
        const invalid = auth.validateAuthorization(req.query);
        if (invalid) return error(res, 400, invalid, 'Invalid OAuth authorization request');
        if (!auth.verifyConsent(req.headers.authorization)) {
            res.setHeader('WWW-Authenticate', 'Basic realm="Yahoo Mail MCP approval"');
            return error(res, 401, 'consent_required', 'Enter the owner credentials to approve this client');
        }
        const token = auth.consent(req.query);
        res.type('html').send(consentForm(token));
    });

    app.post('/oauth/consent', express.urlencoded({ extended: false, limit: '8kb' }), (req, res) => {
        res.setHeader('Cache-Control', 'no-store');
        if (!auth.verifyConsent(req.headers.authorization)) return error(res, 401, 'consent_required', 'Owner approval is required');
        const target = typeof req.body?.consent === 'string' ? auth.approve(req.body.consent) : null;
        if (!target) return error(res, 400, 'invalid_grant', 'Consent expired or was already used');
        res.redirect(302, target);
    });

    app.post('/oauth/token', express.json({ limit: '8kb' }), express.urlencoded({ extended: false, limit: '8kb' }), (req, res) => {
        res.setHeader('Cache-Control', 'no-store');
        const header = basic(req.headers.authorization);
        const id = header ? header.id : req.body?.client_id;
        const secret = header ? header.secret : req.body?.client_secret;
        if (!auth.verifyClient(id, secret)) return error(res, 401, 'invalid_client', 'Invalid client credentials');
        if (req.body?.scope !== undefined && req.body.scope !== 'mcp') return error(res, 400, 'invalid_scope', 'Only mcp is supported');
        const token = auth.exchange(req.body || {});
        if (!token) return error(res, 400, 'invalid_grant', 'Invalid, expired, or unsupported grant');
        res.json(token);
    });

    app.post('/register', (req, res) => error(res, 404, 'unsupported_operation', 'Use the configured static OAuth client'));

    function remove(id) {
        const record = sessions.get(id);
        if (!record) return;
        sessions.delete(id);
        clearTimeout(record.timer);
        record.server.close().catch(error => console.error('[MCP] Unable to close session:', error.message));
    }

    app.get('/mcp/sse', authenticate, async (req, res) => {
        if (sessions.size >= 100) return error(res, 503, 'server_busy', 'Too many active MCP sessions');
        const transport = new SSEServerTransport('/mcp/message', res);
        const server = createMcpServer(mail, env);
        const id = transport.sessionId;
        const record = { transport, server, token: req.auth.token, expires: req.auth.expires, timer: null };
        sessions.set(id, record);
        transport.onclose = () => remove(id);
        record.timer = setTimeout(() => remove(id), Math.max(1, record.expires - now()));
        record.timer.unref?.();
        try {
            await server.connect(transport);
        } catch (error) {
            console.error('[MCP] Unable to start session:', error.message);
            remove(id);
            if (!res.headersSent) error(res, 500, 'server_error', 'Unable to start MCP session');
        }
    });

    app.post('/mcp/message', authenticate, async (req, res) => {
        const id = req.query.sessionId || req.headers['x-session-id'];
        const record = typeof id === 'string' ? sessions.get(id) : null;
        if (!record) return error(res, 404, 'invalid_session', 'MCP session was not found');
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
