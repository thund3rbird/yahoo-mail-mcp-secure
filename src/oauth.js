import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

const TOKEN_LIFETIME = 3600;
const CODE_LIFETIME = 60;
const MAX_ENTRIES = 1000;
const hash = value => createHash('sha256').update(String(value)).digest();
const random = () => randomBytes(32).toString('base64url');

export function sameSecret(first, second) {
    return typeof first === 'string' && typeof second === 'string' && timingSafeEqual(hash(first), hash(second));
}

export function bearer(header) {
    if (typeof header !== 'string') return null;
    const match = /^Bearer\s+([A-Za-z0-9_.~-]+)$/i.exec(header);
    return match?.[1] || null;
}

export function basic(header) {
    if (typeof header !== 'string' || !/^Basic\s+/i.test(header)) return null;
    try {
        const decoded = Buffer.from(header.replace(/^Basic\s+/i, '').trim(), 'base64').toString('utf8');
        const separator = decoded.indexOf(':');
        if (separator < 0) return null;
        const id = decoded.slice(0, separator);
        const secret = decoded.slice(separator + 1);
        let form = null;
        try {
            const decode = value => decodeURIComponent(value.replace(/\+/g, ' '));
            form = { id: decode(id), secret: decode(secret) };
        } catch {
            // Not form-encoded; only the raw value is usable.
        }
        return { id, secret, form };
    } catch {
        return null;
    }
}

const LOOPBACK = ['localhost', '127.0.0.1', '[::1]'];

function safeUrl(value, requireHttps = false) {
    if (typeof value !== 'string') return false;
    try {
        const url = new URL(value);
        if (url.username || url.password || url.hash || value !== url.href && value !== url.href.replace(/\/$/, '')) return false;
        if (url.protocol === 'https:') return true;
        return !requireHttps && url.protocol === 'http:' && LOOPBACK.includes(url.hostname);
    } catch {
        return false;
    }
}

const PLACEHOLDER = /your-|replace|example|change-?me|placeholder|secret|generate-at-least|^<.*>$/i;

export function remoteConfig(env = process.env) {
    const clientId = env.OAUTH_CLIENT_ID;
    const clientSecret = env.OAUTH_CLIENT_SECRET;
    if (!clientId || typeof clientId !== 'string' || !clientSecret || typeof clientSecret !== 'string') {
        throw new Error('Remote mode requires OAUTH_CLIENT_ID and a random OAUTH_CLIENT_SECRET of at least 32 characters');
    }
    if (clientSecret.length < 32 || PLACEHOLDER.test(clientSecret) || PLACEHOLDER.test(clientId)) {
        throw new Error('OAUTH_CLIENT_ID and OAUTH_CLIENT_SECRET must not be placeholders; the secret needs at least 32 characters');
    }
    if (env.OAUTH_CONSENT_SECRET && (typeof env.OAUTH_CONSENT_SECRET !== 'string' || env.OAUTH_CONSENT_SECRET.length < 32 || PLACEHOLDER.test(env.OAUTH_CONSENT_SECRET))) {
        throw new Error('OAUTH_CONSENT_SECRET must contain at least 32 random characters and not be a placeholder');
    }
    const requireHttps = Boolean(env.HOST && !loopbackHost(env.HOST));
    if (requireHttps && !env.PUBLIC_URL) throw new Error('PUBLIC_URL must be set to an HTTPS origin when HOST is not loopback');
    const bind = env.HOST && !requireHttps ? (env.HOST.includes(':') && !env.HOST.startsWith('[') ? `[${env.HOST}]` : env.HOST) : '127.0.0.1';
    const publicUrl = env.PUBLIC_URL || `http://${bind}:${env.PORT || 3000}`;
    if (!safeUrl(publicUrl, requireHttps) || new URL(publicUrl).pathname !== '/') throw new Error('PUBLIC_URL must be an HTTPS origin (HTTP is allowed only for loopback HOST)');
    const redirects = (env.OAUTH_REDIRECT_URIS || '').split(',').map(value => value.trim()).filter(Boolean);
    if (redirects.some(value => !safeUrl(value))) throw new Error('OAUTH_REDIRECT_URIS must contain exact HTTPS callback URLs; loopback HTTP is allowed');
    const origins = (env.OAUTH_ALLOWED_ORIGINS || '').split(',').map(value => value.trim()).filter(Boolean);
    if (origins.some(value => !safeUrl(value))) throw new Error('OAUTH_ALLOWED_ORIGINS must contain HTTPS origins; loopback HTTP is allowed');
    return {
        clientId, clientSecret, publicUrl: new URL(publicUrl).origin, redirects: new Set(redirects),
        origins: new Set(origins.map(value => new URL(value).origin)),
        consentUser: env.OAUTH_CONSENT_USER || 'owner', consentSecret: env.OAUTH_CONSENT_SECRET || clientSecret
    };
}

function loopbackHost(host) {
    return ['localhost', '127.0.0.1', '::1', '[::1]'].includes(host);
}

export const scopeAllowed = scope => scope === undefined || scope === null || scope === '' ||
    (typeof scope === 'string' && scope.split(/\s+/).filter(Boolean).includes('mcp'));

export class OAuthBusyError extends Error {}

function redirectAllowed(redirects, value) {
    if (typeof value !== 'string') return false;
    if (redirects.has(value)) return true;
    try {
        const url = new URL(value);
        if (!safeUrl(value) || url.protocol !== 'http:' || !LOOPBACK.includes(url.hostname) || url.hash || url.username || url.password) return false;
        // RFC 8252 section 7.3: loopback clients may use any ephemeral port.
        return [...redirects].some(item => {
            const configured = new URL(item);
            return configured.protocol === 'http:' && configured.hostname === url.hostname && configured.pathname === url.pathname && configured.search === url.search;
        });
    } catch {
        return false;
    }
}

export class OAuth {
    constructor(config, now = () => Date.now()) {
        this.config = config;
        this.now = now;
        this.tokens = new Map();
        this.codes = new Map();
        this.consents = new Map();
    }

    prune() {
        const time = this.now();
        for (const entries of [this.tokens, this.codes, this.consents]) {
            for (const [key, value] of entries) if (value.expires <= time) entries.delete(key);
        }
    }

    add(entries, key, value) {
        this.prune();
        if (entries.size >= MAX_ENTRIES) throw new OAuthBusyError('Too many pending OAuth operations; try later');
        entries.set(key, value);
    }

    tokenId(token) {
        return token ? hash(token).toString('hex') : null;
    }

    validToken(token) {
        this.prune();
        const id = this.tokenId(token);
        return id && this.tokens.has(id) ? this.tokens.get(id) : null;
    }

    issueToken() {
        const token = random();
        this.add(this.tokens, this.tokenId(token), { expires: this.now() + TOKEN_LIFETIME * 1000 });
        return { access_token: token, token_type: 'Bearer', expires_in: TOKEN_LIFETIME, scope: 'mcp' };
    }

    verifyClient(id, secret) {
        return sameSecret(id, this.config.clientId) && sameSecret(secret, this.config.clientSecret);
    }

    verifyConsent(header) {
        const value = basic(header);
        const matches = item => item && sameSecret(item.id, this.config.consentUser) && sameSecret(item.secret, this.config.consentSecret);
        return Boolean(matches(value));
    }

    validateAuthorization(query) {
        if (!sameSecret(query.client_id, this.config.clientId)) return 'invalid_client';
        if (query.response_type !== 'code') return 'unsupported_response_type';
        if (!redirectAllowed(this.config.redirects, query.redirect_uri)) return 'invalid_redirect_uri';
        if (query.code_challenge_method !== 'S256' || typeof query.code_challenge !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(query.code_challenge)) return 'invalid_pkce';
        if (query.state !== undefined && typeof query.state !== 'string') return 'invalid_state';
        if (!scopeAllowed(query.scope)) return 'invalid_scope';
        return null;
    }

    consent(query) {
        const token = random();
        this.add(this.consents, token, { query, expires: this.now() + CODE_LIFETIME * 1000 });
        return token;
    }

    approve(token) {
        this.prune();
        const value = this.consents.get(token);
        if (!value) return null;
        this.consents.delete(token);
        const code = random();
        this.add(this.codes, this.tokenId(code), {
            redirect: value.query.redirect_uri, challenge: value.query.code_challenge, state: value.query.state,
            expires: this.now() + CODE_LIFETIME * 1000
        });
        const target = new URL(value.query.redirect_uri);
        target.searchParams.set('code', code);
        if (value.query.state) target.searchParams.set('state', value.query.state);
        return target.href;
    }

    exchange(body) {
        this.prune();
        if (body.grant_type === 'client_credentials') return this.issueToken();
        if (body.grant_type !== 'authorization_code') return null;
        if (typeof body.code !== 'string' || typeof body.code_verifier !== 'string' || !/^[A-Za-z0-9._~-]{43,128}$/.test(body.code_verifier)) return null;
        const key = this.tokenId(body.code);
        const code = this.codes.get(key);
        if (!code || code.redirect !== body.redirect_uri) return null;
        const challenge = createHash('sha256').update(body.code_verifier).digest('base64url');
        if (!sameSecret(challenge, code.challenge)) return null;
        this.codes.delete(key);
        return this.issueToken();
    }
}
