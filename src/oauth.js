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
    if (typeof header !== 'string' || !header.startsWith('Basic ')) return null;
    try {
        const decoded = Buffer.from(header.slice(6), 'base64').toString('utf8');
        const separator = decoded.indexOf(':');
        if (separator < 0) return null;
        return { id: decodeURIComponent(decoded.slice(0, separator)), secret: decodeURIComponent(decoded.slice(separator + 1)) };
    } catch {
        return null;
    }
}

function safeUrl(value, requireHttps = false) {
    if (typeof value !== 'string') return false;
    try {
        const url = new URL(value);
        if (url.username || url.password || url.hash || value !== url.href && value !== url.href.replace(/\/$/, '')) return false;
        if (url.protocol === 'https:') return true;
        return !requireHttps && url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
    } catch {
        return false;
    }
}

export function remoteConfig(env = process.env) {
    const clientId = env.OAUTH_CLIENT_ID;
    const clientSecret = env.OAUTH_CLIENT_SECRET;
    if (!clientId || typeof clientId !== 'string' || !clientSecret || typeof clientSecret !== 'string' ||
        clientSecret.length < 32 || /^(your|change-me|replace|example)/i.test(clientSecret)) {
        throw new Error('Remote mode requires OAUTH_CLIENT_ID and a random OAUTH_CLIENT_SECRET of at least 32 characters');
    }
    if (env.OAUTH_CONSENT_SECRET && (typeof env.OAUTH_CONSENT_SECRET !== 'string' || env.OAUTH_CONSENT_SECRET.length < 32)) {
        throw new Error('OAUTH_CONSENT_SECRET must contain at least 32 characters');
    }
    if (env.HOST && !loopbackHost(env.HOST) && !env.PUBLIC_URL) throw new Error('PUBLIC_URL must be set to an HTTPS origin when HOST is not loopback');
    const publicUrl = env.PUBLIC_URL || `http://127.0.0.1:${env.PORT || 3000}`;
    if (!safeUrl(publicUrl) || new URL(publicUrl).pathname !== '/') throw new Error('PUBLIC_URL must be an HTTPS origin (HTTP is allowed only for loopback)');
    const redirects = (env.OAUTH_REDIRECT_URIS || '').split(',').map(value => value.trim()).filter(Boolean);
    if (redirects.some(value => !safeUrl(value))) throw new Error('OAUTH_REDIRECT_URIS must contain exact HTTPS callback URLs; loopback HTTP is allowed');
    return {
        clientId, clientSecret, publicUrl: new URL(publicUrl).origin, redirects: new Set(redirects),
        consentUser: env.OAUTH_CONSENT_USER || 'owner', consentSecret: env.OAUTH_CONSENT_SECRET || clientSecret
    };
}

function loopbackHost(host) {
    return ['localhost', '127.0.0.1', '::1', '[::1]'].includes(host);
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
        if (entries.size >= MAX_ENTRIES) throw new Error('Too many pending OAuth operations; try later');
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
        return value && sameSecret(value.id, this.config.consentUser) && sameSecret(value.secret, this.config.consentSecret);
    }

    validateAuthorization(query) {
        if (!sameSecret(query.client_id, this.config.clientId)) return 'invalid_client';
        if (query.response_type !== 'code') return 'unsupported_response_type';
        if (!this.config.redirects.has(query.redirect_uri)) return 'invalid_redirect_uri';
        if (query.code_challenge_method !== 'S256' || typeof query.code_challenge !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(query.code_challenge)) return 'invalid_pkce';
        if (query.state !== undefined && typeof query.state !== 'string') return 'invalid_state';
        if (query.scope !== undefined && query.scope !== 'mcp') return 'invalid_scope';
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
