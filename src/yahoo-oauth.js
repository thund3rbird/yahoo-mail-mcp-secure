import { createHash, randomBytes } from 'node:crypto';

export const AUTH_URL = 'https://api.login.yahoo.com/oauth2/request_auth';
export const TOKEN_URL = 'https://api.login.yahoo.com/oauth2/get_token';

const control = /[\u0000-\u001f\u007f]/;

function setting(env, name) {
    const value = env[name];
    return typeof value === 'string' && value.trim() && !control.test(value) ? value.trim() : '';
}

function config(env) {
    const clientId = setting(env, 'YAHOO_OAUTH_CLIENT_ID');
    if (!clientId) throw new Error('YAHOO_OAUTH_CLIENT_ID must be set');
    return {
        clientId,
        clientSecret: setting(env, 'YAHOO_OAUTH_CLIENT_SECRET'),
        redirectUri: setting(env, 'YAHOO_OAUTH_REDIRECT_URI') || 'https://127.0.0.1',
        scope: setting(env, 'YAHOO_OAUTH_SCOPE') || 'mail-w'
    };
}

async function tokenRequest(fetchImpl, params) {
    let response;
    try {
        response = await fetchImpl(TOKEN_URL, {
            method: 'POST',
            headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
            body: new URLSearchParams(params).toString(),
            signal: AbortSignal.timeout(15000)
        });
    } catch {
        throw new Error('Yahoo OAuth token request failed: network error');
    }
    let data = null;
    try {
        data = await response.json();
    } catch { /* handled below */ }
    if (!response.ok || !data || typeof data.access_token !== 'string' || !data.access_token || control.test(data.access_token)) {
        const reason = typeof data?.error === 'string' ? data.error.replace(/[^\w .-]/g, '').slice(0, 60) : `HTTP ${response.status}`;
        throw new Error(`Yahoo OAuth token request failed: ${reason}`);
    }
    const refreshToken = typeof data.refresh_token === 'string' && data.refresh_token && !control.test(data.refresh_token) ? data.refresh_token : null;
    const expiresIn = Number.isFinite(Number(data.expires_in)) && Number(data.expires_in) > 0 ? Number(data.expires_in) : 3600;
    return { accessToken: data.access_token, refreshToken, expiresIn };
}

export function refreshAccessToken(env, refreshToken, fetchImpl = globalThis.fetch) {
    const { clientId, clientSecret, redirectUri } = config(env);
    const params = { grant_type: 'refresh_token', client_id: clientId, refresh_token: refreshToken, redirect_uri: redirectUri };
    if (clientSecret) params.client_secret = clientSecret;
    return tokenRequest(fetchImpl, params);
}

export function buildYahooAuthRequest(env = process.env) {
    const { clientId, redirectUri, scope } = config(env);
    const verifier = randomBytes(48).toString('base64url');
    const state = randomBytes(24).toString('base64url');
    const url = new URL(AUTH_URL);
    url.search = new URLSearchParams({
        client_id: clientId, redirect_uri: redirectUri, response_type: 'code', scope, state,
        code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256'
    }).toString();
    return { url: url.toString(), state, verifier };
}

export async function exchangeYahooAuthCode(input, request, env = process.env, fetchImpl = globalThis.fetch) {
    const { clientId, clientSecret, redirectUri } = config(env);
    const text = String(input || '').trim();
    let code = text;
    if (/^https?:\/\//i.test(text)) {
        const params = new URL(text).searchParams;
        if (params.get('error')) throw new Error(`Yahoo authorization failed: ${params.get('error')}${params.get('error_description') ? ` (${params.get('error_description')})` : ''}`);
        if (params.get('state') !== request.state) throw new Error('OAuth state mismatch; start the login again');
        code = params.get('code') || '';
    } else if (redirectUri !== 'oob') {
        throw new Error('Paste the full redirected URL (including state) unless YAHOO_OAUTH_REDIRECT_URI=oob');
    }
    if (!code) throw new Error('No authorization code found');
    const params = { grant_type: 'authorization_code', client_id: clientId, redirect_uri: redirectUri, code, code_verifier: request.verifier };
    if (clientSecret) params.client_secret = clientSecret;
    const { accessToken, refreshToken, expiresIn } = await tokenRequest(fetchImpl, params);
    if (!refreshToken) throw new Error('Yahoo did not return a refresh token');
    return { refreshToken, accessToken, expiresIn };
}

export class YahooTokens {
    constructor(env, fetchImpl, now = Date.now) {
        this.env = env;
        this.fetchImpl = fetchImpl;
        this.now = now;
        this.refreshToken = setting(env, 'YAHOO_OAUTH_REFRESH_TOKEN');
        this.cached = null;
        this.refreshing = null;
    }

    async get() {
        if (this.cached && this.cached.expires - 30000 > this.now()) return this.cached.accessToken;
        this.refreshing ??= refreshAccessToken(this.env, this.refreshToken, this.fetchImpl).then(result => {
            this.cached = { accessToken: result.accessToken, expires: this.now() + result.expiresIn * 1000 };
            if (result.refreshToken) this.refreshToken = result.refreshToken;
            return result.accessToken;
        }).finally(() => { this.refreshing = null; });
        return this.refreshing;
    }
}
