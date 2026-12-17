#!/usr/bin/env node
import { existsSync, realpathSync } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';
import { createInterface } from 'node:readline/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { YahooMail } from './src/mail.js';
import { buildYahooAuthRequest, exchangeYahooAuthCode } from './src/yahoo-oauth.js';
import { createMcpServer } from './src/tools.js';
import { createApp } from './src/app.js';

export async function saveRefreshToken(envFile, token) {
    const line = `YAHOO_OAUTH_REFRESH_TOKEN=${token}`;
    let text = existsSync(envFile) ? await readFile(envFile, 'utf8') : '';
    text = /^YAHOO_OAUTH_REFRESH_TOKEN=.*$/m.test(text) ? text.replace(/^YAHOO_OAUTH_REFRESH_TOKEN=.*$/m, () => line) : `${text}${text && !text.endsWith('\n') ? '\n' : ''}${line}\n`;
    await writeFile(envFile, text, { mode: 0o600 });
}

async function authenticate(envFile) {
    const request = buildYahooAuthRequest(process.env);
    console.error(`Open this URL, approve access, then paste the full redirected URL (or the code):\n\n${request.url}\n`);
    const rl = createInterface({ input: process.stdin, output: process.stderr });
    let answer;
    try {
        answer = await rl.question('Redirected URL or code: ');
    } finally {
        rl.close();
    }
    const { refreshToken } = await exchangeYahooAuthCode(answer, request, process.env);
    await saveRefreshToken(envFile, refreshToken);
    console.error(`Saved YAHOO_OAUTH_REFRESH_TOKEN to ${envFile}`);
    return { close() {} };
}

export async function main() {
    const envFile = fileURLToPath(new URL('.env', import.meta.url));
    if (existsSync(envFile)) process.loadEnvFile(envFile);
    if (process.argv.includes('--auth')) return authenticate(envFile);
    const mail = new YahooMail();
    const mode = process.argv.includes('--sse') ? 'sse' : process.env.TRANSPORT_MODE || 'stdio';
    if (mode === 'stdio') {
        const server = createMcpServer(mail);
        await server.connect(new StdioServerTransport());
        return { close: () => server.close() };
    }
    if (mode !== 'sse') throw new Error('TRANSPORT_MODE must be stdio or sse');
    const rawPort = process.env.PORT || '3000';
    const port = /^\d+$/.test(rawPort) ? Number(rawPort) : NaN;
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('PORT must be an integer between 1 and 65535');
    const state = createApp({ mail });
    const host = process.env.HOST || '127.0.0.1';
    const http = await new Promise((resolve, reject) => {
        const server = state.app.listen(port, host, () => resolve(server));
        server.once('error', reject);
    });
    console.error(`Yahoo Mail MCP listening at http://${host.includes(':') && !host.startsWith('[') ? `[${host}]` : host}:${port}`);
    return { close: () => { state.close(); return new Promise(resolve => http.close(resolve)); } };
}

function isEntrypoint() {
    if (!process.argv[1]) return false;
    if (pathToFileURL(process.argv[1]).href === import.meta.url) return true;
    try {
        return pathToFileURL(realpathSync(process.argv[1])).href === pathToFileURL(realpathSync(fileURLToPath(import.meta.url))).href;
    } catch {
        return false;
    }
}

if (isEntrypoint()) {
    main().then(service => {
        for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => { Promise.resolve(service.close()).finally(() => process.exit(0)); });
    }).catch(error => {
        console.error(`Yahoo Mail MCP: ${error.message}`);
        process.exitCode = 1;
    });
}
