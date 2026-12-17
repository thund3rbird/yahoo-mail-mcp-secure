#!/usr/bin/env node
import { existsSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { YahooMail } from './src/mail.js';
import { createMcpServer } from './src/tools.js';
import { createApp } from './src/app.js';

export async function main() {
    if (existsSync('.env')) process.loadEnvFile('.env');
    const mail = new YahooMail();
    const mode = process.argv.includes('--sse') ? 'sse' : process.env.TRANSPORT_MODE || 'stdio';
    if (mode === 'stdio') {
        const server = createMcpServer(mail);
        await server.connect(new StdioServerTransport());
        return { close: () => server.close() };
    }
    if (mode !== 'sse') throw new Error('TRANSPORT_MODE must be stdio or sse');
    const state = createApp({ mail });
    const port = Number(process.env.PORT || 3000);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('PORT must be between 1 and 65535');
    const host = process.env.HOST || '127.0.0.1';
    const http = await new Promise((resolve, reject) => {
        const server = state.app.listen(port, host, () => resolve(server));
        server.once('error', reject);
    });
    console.error(`Yahoo Mail MCP listening at http://${host}:${port}`);
    return { close: () => { state.close(); return new Promise(resolve => http.close(resolve)); } };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
    main().then(service => {
        for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => { Promise.resolve(service.close()).finally(() => process.exit(0)); });
    }).catch(error => {
        console.error(`Yahoo Mail MCP: ${error.message}`);
        process.exitCode = 1;
    });
}
