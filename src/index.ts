#!/usr/bin/env node

import { readFileSync } from 'node:fs';
import { StdioServerTransport } from '@modelcontextprotocol/server/stdio';
import { ACCESS_MODES, loadConfig, summarizeServer, type AccessMode } from './config.js';
import { HestiaExecutor } from './executor.js';
import { createHestiaServer } from './server.js';
import { generateSudoers } from './sudoers.js';

function readVersion(): string {
  try {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as {
      version?: string;
    };
    return pkg.version ?? '0.1.0';
  } catch {
    return '0.1.0';
  }
}

function parseFlag(argv: readonly string[], name: string): string | undefined {
  const idx = argv.indexOf(name);
  if (idx >= 0 && idx + 1 < argv.length) {
    return argv[idx + 1];
  }
  const prefix = `${name}=`;
  const eq = argv.find((a) => a.startsWith(prefix));
  return eq ? eq.slice(prefix.length) : undefined;
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);

  if (argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(
      [
        'hestiacp-mcp — Lightweight, native, multi-server MCP server for HestiaCP',
        '',
        'Usage:',
        '  hestiacp-mcp                                       Start MCP server over stdio',
        '  hestiacp-mcp --check                               Validate config and list servers',
        '  hestiacp-mcp --print-sudoers [--user U] [--mode M] Print minimal v-* sudoers policy',
        '',
        'Modes: readonly (default) | write | full',
      ].join('\n') + '\n',
    );
    return;
  }

  if (argv.includes('--print-sudoers')) {
    const user = parseFlag(argv, '--user') ?? 'hestia-mcp';
    const rawMode = (parseFlag(argv, '--mode') ?? 'readonly').trim().toLowerCase();
    if (!ACCESS_MODES.includes(rawMode as AccessMode)) {
      throw new Error(`Invalid --mode "${rawMode}". Expected: ${ACCESS_MODES.join(', ')}.`);
    }
    const binDir = parseFlag(argv, '--bin-dir');
    process.stdout.write(
      generateSudoers({ user, mode: rawMode as AccessMode, ...(binDir ? { binDir } : {}) }),
    );
    return;
  }

  const config = loadConfig();

  if (argv.includes('--check')) {
    const summary = {
      ok: true,
      source: config.source,
      defaultServer: config.defaultServer,
      servers: [...config.servers.values()].map(summarizeServer),
    };
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
    return;
  }

  const executor = new HestiaExecutor(config);
  const mcpServer = createHestiaServer(executor, readVersion());
  const transport = new StdioServerTransport();
  await mcpServer.connect(transport);
}

main().catch((err) => {
  const msg = err instanceof Error ? err.message : String(err);
  process.stderr.write(`[hestiacp-mcp] ${msg}\n`);
  process.exit(1);
});
