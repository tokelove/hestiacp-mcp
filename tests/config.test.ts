import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { loadConfig, summarizeServer, validateApiUrl } from '../src/config.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'hestiacp-mcp-cfg-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('config loading', () => {
  it('loads multi-server servers.json with env: secret indirection and fail-closed defaults', () => {
    const dir = makeTempDir();
    const cfgPath = path.join(dir, 'servers.json');
    writeFileSync(
      cfgPath,
      JSON.stringify({
        defaultServer: 'panel1',
        servers: {
          panel1: {
            transport: 'api',
            url: 'https://panel1.example.com:8083/',
            accessKey: 'env:PANEL1_KEY',
            secretKey: 'env:PANEL1_SECRET',
          },
          panel2: {
            transport: 'ssh',
            host: 'panel2.example.com',
            user: 'hestia-mcp',
            mode: 'write',
          },
        },
      }),
      'utf8',
    );

    const loaded = loadConfig(
      {
        HESTIACP_SERVERS_FILE: cfgPath,
        PANEL1_KEY: 'my-access-key',
        PANEL1_SECRET: 'my-secret-key',
      },
      dir,
    );

    expect(loaded.defaultServer).toBe('panel1');
    expect(loaded.servers.size).toBe(2);

    const panel1 = loaded.servers.get('panel1')!;
    expect(panel1.transport).toBe('api');
    expect(panel1.mode).toBe('readonly');
    expect(panel1.protectAdmin).toBe(true);
    if (panel1.transport === 'api') {
      expect(panel1.url).toBe('https://panel1.example.com:8083');
      expect(panel1.accessKey).toBe('my-access-key');
      expect(panel1.secretKey).toBe('my-secret-key');
      expect(panel1.allowSelfSignedTls).toBe(false);
    }

    const panel2 = loaded.servers.get('panel2')!;
    expect(panel2.transport).toBe('ssh');
    expect(panel2.mode).toBe('write');
    if (panel2.transport === 'ssh') {
      expect(panel2.useSudo).toBe(true);
      expect(panel2.strictHostKeyChecking).toBe('yes');
    }

    // Ensure summary never leaks API secrets
    const summary = JSON.stringify(summarizeServer(panel1));
    expect(summary).not.toContain('my-access-key');
    expect(summary).not.toContain('my-secret-key');
  });

  it('fails closed when env: reference is missing', () => {
    const dir = makeTempDir();
    const cfgPath = path.join(dir, 'servers.json');
    writeFileSync(
      cfgPath,
      JSON.stringify({
        servers: {
          panel1: {
            transport: 'api',
            url: 'https://panel1.example.com:8083',
            accessKey: 'env:MISSING_KEY',
            secretKey: 'secret',
          },
        },
      }),
    );

    expect(() => loadConfig({ HESTIACP_SERVERS_FILE: cfgPath }, dir)).toThrow(/MISSING_KEY/);
  });

  it('supports single-server env var fallback for API and SSH', () => {
    const apiCfg = loadConfig(
      {
        HESTIACP_SERVER_NAME: 'panel1',
        HESTIACP_URL: 'https://panel1.example.com:8083',
        HESTIACP_ACCESS_KEY: 'ak',
        HESTIACP_SECRET_KEY: 'sk',
      },
      '/nonexistent',
    );
    expect(apiCfg.defaultServer).toBe('panel1');
    expect(apiCfg.servers.get('panel1')?.mode).toBe('readonly');

    const sshCfg = loadConfig(
      {
        HESTIACP_SSH_HOST: 'panel2.example.com',
        HESTIACP_SSH_USER: 'hestia-mcp',
        HESTIACP_MODE: 'write',
      },
      '/nonexistent',
    );
    expect(sshCfg.servers.get('default')?.transport).toBe('ssh');
    expect(sshCfg.servers.get('default')?.mode).toBe('write');
  });

  it('rejects insecure non-loopback HTTP URLs and embedded credentials', () => {
    expect(() => validateApiUrl('http://panel1.example.com:8083', true)).toThrow(/loopback/);
    expect(() => validateApiUrl('https://user:pass@panel1.example.com:8083', false)).toThrow(
      /credentials/,
    );
    expect(validateApiUrl('http://127.0.0.1:8083/', true)).toBe('http://127.0.0.1:8083');
  });

  it('rejects SSH host option injection', () => {
    expect(() =>
      loadConfig({ HESTIACP_SSH_HOST: '-oProxyCommand=evil' }, '/nonexistent'),
    ).toThrow(/Invalid SSH host/);
  });
});
