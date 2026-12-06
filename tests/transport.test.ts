import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import type { ApiServerConfig, SshServerConfig } from '../src/config.js';
import { buildSshArgv, executeViaApi, executeViaSsh } from '../src/transport.js';

const serversToClose: http.Server[] = [];

async function startMockApi(
  handler: (req: http.IncomingMessage, body: string, res: http.ServerResponse) => void,
): Promise<string> {
  const srv = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => handler(req, Buffer.concat(chunks).toString('utf8'), res));
  });
  serversToClose.push(srv);
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const addr = srv.address() as AddressInfo;
  return `http://127.0.0.1:${addr.port}`;
}

afterEach(async () => {
  while (serversToClose.length > 0) {
    const srv = serversToClose.pop()!;
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

describe('REST API transport', () => {
  it('posts JSON with access_key/secret_key and parses Hestia-Exit-Code on 200, 204, and errors', async () => {
    let seenPayload: Record<string, string> = {};
    const baseUrl = await startMockApi((req, body, res) => {
      expect(req.url).toBe('/api/');
      seenPayload = JSON.parse(body) as Record<string, string>;
      if (seenPayload.cmd === 'v-list-sys-info') {
        res.writeHead(200, { 'Hestia-Exit-Code': '0', 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ panel1: { HESTIA: '1.9.4' } }));
        return;
      }
      if (seenPayload.cmd === 'v-purge-nginx-cache') {
        res.writeHead(204, { 'Hestia-Exit-Code': '0' });
        res.end();
        return;
      }
      res.writeHead(404, { 'Hestia-Exit-Code': '3' });
      res.end("Error: user ghost doesn't exist (leaked sk-123456)");
    });

    const cfg: ApiServerConfig = {
      id: 'panel1',
      transport: 'api',
      url: baseUrl,
      accessKey: 'ak-123456',
      secretKey: 'sk-123456',
      allowSelfSignedTls: false,
      allowInsecureHttp: true,
      mode: 'write',
      protectAdmin: true,
      timeoutMs: 5_000,
      longRunningTimeoutMs: 10_000,
      maxOutputBytes: 65_536,
    };

    const okRes = await executeViaApi(cfg, {
      command: 'v-list-sys-info',
      args: ['json'],
      timeoutMs: 5_000,
      maxOutputBytes: 65_536,
      extraSecrets: [],
    });
    expect(okRes.exitCode).toBe(0);
    expect(seenPayload).toEqual({
      access_key: 'ak-123456',
      secret_key: 'sk-123456',
      returncode: 'no',
      cmd: 'v-list-sys-info',
      arg1: 'json',
    });
    expect(JSON.parse(okRes.stdout)).toEqual({ panel1: { HESTIA: '1.9.4' } });

    const emptyRes = await executeViaApi(cfg, {
      command: 'v-purge-nginx-cache',
      args: ['alice', 'example.com'],
      timeoutMs: 5_000,
      maxOutputBytes: 65_536,
      extraSecrets: [],
    });
    expect(emptyRes.exitCode).toBe(0);
    expect(emptyRes.stdout).toBe('');

    const errRes = await executeViaApi(cfg, {
      command: 'v-list-user',
      args: ['ghost', 'json'],
      timeoutMs: 5_000,
      maxOutputBytes: 65_536,
      extraSecrets: [],
    });
    expect(errRes.exitCode).toBe(3);
    expect(errRes.stderr).toContain('[REDACTED]');
    expect(errRes.stderr).not.toContain('sk-123456');
  });

  it('fails closed when HTTP 200 lacks Hestia-Exit-Code header', async () => {
    const baseUrl = await startMockApi((_req, _body, res) => {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html>Login page</html>');
    });

    const cfg: ApiServerConfig = {
      id: 'panel1',
      transport: 'api',
      url: baseUrl,
      accessKey: 'ak-123456',
      secretKey: 'sk-123456',
      allowSelfSignedTls: false,
      allowInsecureHttp: true,
      mode: 'readonly',
      protectAdmin: true,
      timeoutMs: 5_000,
      longRunningTimeoutMs: 10_000,
      maxOutputBytes: 65_536,
    };

    await expect(
      executeViaApi(cfg, {
        command: 'v-list-sys-info',
        args: ['json'],
        timeoutMs: 5_000,
        maxOutputBytes: 65_536,
        extraSecrets: [],
      }),
    ).rejects.toThrow(/Hestia-Exit-Code/);
  });
});

describe('SSH transport', () => {
  it('builds hardened OpenSSH argv and executes only /usr/local/hestia/bin/v-* with sudo -n', async () => {
    const cfg: SshServerConfig = {
      id: 'panel2',
      transport: 'ssh',
      host: 'panel2.example.com',
      user: 'hestia-mcp',
      port: 2222,
      identityFile: '/home/user/.ssh/id_ed25519',
      knownHostsFile: '/home/user/.ssh/known_hosts',
      useSudo: true,
      strictHostKeyChecking: 'yes',
      binDir: '/usr/local/hestia/bin',
      mode: 'readonly',
      protectAdmin: true,
      timeoutMs: 10_000,
      longRunningTimeoutMs: 60_000,
      maxOutputBytes: 65_536,
    };

    let capturedFile = '';
    let capturedArgs: readonly string[] = [];

    const res = await executeViaSsh(
      cfg,
      {
        command: 'v-list-web-domain',
        args: ['alice', 'example.com', 'json'],
        timeoutMs: 10_000,
        maxOutputBytes: 65_536,
        extraSecrets: [],
      },
      async (file, args) => {
        capturedFile = file;
        capturedArgs = args;
        return { exitCode: 0, stdout: '{"example.com": {}}', stderr: '', truncated: false };
      },
    );

    expect(res.exitCode).toBe(0);
    expect(capturedFile).toBe('ssh');
    expect(capturedArgs).toContain('BatchMode=yes');
    expect(capturedArgs).toContain('StrictHostKeyChecking=yes');
    expect(capturedArgs).toContain('IdentitiesOnly=yes');
    expect(capturedArgs).toContain('-p');
    expect(capturedArgs).toContain('2222');
    expect(capturedArgs.slice(-3)).toEqual([
      '--',
      'hestia-mcp@panel2.example.com',
      "sudo -n /usr/local/hestia/bin/v-list-web-domain 'alice' 'example.com' 'json'",
    ]);

    // Also supports ssh config host aliases without explicit user/port
    const aliasArgv = buildSshArgv(
      { ...cfg, user: undefined, port: undefined, identityFile: undefined, knownHostsFile: undefined },
      'sudo -n /usr/local/hestia/bin/v-list-sys-info \'json\'',
      5_000,
    );
    expect(aliasArgv.slice(-2)).toEqual([
      'panel2.example.com',
      "sudo -n /usr/local/hestia/bin/v-list-sys-info 'json'",
    ]);
  });
});
