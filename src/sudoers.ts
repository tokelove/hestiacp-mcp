import { COMMAND_CATALOG } from './catalog.js';
import { DEFAULT_HESTIA_BIN_DIR, type AccessMode } from './config.js';
import { isRiskAllowedForMode } from './security.js';

const USER_REGEX = /^[a-zA-Z_][a-zA-Z0-9._-]{0,31}$/;

/**
 * Generates a minimal /etc/sudoers.d/hestiacp-mcp policy containing ONLY
 * native /usr/local/hestia/bin/v-* commands allowed for the requested mode.
 */
export function generateSudoers(options: {
  readonly user?: string;
  readonly mode?: AccessMode;
  readonly binDir?: string;
} = {}): string {
  const user = (options.user ?? 'hestia-mcp').trim();
  if (!USER_REGEX.test(user)) {
    throw new Error(`Invalid Linux username "${user}".`);
  }
  const mode = options.mode ?? 'readonly';
  const binDir = (options.binDir ?? DEFAULT_HESTIA_BIN_DIR).replace(/\/+$/, '');

  const lines: string[] = [
    `# Minimal native HestiaCP sudoers for ${user} (mode=${mode})`,
    '# Install as /etc/sudoers.d/hestiacp-mcp (chmod 0440) and validate with:',
    '#   visudo -cf /etc/sudoers.d/hestiacp-mcp',
    '#',
    '# Contains ONLY native /usr/local/hestia/bin/v-* commands (zero shell/OS utilities).',
    '',
  ];

  for (const cmd of COMMAND_CATALOG) {
    if (!isRiskAllowedForMode(cmd.risk, mode)) continue;
    const tokens = cmd.usage.trim().split(/\s+/).slice(1);
    const hasArgs = tokens.length > 0;
    const onlyFormat = tokens.length === 1 && tokens[0] === '[FORMAT]';

    if (!hasArgs) {
      lines.push(`${user} ALL=(root) NOPASSWD: ${binDir}/${cmd.name} ""`);
    } else if (onlyFormat) {
      lines.push(`${user} ALL=(root) NOPASSWD: ${binDir}/${cmd.name} json`);
    } else {
      lines.push(`${user} ALL=(root) NOPASSWD: ${binDir}/${cmd.name} *`);
    }
  }

  return `${lines.join('\n')}\n`;
}
