import { readFile } from 'node:fs/promises';
import { load } from 'js-yaml';
import { ConfigSchema, type Config } from './schema.js';
import type { RotationPolicy, SecretType } from '../types.js';

function isEnoent(error: unknown): boolean {
  return typeof error === 'object' && error !== null && (error as NodeJS.ErrnoException).code === 'ENOENT';
}

export async function loadConfig(path: string): Promise<Config> {
  const raw = await readFile(path, 'utf8');
  const parsed: unknown = load(raw);
  const result = ConfigSchema.safeParse(parsed);
  if (!result.success) {
    const issues = result.error.issues.map((issue) => `${issue.path.join('.')}: ${issue.message}`).join('; ');
    throw new Error(`Invalid config at "${path}": ${issues}`);
  }
  return result.data;
}

/** Reads `.secretscanignore`-style files: one allowlisted value/substring per line, `#` comments, blank lines ignored. */
export async function loadAllowlist(path: string): Promise<string[]> {
  try {
    const raw = await readFile(path, 'utf8');
    return raw
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line.length > 0 && !line.startsWith('#'));
  } catch (error) {
    if (isEnoent(error)) return [];
    throw error;
  }
}

/** Resolves the effective rotation policy for a secret type, falling back to the configured default. */
export function resolvePolicy(config: Config, secretType: SecretType): RotationPolicy {
  return config.policy[secretType] ?? config.policy.default;
}
