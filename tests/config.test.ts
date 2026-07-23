import { describe, expect, it } from 'vitest';
import { ConfigSchema } from '../src/config/schema.js';
import { resolvePolicy } from '../src/config/load.js';

const baseValidConfig = {
  ownerResolution: { fallbackEmail: 'security@example.com' },
  notification: { smtpHost: 'smtp.example.com', smtpUser: 'bot@example.com', fromAddress: 'bot@example.com' },
};

describe('ConfigSchema', () => {
  it('applies defaults when only required fields are provided', () => {
    const result = ConfigSchema.parse(baseValidConfig);
    expect(result.policy.default).toBe('propose-only');
    expect(result.notification.smtpPort).toBe(587);
    expect(result.allowlistPath).toBe('.secretscanignore');
    expect(result.azureAppMap).toEqual({});
  });

  it('rejects an invalid rotation policy value', () => {
    const result = ConfigSchema.safeParse({
      ...baseValidConfig,
      policy: { default: 'rotate-immediately-no-questions' },
    });
    expect(result.success).toBe(false);
  });

  it('rejects a malformed fallback email', () => {
    const result = ConfigSchema.safeParse({
      ...baseValidConfig,
      ownerResolution: { fallbackEmail: 'not-an-email' },
    });
    expect(result.success).toBe(false);
  });

  it('accepts a per-secret-type policy override', () => {
    const result = ConfigSchema.parse({
      ...baseValidConfig,
      policy: { default: 'detect-only', aws_access_key: 'auto-rotate' },
    });
    expect(result.policy.aws_access_key).toBe('auto-rotate');
    expect(result.policy.gcp_service_account_key).toBeUndefined();
  });
});

describe('resolvePolicy', () => {
  it('falls back to the default policy when no per-type override exists', () => {
    const config = ConfigSchema.parse({ ...baseValidConfig, policy: { default: 'propose-only' } });
    expect(resolvePolicy(config, 'azure_client_secret')).toBe('propose-only');
  });

  it('uses the per-type override when present', () => {
    const config = ConfigSchema.parse({
      ...baseValidConfig,
      policy: { default: 'propose-only', aws_access_key: 'auto-rotate' },
    });
    expect(resolvePolicy(config, 'aws_access_key')).toBe('auto-rotate');
  });
});
