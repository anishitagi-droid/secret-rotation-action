import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Octokit } from '@octokit/rest';
import type { Config } from '../src/config/schema.js';
import type { ActionContext } from '../src/github/context.js';
import type { RotationAdapter, CredentialReplacement, DetectionContext } from '../src/rotation/adapter.js';
import { UnsupportedRotationError } from '../src/rotation/adapter.js';
import type { DetectionMatch } from '../src/types.js';
import { ConfigSchema } from '../src/config/schema.js';

const fetchFileContentMock = vi.fn(async (_octokit: unknown, _ctx: unknown, _path: string) => 'file-contents');
const openRemediationPrMock = vi.fn(async (_octokit: unknown, _ctx: unknown, _finding: unknown, _content: string) => 'https://github.com/org/repo/pull/2');
const sendOwnerNotificationMock = vi.fn(async (_finding: unknown, _config: unknown, _to: string) => undefined);
const appendAuditRecordMock = vi.fn(async (_finding: unknown, _logPath: string) => undefined);
const resolveOwnerEmailMock = vi.fn(async (_octokit: unknown, _owner: string, _repo: string, _file: string, _config: unknown) => 'owner@example.com');

vi.mock('../src/github/prBot.js', () => ({
  fetchFileContent: (...args: Parameters<typeof fetchFileContentMock>) => fetchFileContentMock(...args),
  openRemediationPr: (...args: Parameters<typeof openRemediationPrMock>) => openRemediationPrMock(...args),
  fetchPullRequestDiff: vi.fn(),
}));
vi.mock('../src/notify/email.js', () => ({
  sendOwnerNotification: (...args: Parameters<typeof sendOwnerNotificationMock>) => sendOwnerNotificationMock(...args),
}));
vi.mock('../src/audit/log.js', () => ({
  appendAuditRecord: (...args: Parameters<typeof appendAuditRecordMock>) => appendAuditRecordMock(...args),
}));
vi.mock('../src/notify/ownerResolution.js', () => ({
  resolveOwnerEmail: (...args: Parameters<typeof resolveOwnerEmailMock>) => resolveOwnerEmailMock(...args),
}));

// Imported after the mocks above so index.ts picks up the mocked modules.
const { attemptRotation, processMatch } = await import('../src/index.js');

const CTX: ActionContext = { owner: 'org', repo: 'repo', pullNumber: 1, headSha: 'sha', headRef: 'feature-branch' };
const OCTOKIT = {} as unknown as Octokit;

const MATCH: DetectionMatch = {
  secretType: 'aws_access_key',
  provider: 'aws',
  matchedText: 'AKIAEXAMPLE1234567890',
  file: 'infra/creds.tf',
  line: 3,
  ruleId: 'aws-access-key-id',
  entropy: 3.9,
};

function baseConfig(overrides: Partial<Config> = {}): Config {
  return ConfigSchema.parse({
    ownerResolution: { fallbackEmail: 'fallback@example.com' },
    notification: { smtpHost: 'smtp.example.com', smtpUser: 'bot@example.com', fromAddress: 'bot@example.com' },
    ...overrides,
  });
}

const REPLACEMENT: CredentialReplacement = { ref: 'aws-secretsmanager:alice/access-key', rawSecretForDeployment: 'new-secret-value' };

interface FakeAdapterOptions {
  validated?: boolean | 'unknown';
  validateError?: Error;
  createError?: Error;
  deliverError?: Error;
  revokeError?: Error;
}

/** Tracks call order across all four adapter methods so ordering bugs (e.g. revoking before
 *  delivery succeeds) show up as assertion failures rather than passing silently. */
function fakeAdapter(options: FakeAdapterOptions, callOrder: string[]): RotationAdapter {
  return {
    provider: 'aws',
    validateCredential: vi.fn(async (_ctx: DetectionContext) => {
      callOrder.push('validate');
      if (options.validateError) throw options.validateError;
      return options.validated ?? true;
    }),
    createReplacementCredential: vi.fn(async (_ctx: DetectionContext) => {
      callOrder.push('create');
      if (options.createError) throw options.createError;
      return REPLACEMENT;
    }),
    deliverReplacementCredential: vi.fn(async (_ctx: DetectionContext, _r: CredentialReplacement) => {
      callOrder.push('deliver');
      if (options.deliverError) throw options.deliverError;
    }),
    revokeCredential: vi.fn(async (_ctx: DetectionContext) => {
      callOrder.push('revoke');
      if (options.revokeError) throw options.revokeError;
    }),
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  fetchFileContentMock.mockResolvedValue('file-contents');
  openRemediationPrMock.mockResolvedValue('https://github.com/org/repo/pull/2');
  resolveOwnerEmailMock.mockResolvedValue('owner@example.com');
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('attemptRotation', () => {
  it('skips rotation entirely when the credential is already confirmed inactive', async () => {
    const callOrder: string[] = [];
    const adapter = fakeAdapter({ validated: false }, callOrder);

    const outcome = await attemptRotation(OCTOKIT, CTX, baseConfig(), adapter, MATCH, 'auto-rotate', 'finding-1');

    expect(outcome.validated).toBe(false);
    expect(outcome.rotation).toEqual({
      rotated: false,
      newCredentialRef: '',
      oldCredentialRevoked: false,
      error: 'Credential already inactive; skipped rotation.',
    });
    expect(outcome.prUrl).toBeUndefined();
    expect(adapter.createReplacementCredential).not.toHaveBeenCalled();
    expect(openRemediationPrMock).not.toHaveBeenCalled();
  });

  it('delivers the new secret before revoking the old one, and opens the remediation PR, under auto-rotate', async () => {
    const callOrder: string[] = [];
    const adapter = fakeAdapter({ validated: true }, callOrder);

    const outcome = await attemptRotation(OCTOKIT, CTX, baseConfig(), adapter, MATCH, 'auto-rotate', 'finding-1');

    expect(callOrder).toEqual(['validate', 'create', 'deliver', 'revoke']);
    expect(outcome.rotation).toEqual({
      rotated: true,
      newCredentialRef: REPLACEMENT.ref,
      oldCredentialRevoked: true,
      error: undefined,
    });
    expect(outcome.prUrl).toBe('https://github.com/org/repo/pull/2');
    expect(openRemediationPrMock).toHaveBeenCalledTimes(1);
  });

  it('does NOT revoke the old credential and does NOT open a PR when delivery fails', async () => {
    const callOrder: string[] = [];
    const adapter = fakeAdapter({ validated: true, deliverError: new Error('vault unreachable') }, callOrder);

    const outcome = await attemptRotation(OCTOKIT, CTX, baseConfig(), adapter, MATCH, 'auto-rotate', 'finding-1');

    expect(callOrder).toEqual(['validate', 'create', 'deliver']);
    expect(adapter.revokeCredential).not.toHaveBeenCalled();
    expect(openRemediationPrMock).not.toHaveBeenCalled();
    expect(outcome.rotation?.rotated).toBe(false);
    expect(outcome.rotation?.error).toMatch(/could not be delivered/);
    expect(outcome.rotation?.error).toMatch(/vault unreachable/);
    expect(outcome.rotation?.error).toMatch(/was not revoked/);
  });

  it('does not revoke under propose-only, but still delivers and opens a PR', async () => {
    const callOrder: string[] = [];
    const adapter = fakeAdapter({ validated: true }, callOrder);

    const outcome = await attemptRotation(OCTOKIT, CTX, baseConfig(), adapter, MATCH, 'propose-only', 'finding-1');

    expect(callOrder).toEqual(['validate', 'create', 'deliver']);
    expect(adapter.revokeCredential).not.toHaveBeenCalled();
    expect(outcome.rotation).toEqual({
      rotated: true,
      newCredentialRef: REPLACEMENT.ref,
      oldCredentialRevoked: false,
      error: undefined,
    });
    expect(outcome.prUrl).toBe('https://github.com/org/repo/pull/2');
  });

  it('still opens a PR and records a revocation error when revoke fails after successful delivery', async () => {
    const callOrder: string[] = [];
    const adapter = fakeAdapter({ validated: true, revokeError: new Error('access denied') }, callOrder);

    const outcome = await attemptRotation(OCTOKIT, CTX, baseConfig(), adapter, MATCH, 'auto-rotate', 'finding-1');

    expect(outcome.rotation?.rotated).toBe(true);
    expect(outcome.rotation?.oldCredentialRevoked).toBe(false);
    expect(outcome.rotation?.error).toMatch(/Rotated but revocation failed/);
    expect(outcome.prUrl).toBe('https://github.com/org/repo/pull/2');
  });

  it('preserves "unknown" as the validated outcome instead of coercing it to true (regression test)', async () => {
    const callOrder: string[] = [];
    const adapter = fakeAdapter({ validated: 'unknown' }, callOrder);

    const outcome = await attemptRotation(OCTOKIT, CTX, baseConfig(), adapter, MATCH, 'auto-rotate', 'finding-1');

    // Rotation still proceeds when validity can't be confirmed either way...
    expect(outcome.rotation?.rotated).toBe(true);
    // ...but the audit trail must say "unknown", not claim the credential was confirmed live.
    expect(outcome.validated).toBe('unknown');
  });

  it('surfaces UnsupportedRotationError from createReplacementCredential without opening a PR', async () => {
    const callOrder: string[] = [];
    const adapter = fakeAdapter(
      { validated: true, createError: new UnsupportedRotationError('cannot rotate a bare secret value') },
      callOrder,
    );

    const outcome = await attemptRotation(OCTOKIT, CTX, baseConfig(), adapter, MATCH, 'auto-rotate', 'finding-1');

    expect(outcome.rotation?.rotated).toBe(false);
    expect(outcome.rotation?.error).toBe('cannot rotate a bare secret value');
    expect(openRemediationPrMock).not.toHaveBeenCalled();
  });
});

describe('processMatch', () => {
  it('records the real validateCredential outcome on the finding, not a hardcoded true (regression test)', async () => {
    const callOrder: string[] = [];
    const adapter = fakeAdapter({ validated: 'unknown' }, callOrder);
    const adapters = new Map([['aws', adapter]] as [string, RotationAdapter][]);

    const finding = await processMatch(OCTOKIT, CTX, baseConfig(), adapters, MATCH, 'unused-audit-log-path.jsonl');

    expect(finding.validated).toBe('unknown');
    expect(finding.rotation?.rotated).toBe(true);
    expect(sendOwnerNotificationMock).toHaveBeenCalledTimes(1);
    expect(appendAuditRecordMock).toHaveBeenCalledTimes(1);
    expect(appendAuditRecordMock.mock.calls[0]?.[0]).toBe(finding);
  });

  it('still notifies and audits when no adapter is registered for the provider, with validated left as "unknown"', async () => {
    const finding = await processMatch(OCTOKIT, CTX, baseConfig(), new Map(), MATCH, 'unused-audit-log-path.jsonl');

    expect(finding.rotation).toBeUndefined();
    expect(finding.validated).toBe('unknown');
    expect(sendOwnerNotificationMock).toHaveBeenCalledTimes(1);
    expect(appendAuditRecordMock).toHaveBeenCalledTimes(1);
  });

  it('does not attempt rotation at all under detect-only policy, even with an adapter registered', async () => {
    const callOrder: string[] = [];
    const adapter = fakeAdapter({ validated: true }, callOrder);
    const adapters = new Map([['aws', adapter]] as [string, RotationAdapter][]);
    const config = baseConfig({ policy: { default: 'detect-only' } } as Partial<Config>);

    const finding = await processMatch(OCTOKIT, CTX, config, adapters, MATCH, 'unused-audit-log-path.jsonl');

    expect(callOrder).toEqual([]);
    expect(finding.rotation).toBeUndefined();
    expect(finding.policy).toBe('detect-only');
  });

  it('still writes the audit record, with notified:false and the error captured, when the email send fails (regression test)', async () => {
    sendOwnerNotificationMock.mockRejectedValueOnce(new Error('getaddrinfo ENOTFOUND smtp.example.com'));
    const callOrder: string[] = [];
    const adapter = fakeAdapter({ validated: true }, callOrder);
    const adapters = new Map([['aws', adapter]] as [string, RotationAdapter][]);

    const finding = await processMatch(OCTOKIT, CTX, baseConfig(), adapters, MATCH, 'unused-audit-log-path.jsonl');

    expect(finding.notified).toBe(false);
    expect(finding.notificationError).toMatch(/ENOTFOUND smtp.example.com/);
    // The rotation itself already succeeded before the notification step ran, and that must
    // still be reflected and recorded even though the email failed afterward.
    expect(finding.rotation?.rotated).toBe(true);
    expect(appendAuditRecordMock).toHaveBeenCalledTimes(1);
    expect(appendAuditRecordMock.mock.calls[0]?.[0]).toBe(finding);
  });

  it('does not throw when appendAuditRecord itself fails, so a disk-write error for one finding cannot appear to the caller as a crash', async () => {
    appendAuditRecordMock.mockRejectedValueOnce(new Error('ENOSPC: no space left on device'));
    const callOrder: string[] = [];
    const adapter = fakeAdapter({ validated: true }, callOrder);
    const adapters = new Map([['aws', adapter]] as [string, RotationAdapter][]);

    const finding = await processMatch(OCTOKIT, CTX, baseConfig(), adapters, MATCH, 'unused-audit-log-path.jsonl');

    expect(finding.notified).toBe(true);
  });
});
