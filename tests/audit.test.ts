import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { appendAuditRecord } from '../src/audit/log.js';
import type { Finding } from '../src/types.js';

const SECRET_VALUE = 'AKIA1234567890ABCDEF-super-secret-do-not-log-me';

let workDir: string;
let logPath: string;

beforeEach(async () => {
  workDir = await mkdtemp(join(tmpdir(), 'audit-log-test-'));
  logPath = join(workDir, 'audit.jsonl');
});

afterEach(async () => {
  await rm(workDir, { recursive: true, force: true });
});

function finding(): Finding {
  return {
    id: 'finding-1',
    match: {
      secretType: 'aws_access_key',
      provider: 'aws',
      matchedText: SECRET_VALUE,
      file: 'settings.py',
      line: 12,
      ruleId: 'aws-access-key-id',
      entropy: 4.0,
    },
    policy: 'auto-rotate',
    validated: true,
    rotation: { rotated: true, newCredentialRef: 'aws-secretsmanager:alice/access-key', oldCredentialRevoked: true },
    prUrl: 'https://github.com/org/repo/pull/42',
    ownerEmail: 'owner@example.com',
    notified: true,
    detectedAt: '2026-07-21T00:00:00.000Z',
  };
}

describe('appendAuditRecord', () => {
  it('never writes the raw matched secret value to the log', async () => {
    await appendAuditRecord(finding(), logPath);
    const content = await readFile(logPath, 'utf8');
    expect(content).not.toContain(SECRET_VALUE);
  });

  it('still records enough metadata to investigate the finding', async () => {
    await appendAuditRecord(finding(), logPath);
    const record = JSON.parse((await readFile(logPath, 'utf8')).trim()) as Record<string, unknown>;
    expect(record).toMatchObject({
      id: 'finding-1',
      secretType: 'aws_access_key',
      provider: 'aws',
      file: 'settings.py',
      line: 12,
      rotated: true,
      oldCredentialRevoked: true,
      prUrl: 'https://github.com/org/repo/pull/42',
    });
  });

  it('appends rather than overwrites across multiple findings', async () => {
    await appendAuditRecord(finding(), logPath);
    await appendAuditRecord({ ...finding(), id: 'finding-2' }, logPath);
    const lines = (await readFile(logPath, 'utf8')).trim().split('\n');
    expect(lines).toHaveLength(2);
    expect(JSON.parse(lines[0] ?? '{}').id).toBe('finding-1');
    expect(JSON.parse(lines[1] ?? '{}').id).toBe('finding-2');
  });

  it('produces valid JSON per line even when rotation is absent', async () => {
    const { rotation: _rotation, ...withoutRotation } = finding();
    await appendAuditRecord(withoutRotation as Finding, logPath);
    const record = JSON.parse((await readFile(logPath, 'utf8')).trim()) as Record<string, unknown>;
    expect(record.rotated).toBe(false);
    expect(record.oldCredentialRevoked).toBe(false);
  });
});
