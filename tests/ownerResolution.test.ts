import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mkdtemp, writeFile, mkdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Octokit } from '@octokit/rest';
import { ConfigSchema, type Config } from '../src/config/schema.js';
import { resolveOwnerEmail } from '../src/notify/ownerResolution.js';

const originalCwd = process.cwd();
let workDir: string;

beforeEach(async () => {
  workDir = await mkdtemp(join(tmpdir(), 'owner-resolution-test-'));
  process.chdir(workDir);
});

afterEach(async () => {
  process.chdir(originalCwd);
  await rm(workDir, { recursive: true, force: true });
});

function baseConfig(overrides: Partial<Config['ownerResolution']> = {}): Config {
  return ConfigSchema.parse({
    ownerResolution: { fallbackEmail: 'fallback@example.com', ...overrides },
    notification: { smtpHost: 'smtp.example.com', smtpUser: 'bot@example.com', fromAddress: 'bot@example.com' },
  });
}

function fakeOctokit(commitEmail: string | undefined): Octokit {
  return {
    rest: {
      repos: {
        listCommits: async () => ({ data: [{ commit: { author: { email: commitEmail } } }] }),
      },
    },
  } as unknown as Octokit;
}

describe('resolveOwnerEmail', () => {
  it('resolves via CODEOWNERS when a matching pattern lists an email address', async () => {
    await mkdir('.github', { recursive: true });
    await writeFile('.github/CODEOWNERS', 'infra/aws/* infra-owner@example.com\n');

    const email = await resolveOwnerEmail(fakeOctokit(undefined), 'org', 'repo', 'infra/aws/keys.tf', baseConfig());
    expect(email).toBe('infra-owner@example.com');
  });

  it('prefers .github/CODEOWNERS over a root CODEOWNERS when both exist, matching GitHub\'s own precedence', async () => {
    await mkdir('.github', { recursive: true });
    await writeFile('.github/CODEOWNERS', 'infra/aws/* github-dir-owner@example.com\n');
    await writeFile('CODEOWNERS', 'infra/aws/* root-owner@example.com\n');

    const email = await resolveOwnerEmail(fakeOctokit(undefined), 'org', 'repo', 'infra/aws/keys.tf', baseConfig());
    expect(email).toBe('github-dir-owner@example.com');
  });

  it('prefers a root CODEOWNERS over docs/CODEOWNERS when both exist', async () => {
    await mkdir('docs', { recursive: true });
    await writeFile('docs/CODEOWNERS', 'infra/aws/* docs-owner@example.com\n');
    await writeFile('CODEOWNERS', 'infra/aws/* root-owner@example.com\n');

    const email = await resolveOwnerEmail(fakeOctokit(undefined), 'org', 'repo', 'infra/aws/keys.tf', baseConfig());
    expect(email).toBe('root-owner@example.com');
  });

  it('uses the LAST matching CODEOWNERS rule, matching GitHub semantics', async () => {
    await writeFile('CODEOWNERS', ['infra/* broad-owner@example.com', 'infra/aws/* specific-owner@example.com'].join('\n'));

    const email = await resolveOwnerEmail(fakeOctokit(undefined), 'org', 'repo', 'infra/aws/keys.tf', baseConfig());
    expect(email).toBe('specific-owner@example.com');
  });

  it('skips CODEOWNERS entries that are GitHub handles, not emails, and falls through', async () => {
    await writeFile('CODEOWNERS', 'infra/aws/* @some-github-handle\n');

    const email = await resolveOwnerEmail(
      fakeOctokit(undefined),
      'org',
      'repo',
      'infra/aws/keys.tf',
      baseConfig({ strategy: ['codeowners'] }),
    );
    expect(email).toBe('fallback@example.com');
  });

  it('falls back to the static map when CODEOWNERS does not match', async () => {
    await writeFile('.secret-owners.yml', "'infra/gcp/*': ['gcp-owner@example.com']\n");

    const email = await resolveOwnerEmail(
      fakeOctokit(undefined),
      'org',
      'repo',
      'infra/gcp/key.json',
      baseConfig({ strategy: ['codeowners', 'static-map'] }),
    );
    expect(email).toBe('gcp-owner@example.com');
  });

  it('falls back to git blame, extracting the commit author email', async () => {
    const email = await resolveOwnerEmail(
      fakeOctokit('blame-author@example.com'),
      'org',
      'repo',
      'random/file.txt',
      baseConfig({ strategy: ['git-blame'] }),
    );
    expect(email).toBe('blame-author@example.com');
  });

  it('does not treat a GitHub noreply address from git blame as deliverable', async () => {
    const email = await resolveOwnerEmail(
      fakeOctokit('12345+someuser@users.noreply.github.com'),
      'org',
      'repo',
      'random/file.txt',
      baseConfig({ strategy: ['git-blame'] }),
    );
    expect(email).toBe('fallback@example.com');
  });

  // Regression tests: git-blame is the one owner-resolution strategy whose candidate is
  // fully attacker-controlled (an arbitrary, git-unvalidated `git config user.email` string
  // from the same commit that introduced a leaked secret, not something the repo owner set).
  // Each of these falls straight through to the fallback address rather than being sent
  // to nodemailer's `to` field as-is.
  it.each([
    ['embedded CR/LF', 'victim@example.com\r\nBcc: attacker@evil.com'],
    ['comma-separated second address', 'victim@example.com,attacker@evil.com'],
    ['leading/trailing whitespace', ' victim@example.com '],
    ['embedded tab', 'victim@example.com\tattacker@evil.com'],
    ['no TLD', 'victim@localhost'],
    ['multiple @ signs', 'victim@evil@example.com'],
    ['empty string', ''],
  ])('treats a malformed git-blame email (%s) as undeliverable, not sent as-is', async (_desc, malformed) => {
    const email = await resolveOwnerEmail(
      fakeOctokit(malformed),
      'org',
      'repo',
      'random/file.txt',
      baseConfig({ strategy: ['git-blame'] }),
    );
    expect(email).toBe('fallback@example.com');
  });

  it('falls back to the configured fallback email when nothing resolves', async () => {
    const email = await resolveOwnerEmail(
      fakeOctokit(undefined),
      'org',
      'repo',
      'unmatched/file.txt',
      baseConfig({ strategy: ['codeowners', 'static-map'] }),
    );
    expect(email).toBe('fallback@example.com');
  });

  it('respects strategy order: an earlier strategy match wins over a later one', async () => {
    await writeFile('CODEOWNERS', 'infra/aws/* codeowners-wins@example.com\n');
    await writeFile('.secret-owners.yml', "'infra/aws/*': ['static-map-loses@example.com']\n");

    const email = await resolveOwnerEmail(
      fakeOctokit(undefined),
      'org',
      'repo',
      'infra/aws/keys.tf',
      baseConfig({ strategy: ['codeowners', 'static-map'] }),
    );
    expect(email).toBe('codeowners-wins@example.com');
  });
});
