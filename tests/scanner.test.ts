import { describe, expect, it } from 'vitest';
import { scan } from '../src/detection/scanner.js';

function diffFor(fileName: string, addedLines: string[]): string {
  return [
    `diff --git a/${fileName} b/${fileName}`,
    `--- a/${fileName}`,
    `+++ b/${fileName}`,
    `@@ -1,1 +1,${addedLines.length + 1} @@`,
    ' unchanged context line',
    ...addedLines.map((line) => `+${line}`),
  ].join('\n');
}

describe('scan', () => {
  it('detects an AWS access key id by signature alone, no context needed', () => {
    const diff = diffFor('settings.py', ['AWS_KEY = "AKIA1234567890ABCDEF"']);
    const matches = scan(diff, { allowlist: [] });

    expect(matches).toHaveLength(1);
    expect(matches[0]).toMatchObject({
      secretType: 'aws_access_key',
      provider: 'aws',
      matchedText: 'AKIA1234567890ABCDEF',
      file: 'settings.py',
      ruleId: 'aws-access-key-id',
    });
  });

  it('respects the allowlist and drops matches containing an allowlisted substring', () => {
    const diff = diffFor('settings.py', ['AWS_KEY = "AKIA1234567890ABCDEF"']);
    const matches = scan(diff, { allowlist: ['AKIA1234567890ABCDEF'] });
    expect(matches).toHaveLength(0);
  });

  it('detects a GCP service account private key block', () => {
    const pemBlock =
      '-----BEGIN PRIVATE KEY-----MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj-----END PRIVATE KEY-----';
    const diff = diffFor('key.json', [pemBlock]);
    const matches = scan(diff, { allowlist: [] });

    expect(matches).toHaveLength(1);
    expect(matches[0]?.secretType).toBe('gcp_service_account_key');
    expect(matches[0]?.provider).toBe('gcp');
  });

  // Exactly 40 chars, base64-alphabet, high entropy — the precise shape an AWS secret
  // access key must match.
  const HIGH_ENTROPY_40 = '2Y7VISKdRWStT693liOZkBtEPcHVATh4Dk2lvVrb';
  // Exactly 38 chars — inside the 34-44 window AZURE_SECRET_SHAPE matches.
  const HIGH_ENTROPY_38 = '2Y7VISKdRWStT693liOZkBtEPcHVATh4Dk2lvV';

  it('does NOT flag a bare 40-char token with no AWS-secret-key context nearby', () => {
    const diff = diffFor('random.txt', [`token = "${HIGH_ENTROPY_40}"`]);
    const matches = scan(diff, { allowlist: [] });
    expect(matches.filter((m) => m.secretType === 'aws_secret_access_key')).toHaveLength(0);
  });

  it('flags a 40-char token as an AWS secret key when a context keyword appears just above it', () => {
    const diff = diffFor('settings.py', [
      'AWS_SECRET_ACCESS_KEY_COMMENT = "config below"',
      `secret = "${HIGH_ENTROPY_40}"`,
    ]);
    const matches = scan(diff, { allowlist: [] });
    const awsSecretMatches = matches.filter((m) => m.secretType === 'aws_secret_access_key');
    expect(awsSecretMatches).toHaveLength(1);
    expect(awsSecretMatches[0]?.ruleId).toBe('aws-secret-access-key-contextual');
  });

  it('flags an Azure client secret only when a context keyword is present', () => {
    const diff = diffFor('config.js', [`clientSecret: "${HIGH_ENTROPY_38}"`]);
    const matches = scan(diff, { allowlist: [] });
    expect(matches.some((m) => m.secretType === 'azure_client_secret')).toBe(true);
  });

  it('skips files matching an ignorePaths glob entirely, even if they contain a clear signature match (regression test: bundled dist/index.js tripping false positives on vendored SDK code)', () => {
    const diff = diffFor('dist/index.js', ['const key = "AKIA1234567890ABCDEF";']);
    const matches = scan(diff, { allowlist: [], ignorePaths: ['dist/*'] });
    expect(matches).toHaveLength(0);
  });

  it('still scans files that do not match any ignorePaths glob', () => {
    const diff = diffFor('src/config.js', ['const key = "AKIA1234567890ABCDEF";']);
    const matches = scan(diff, { allowlist: [], ignorePaths: ['dist/*'] });
    expect(matches).toHaveLength(1);
  });
});
