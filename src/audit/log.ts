import { appendFile } from 'node:fs/promises';
import type { Finding } from '../types.js';

/** Only non-secret metadata is ever written here — no matchedText, no rawSecretForDeployment. */
function toAuditRecord(finding: Finding): Record<string, unknown> {
  return {
    id: finding.id,
    detectedAt: finding.detectedAt,
    secretType: finding.match.secretType,
    provider: finding.match.provider,
    file: finding.match.file,
    line: finding.match.line,
    ruleId: finding.match.ruleId,
    policy: finding.policy,
    validated: finding.validated,
    rotated: finding.rotation?.rotated ?? false,
    newCredentialRef: finding.rotation?.newCredentialRef,
    oldCredentialRevoked: finding.rotation?.oldCredentialRevoked ?? false,
    rotationError: finding.rotation?.error,
    prUrl: finding.prUrl,
    notified: finding.notified,
  };
}

export async function appendAuditRecord(finding: Finding, logPath: string): Promise<void> {
  await appendFile(logPath, `${JSON.stringify(toAuditRecord(finding))}\n`, 'utf8');
}
