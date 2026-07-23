import nodemailer from 'nodemailer';
import { SECRET_TYPE_INFO } from '../classification/classify.js';
import type { Config } from '../config/schema.js';
import type { Finding } from '../types.js';

/** Keeps enough of the value to identify it in conversation without exposing anything
 *  usable — never send the full matched secret over email. */
function redact(value: string): string {
  if (value.length <= 8) return '*'.repeat(value.length);
  return `${value.slice(0, 4)}${'*'.repeat(value.length - 8)}${value.slice(-4)}`;
}

function rotationStatusLine(finding: Finding): string {
  if (finding.rotation?.rotated) {
    return finding.rotation.oldCredentialRevoked
      ? 'A new credential was issued and the leaked one has been revoked.'
      : 'A new credential was issued. The leaked one has NOT been revoked yet — see action required below.';
  }
  if (finding.policy === 'detect-only') {
    return 'This secret type is configured detect-only for this repo; no rotation was attempted.';
  }
  return `Automatic rotation was not completed${finding.rotation?.error ? `: ${finding.rotation.error}` : '.'}`;
}

function actionRequiredLine(finding: Finding): string | null {
  if (finding.rotation?.rotated && !finding.rotation.oldCredentialRevoked) {
    return 'ACTION REQUIRED: confirm the new credential is deployed everywhere it is needed, then approve revocation of the old one.';
  }
  if (!finding.rotation?.rotated) {
    return 'ACTION REQUIRED: rotate and revoke this credential manually.';
  }
  return null;
}

function renderEmail(finding: Finding): { subject: string; text: string } {
  const info = SECRET_TYPE_INFO[finding.match.secretType];
  const lines = [
    `A ${info.label} was detected in ${finding.match.file}:${finding.match.line}.`,
    `Redacted value: ${redact(finding.match.matchedText)}`,
    rotationStatusLine(finding),
    finding.prUrl ? `Remediation PR: ${finding.prUrl}` : 'No remediation PR was opened for this finding.',
    actionRequiredLine(finding),
  ].filter((line): line is string => line !== null);

  return {
    subject: `[Secret Leak] ${info.label} in ${finding.match.file}`,
    text: lines.join('\n\n'),
  };
}

export async function sendOwnerNotification(finding: Finding, config: Config, toAddress: string): Promise<void> {
  const smtpPassword = process.env.SMTP_PASSWORD;
  if (!smtpPassword) throw new Error('SMTP_PASSWORD environment variable is required to send owner notifications.');

  const transport = nodemailer.createTransport({
    host: config.notification.smtpHost,
    port: config.notification.smtpPort,
    secure: config.notification.smtpPort === 465,
    auth: { user: config.notification.smtpUser, pass: smtpPassword },
  });

  const { subject, text } = renderEmail(finding);
  await transport.sendMail({ from: config.notification.fromAddress, to: toAddress, subject, text });
}
