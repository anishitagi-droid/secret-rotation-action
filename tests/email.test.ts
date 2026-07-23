import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ConfigSchema, type Config } from '../src/config/schema.js';
import type { Finding } from '../src/types.js';

interface SentMessage {
  readonly to: string;
  readonly from: string;
  readonly subject: string;
  readonly text: string;
}

const sendMailMock = vi.fn(async (_message: SentMessage) => ({}));
const createTransportMock = vi.fn(() => ({ sendMail: sendMailMock }));

vi.mock('nodemailer', () => ({
  default: { createTransport: () => createTransportMock() },
}));

// Imported after the mock is registered so the module under test picks up the mocked nodemailer.
const { sendOwnerNotification } = await import('../src/notify/email.js');

const SECRET_VALUE = 'AKIA1234567890ABCDEF';

function config(): Config {
  return ConfigSchema.parse({
    ownerResolution: { fallbackEmail: 'fallback@example.com' },
    notification: { smtpHost: 'smtp.example.com', smtpUser: 'bot@example.com', fromAddress: 'bot@example.com' },
  });
}

function findingWithMatchedText(matchedText: string, overrides: Partial<Finding> = {}): Finding {
  return {
    id: 'finding-1',
    match: {
      secretType: 'aws_access_key',
      provider: 'aws',
      matchedText,
      file: 'settings.py',
      line: 12,
      ruleId: 'aws-access-key-id',
      entropy: 4.0,
    },
    policy: 'auto-rotate',
    validated: true,
    notified: false,
    detectedAt: '2026-07-21T00:00:00.000Z',
    ...overrides,
  };
}

beforeEach(() => {
  process.env.SMTP_PASSWORD = 'test-password';
  sendMailMock.mockClear();
  createTransportMock.mockClear();
});

afterEach(() => {
  delete process.env.SMTP_PASSWORD;
});

function firstSentMessage(): SentMessage {
  const call = sendMailMock.mock.calls.at(0);
  if (!call) throw new Error('Expected sendMail to have been called at least once.');
  return call[0];
}

describe('sendOwnerNotification', () => {
  it('throws if SMTP_PASSWORD is not set, rather than sending unauthenticated', async () => {
    delete process.env.SMTP_PASSWORD;
    await expect(sendOwnerNotification(findingWithMatchedText(SECRET_VALUE), config(), 'owner@example.com')).rejects.toThrow(
      'SMTP_PASSWORD',
    );
  });

  it('never includes the full raw secret value in the email body', async () => {
    await sendOwnerNotification(findingWithMatchedText(SECRET_VALUE), config(), 'owner@example.com');

    const sentMessage = firstSentMessage();
    expect(sentMessage.text).not.toContain(SECRET_VALUE);
  });

  it('includes a redacted form that still shows the first and last 4 characters', async () => {
    await sendOwnerNotification(findingWithMatchedText(SECRET_VALUE), config(), 'owner@example.com');
    const sentMessage = firstSentMessage();
    expect(sentMessage.text).toContain('AKIA');
    expect(sentMessage.text).toContain('CDEF');
  });

  it('fully masks short secrets rather than emitting a negative-length repeat string', async () => {
    await sendOwnerNotification(findingWithMatchedText('short'), config(), 'owner@example.com');
    const sentMessage = firstSentMessage();
    expect(sentMessage.text).toContain('*****');
    expect(sentMessage.text).not.toContain('short');
  });

  it('flags ACTION REQUIRED when rotated but not yet revoked', async () => {
    const finding = findingWithMatchedText(SECRET_VALUE, {
      rotation: { rotated: true, newCredentialRef: 'aws-secretsmanager:alice/access-key', oldCredentialRevoked: false },
    });
    await sendOwnerNotification(finding, config(), 'owner@example.com');
    const sentMessage = firstSentMessage();
    expect(sentMessage.text).toContain('ACTION REQUIRED');
    expect(sentMessage.text).toContain('NOT been revoked yet');
  });

  it('does not flag ACTION REQUIRED when rotation and revocation both succeeded', async () => {
    const finding = findingWithMatchedText(SECRET_VALUE, {
      rotation: { rotated: true, newCredentialRef: 'aws-secretsmanager:alice/access-key', oldCredentialRevoked: true },
    });
    await sendOwnerNotification(finding, config(), 'owner@example.com');
    const sentMessage = firstSentMessage();
    expect(sentMessage.text).not.toContain('ACTION REQUIRED');
  });

  it('sends to the resolved owner address, not the configured SMTP user', async () => {
    await sendOwnerNotification(findingWithMatchedText(SECRET_VALUE), config(), 'owner@example.com');
    const sentMessage = firstSentMessage();
    expect(sentMessage.to).toBe('owner@example.com');
    expect(sentMessage.from).toBe('bot@example.com');
  });
});
