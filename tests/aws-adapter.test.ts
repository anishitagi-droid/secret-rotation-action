import { describe, expect, it, vi } from 'vitest';
import {
  CreateAccessKeyCommand,
  DeleteAccessKeyCommand,
  GetAccessKeyLastUsedCommand,
  ListAccessKeysCommand,
  type IAMClient,
} from '@aws-sdk/client-iam';
import {
  CreateSecretCommand,
  PutSecretValueCommand,
  ResourceNotFoundException,
  type SecretsManagerClient,
} from '@aws-sdk/client-secrets-manager';
import { AwsIamAdapter } from '../src/rotation/aws.js';
import { UnsupportedRotationError } from '../src/rotation/adapter.js';
import type { DetectionContext } from '../src/rotation/adapter.js';

const VALID_ACCESS_KEY_ID = 'AKIA1234567890ABCDEF';
const BASE_CONTEXT: DetectionContext = { matchedText: VALID_ACCESS_KEY_ID, fileContent: '' };

interface Handlers {
  getAccessKeyLastUsed?: () => unknown;
  listAccessKeys?: () => unknown;
  createAccessKey?: () => unknown;
  deleteAccessKey?: () => void;
}

function fakeClient(handlers: Handlers): IAMClient {
  const send = vi.fn(async (command: unknown) => {
    if (command instanceof GetAccessKeyLastUsedCommand) {
      if (!handlers.getAccessKeyLastUsed) throw new Error('unexpected GetAccessKeyLastUsedCommand');
      return handlers.getAccessKeyLastUsed();
    }
    if (command instanceof ListAccessKeysCommand) {
      if (!handlers.listAccessKeys) throw new Error('unexpected ListAccessKeysCommand');
      return handlers.listAccessKeys();
    }
    if (command instanceof CreateAccessKeyCommand) {
      if (!handlers.createAccessKey) throw new Error('unexpected CreateAccessKeyCommand');
      return handlers.createAccessKey();
    }
    if (command instanceof DeleteAccessKeyCommand) {
      if (!handlers.deleteAccessKey) throw new Error('unexpected DeleteAccessKeyCommand');
      return handlers.deleteAccessKey();
    }
    throw new Error(`unhandled command: ${(command as { constructor: { name: string } }).constructor.name}`);
  });
  return { send } as unknown as IAMClient;
}

interface SecretsManagerHandlers {
  putSecretValue?: () => unknown;
  createSecret?: () => unknown;
}

function fakeSecretsManager(handlers: SecretsManagerHandlers): SecretsManagerClient {
  const send = vi.fn(async (command: unknown) => {
    if (command instanceof PutSecretValueCommand) {
      if (!handlers.putSecretValue) throw new Error('unexpected PutSecretValueCommand');
      return handlers.putSecretValue();
    }
    if (command instanceof CreateSecretCommand) {
      if (!handlers.createSecret) throw new Error('unexpected CreateSecretCommand');
      return handlers.createSecret();
    }
    throw new Error(`unhandled command: ${(command as { constructor: { name: string } }).constructor.name}`);
  });
  return { send } as unknown as SecretsManagerClient;
}

describe('AwsIamAdapter.validateCredential', () => {
  it('returns "unknown" when matchedText is not shaped like an access key id', async () => {
    const adapter = new AwsIamAdapter(fakeClient({}), fakeSecretsManager({}));
    const result = await adapter.validateCredential({ matchedText: 'not-a-key-id', fileContent: '' });
    expect(result).toBe('unknown');
  });

  it('returns true when the key is Active on the resolved user', async () => {
    const adapter = new AwsIamAdapter(
      fakeClient({
        getAccessKeyLastUsed: () => ({ UserName: 'alice' }),
        listAccessKeys: () => ({
          AccessKeyMetadata: [{ AccessKeyId: VALID_ACCESS_KEY_ID, Status: 'Active' }],
        }),
      }),
      fakeSecretsManager({}),
    );
    expect(await adapter.validateCredential(BASE_CONTEXT)).toBe(true);
  });

  it('returns false when the key exists but is Inactive', async () => {
    const adapter = new AwsIamAdapter(
      fakeClient({
        getAccessKeyLastUsed: () => ({ UserName: 'alice' }),
        listAccessKeys: () => ({
          AccessKeyMetadata: [{ AccessKeyId: VALID_ACCESS_KEY_ID, Status: 'Inactive' }],
        }),
      }),
      fakeSecretsManager({}),
    );
    expect(await adapter.validateCredential(BASE_CONTEXT)).toBe(false);
  });

  it('returns false when IAM reports NoSuchEntityException', async () => {
    const adapter = new AwsIamAdapter(
      fakeClient({
        getAccessKeyLastUsed: () => {
          const error = new Error('no such entity');
          error.name = 'NoSuchEntityException';
          throw error;
        },
      }),
      fakeSecretsManager({}),
    );
    expect(await adapter.validateCredential(BASE_CONTEXT)).toBe(false);
  });

  it('propagates unexpected errors rather than silently treating them as invalid', async () => {
    const adapter = new AwsIamAdapter(
      fakeClient({
        getAccessKeyLastUsed: () => {
          throw new Error('IAM is having a bad day');
        },
      }),
      fakeSecretsManager({}),
    );
    await expect(adapter.validateCredential(BASE_CONTEXT)).rejects.toThrow('IAM is having a bad day');
  });
});

describe('AwsIamAdapter.createReplacementCredential', () => {
  it('rejects a bare secret value with no access key id shape', async () => {
    const adapter = new AwsIamAdapter(fakeClient({}), fakeSecretsManager({}));
    await expect(
      adapter.createReplacementCredential({ matchedText: 'not-a-key-id', fileContent: '' }),
    ).rejects.toThrow(UnsupportedRotationError);
  });

  it('creates a new key pair and returns a non-secret ref plus the raw new credential', async () => {
    const adapter = new AwsIamAdapter(
      fakeClient({
        getAccessKeyLastUsed: () => ({ UserName: 'alice' }),
        createAccessKey: () => ({
          AccessKey: { AccessKeyId: 'AKIANEWNEWNEWNEWNEW1', SecretAccessKey: 'brandNewSecretValue1234567890abcd' },
        }),
      }),
      fakeSecretsManager({}),
    );
    const replacement = await adapter.createReplacementCredential(BASE_CONTEXT);
    expect(replacement.ref).toBe('aws-secretsmanager:alice/access-key');
    expect(replacement.rawSecretForDeployment).toBe('AKIANEWNEWNEWNEWNEW1:brandNewSecretValue1234567890abcd');
  });

  it('throws when IAM returns an incomplete key pair', async () => {
    const adapter = new AwsIamAdapter(
      fakeClient({
        getAccessKeyLastUsed: () => ({ UserName: 'alice' }),
        createAccessKey: () => ({ AccessKey: { AccessKeyId: 'AKIANEWNEWNEWNEWNEW1' } }),
      }),
      fakeSecretsManager({}),
    );
    await expect(adapter.createReplacementCredential(BASE_CONTEXT)).rejects.toThrow('did not return a complete key pair');
  });

  it('throws a descriptive error for a root-account key with no resolvable UserName', async () => {
    const adapter = new AwsIamAdapter(fakeClient({ getAccessKeyLastUsed: () => ({}) }), fakeSecretsManager({}));
    await expect(adapter.createReplacementCredential(BASE_CONTEXT)).rejects.toThrow('root account');
  });
});

describe('AwsIamAdapter.deliverReplacementCredential', () => {
  const replacement = { ref: 'aws-secretsmanager:alice/access-key', rawSecretForDeployment: 'AKIANEW:secretvalue' };

  it('writes the new key pair with PutSecretValue when the secret already exists', async () => {
    const putSecretValue = vi.fn(() => ({}));
    const secretsManager = fakeSecretsManager({ putSecretValue });
    const adapter = new AwsIamAdapter(fakeClient({}), secretsManager);

    await adapter.deliverReplacementCredential(BASE_CONTEXT, replacement);

    const sendSpy = secretsManager.send as unknown as ReturnType<typeof vi.fn>;
    const call = sendSpy.mock.calls.find(([cmd]) => cmd instanceof PutSecretValueCommand);
    expect(call?.[0].input).toEqual({ SecretId: 'alice/access-key', SecretString: 'AKIANEW:secretvalue' });
  });

  it('falls back to CreateSecret when PutSecretValue reports the secret does not exist yet', async () => {
    const putSecretValue = vi.fn(() => {
      throw new ResourceNotFoundException({ message: 'not found', $metadata: {} });
    });
    const createSecret = vi.fn(() => ({}));
    const secretsManager = fakeSecretsManager({ putSecretValue, createSecret });
    const adapter = new AwsIamAdapter(fakeClient({}), secretsManager);

    await adapter.deliverReplacementCredential(BASE_CONTEXT, replacement);

    const sendSpy = secretsManager.send as unknown as ReturnType<typeof vi.fn>;
    const call = sendSpy.mock.calls.find(([cmd]) => cmd instanceof CreateSecretCommand);
    expect(call?.[0].input).toEqual({ Name: 'alice/access-key', SecretString: 'AKIANEW:secretvalue' });
  });

  it('propagates delivery errors other than "secret does not exist yet"', async () => {
    const putSecretValue = vi.fn(() => {
      throw new Error('access denied');
    });
    const adapter = new AwsIamAdapter(fakeClient({}), fakeSecretsManager({ putSecretValue }));
    await expect(adapter.deliverReplacementCredential(BASE_CONTEXT, replacement)).rejects.toThrow('access denied');
  });
});

describe('AwsIamAdapter.revokeCredential', () => {
  it('rejects a bare secret value with no access key id shape', async () => {
    const adapter = new AwsIamAdapter(fakeClient({}), fakeSecretsManager({}));
    await expect(adapter.revokeCredential({ matchedText: 'not-a-key-id', fileContent: '' })).rejects.toThrow(
      UnsupportedRotationError,
    );
  });

  it('calls DeleteAccessKey with the resolved user and the leaked key id', async () => {
    const deleteAccessKey = vi.fn(() => undefined);
    const client = fakeClient({ getAccessKeyLastUsed: () => ({ UserName: 'alice' }), deleteAccessKey });
    const sendSpy = client.send as unknown as ReturnType<typeof vi.fn>;

    const adapter = new AwsIamAdapter(client, fakeSecretsManager({}));
    await adapter.revokeCredential(BASE_CONTEXT);

    const deleteCall = sendSpy.mock.calls.find(([cmd]) => cmd instanceof DeleteAccessKeyCommand);
    expect(deleteCall?.[0].input).toEqual({ UserName: 'alice', AccessKeyId: VALID_ACCESS_KEY_ID });
  });
});
