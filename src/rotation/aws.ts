import {
  CreateAccessKeyCommand,
  DeleteAccessKeyCommand,
  GetAccessKeyLastUsedCommand,
  IAMClient,
  ListAccessKeysCommand,
} from '@aws-sdk/client-iam';
import {
  CreateSecretCommand,
  PutSecretValueCommand,
  ResourceNotFoundException,
  type SecretsManagerClient,
} from '@aws-sdk/client-secrets-manager';
import type { CredentialReplacement, DetectionContext, RotationAdapter } from './adapter.js';
import { UnsupportedRotationError } from './adapter.js';

const ACCESS_KEY_ID_SHAPE = /^(?:AKIA|ASIA)[0-9A-Z]{16}$/;

/** Strips the `aws-secretsmanager:` scheme this adapter puts on its own `ref` values, so the
 *  delivery step writes to exactly the name the remediation PR tells readers to look up. */
function secretNameFromRef(ref: string): string {
  return ref.replace(/^aws-secretsmanager:/, '');
}

export class AwsIamAdapter implements RotationAdapter {
  readonly provider = 'aws' as const;

  constructor(
    private readonly client: IAMClient,
    private readonly secretsManager: SecretsManagerClient,
  ) {}

  private assertAccessKeyId(matchedText: string): void {
    if (!ACCESS_KEY_ID_SHAPE.test(matchedText)) {
      throw new UnsupportedRotationError(
        'AWS rotation requires the leaked Access Key ID, not the bare secret value. There is no ' +
          'IAM API to look up a credential by its secret value, so a leaked secret access key ' +
          'without an accompanying key ID in the same file cannot be traced to a specific IAM ' +
          'user automatically; it must be investigated manually.',
      );
    }
  }

  private async resolveUserName(accessKeyId: string): Promise<string> {
    const response = await this.client.send(new GetAccessKeyLastUsedCommand({ AccessKeyId: accessKeyId }));
    if (!response.UserName) {
      throw new Error(
        `IAM did not return a UserName for access key ${accessKeyId}; it may belong to the root account, ` +
          'which cannot be rotated via this API and must be handled through the AWS root credential process.',
      );
    }
    return response.UserName;
  }

  async validateCredential(context: DetectionContext): Promise<boolean | 'unknown'> {
    if (!ACCESS_KEY_ID_SHAPE.test(context.matchedText)) return 'unknown';
    try {
      const userName = await this.resolveUserName(context.matchedText);
      const keys = await this.client.send(new ListAccessKeysCommand({ UserName: userName }));
      const match = keys.AccessKeyMetadata?.find((k) => k.AccessKeyId === context.matchedText);
      return match?.Status === 'Active';
    } catch (error) {
      if ((error as { name?: string }).name === 'NoSuchEntityException') return false;
      throw error;
    }
  }

  async createReplacementCredential(context: DetectionContext): Promise<CredentialReplacement> {
    this.assertAccessKeyId(context.matchedText);
    const userName = await this.resolveUserName(context.matchedText);

    const created = await this.client.send(new CreateAccessKeyCommand({ UserName: userName }));
    const newKey = created.AccessKey;
    if (!newKey?.AccessKeyId || !newKey.SecretAccessKey) {
      throw new Error(`IAM CreateAccessKey for user "${userName}" did not return a complete key pair.`);
    }

    return {
      ref: `aws-secretsmanager:${userName}/access-key`,
      rawSecretForDeployment: `${newKey.AccessKeyId}:${newKey.SecretAccessKey}`,
    };
  }

  /**
   * Writes the new access key pair to Secrets Manager at the path this adapter's own `ref`
   * points to. Creates the secret on first rotation for a given user, then versions it on
   * every rotation after that (`PutSecretValue` on a name that doesn't exist yet fails with
   * `ResourceNotFoundException`, so that specific failure triggers a one-time create-then-put
   * rather than being treated as a hard delivery failure).
   */
  async deliverReplacementCredential(_context: DetectionContext, replacement: CredentialReplacement): Promise<void> {
    const secretName = secretNameFromRef(replacement.ref);
    const secretString = replacement.rawSecretForDeployment;
    try {
      await this.secretsManager.send(new PutSecretValueCommand({ SecretId: secretName, SecretString: secretString }));
    } catch (error) {
      if (!(error instanceof ResourceNotFoundException)) throw error;
      await this.secretsManager.send(
        new CreateSecretCommand({ Name: secretName, SecretString: secretString }),
      );
    }
  }

  async revokeCredential(context: DetectionContext): Promise<void> {
    this.assertAccessKeyId(context.matchedText);
    const userName = await this.resolveUserName(context.matchedText);
    await this.client.send(new DeleteAccessKeyCommand({ UserName: userName, AccessKeyId: context.matchedText }));
  }
}
