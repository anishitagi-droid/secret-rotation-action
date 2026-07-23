import type { GoogleAuth } from 'google-auth-library';
import type { CredentialReplacement, DetectionContext, RotationAdapter } from './adapter.js';

interface ServiceAccountIdentity {
  readonly projectId: string;
  readonly serviceAccountEmail: string;
  readonly privateKeyId: string;
}

/**
 * The signature-based detector only captures the PEM private-key block, since that's the
 * one substring with a reliable format. Rotating the right key requires the surrounding
 * JSON (project_id, client_email, private_key_id), so this parses the full file content
 * fetched by the orchestrator rather than the regex match alone.
 */
function parseServiceAccountKeyJson(fileContent: string): ServiceAccountIdentity {
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(fileContent) as Record<string, unknown>;
  } catch {
    throw new Error('Leaked GCP key file is not valid JSON; cannot determine which service account to rotate.');
  }

  const projectId = parsed.project_id;
  const serviceAccountEmail = parsed.client_email;
  const privateKeyId = parsed.private_key_id;
  if (typeof projectId !== 'string' || typeof serviceAccountEmail !== 'string' || typeof privateKeyId !== 'string') {
    throw new Error(
      'Leaked file is missing project_id/client_email/private_key_id required to identify the key to rotate.',
    );
  }

  return { projectId, serviceAccountEmail, privateKeyId };
}

/** Carries the HTTP status so callers can distinguish "confirmed gone" (404) from
 *  transient/auth failures, which must not be treated the same way. */
class GcpApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
    this.name = 'GcpApiError';
  }
}

/** Secret Manager secret IDs may only contain letters, digits, underscores, and hyphens. */
function secretManagerId(serviceAccountEmail: string): string {
  return `svc-account-key-${serviceAccountEmail.replace(/[^a-zA-Z0-9-_]/g, '-')}`;
}

export class GcpIamAdapter implements RotationAdapter {
  readonly provider = 'gcp' as const;

  constructor(private readonly auth: GoogleAuth) {}

  private async authorizedFetch(url: string, init: RequestInit): Promise<Response> {
    const client = await this.auth.getClient();
    const token = await client.getAccessToken();
    if (!token.token) throw new Error('Failed to obtain a GCP access token for the IAM API call.');

    const response = await fetch(url, {
      ...init,
      headers: { ...init.headers, Authorization: `Bearer ${token.token}`, 'Content-Type': 'application/json' },
    });
    if (!response.ok) {
      const body = await response.text();
      throw new GcpApiError(`GCP API call to ${url} failed with ${response.status}: ${body}`, response.status);
    }
    return response;
  }

  /**
   * Confirms the key is still active. A 404 from the IAM API is a reliable "this key is
   * gone" signal, but every other failure (network blip, expired token, transient 5xx) is
   * NOT evidence the key is dead — treating those the same as "confirmed inactive" would
   * make the orchestrator skip rotating a credential that is, for all we actually know,
   * still live and leaked.
   */
  async validateCredential(context: DetectionContext): Promise<boolean | 'unknown'> {
    const identity = parseServiceAccountKeyJson(context.fileContent);
    const url = `https://iam.googleapis.com/v1/projects/${identity.projectId}/serviceAccounts/${identity.serviceAccountEmail}/keys/${identity.privateKeyId}`;
    try {
      const response = await this.authorizedFetch(url, { method: 'GET' });
      const body = (await response.json()) as { disabled?: boolean };
      return body.disabled !== true;
    } catch (error) {
      if (error instanceof GcpApiError && error.status === 404) return false;
      return 'unknown';
    }
  }

  async createReplacementCredential(context: DetectionContext): Promise<CredentialReplacement> {
    const identity = parseServiceAccountKeyJson(context.fileContent);
    const url = `https://iam.googleapis.com/v1/projects/${identity.projectId}/serviceAccounts/${identity.serviceAccountEmail}/keys`;
    const response = await this.authorizedFetch(url, {
      method: 'POST',
      body: JSON.stringify({ privateKeyType: 'TYPE_GOOGLE_CREDENTIALS_FILE', keyAlgorithm: 'KEY_ALG_RSA_2048' }),
    });

    const body = (await response.json()) as { name?: string; privateKeyData?: string };
    if (!body.name || !body.privateKeyData) {
      throw new Error('GCP IAM did not return a complete new key in the CreateServiceAccountKey response.');
    }

    return {
      ref: `gcp-secretmanager:${identity.serviceAccountEmail}/key`,
      rawSecretForDeployment: Buffer.from(body.privateKeyData, 'base64').toString('utf8'),
    };
  }

  /**
   * Writes the new key JSON as a version in GCP Secret Manager, creating the secret
   * container on first use. `replacement.ref` is informational for the PR/email; the actual
   * target here is derived independently from the service account email so it doesn't
   * depend on `ref`'s string format staying in sync with this method.
   */
  async deliverReplacementCredential(context: DetectionContext, replacement: CredentialReplacement): Promise<void> {
    const identity = parseServiceAccountKeyJson(context.fileContent);
    const secretId = secretManagerId(identity.serviceAccountEmail);
    const base = `https://secretmanager.googleapis.com/v1/projects/${identity.projectId}`;

    try {
      await this.authorizedFetch(`${base}/secrets/${secretId}`, { method: 'GET' });
    } catch (error) {
      if (!(error instanceof GcpApiError) || error.status !== 404) throw error;
      await this.authorizedFetch(`${base}/secrets?secretId=${secretId}`, {
        method: 'POST',
        body: JSON.stringify({ replication: { automatic: {} } }),
      });
    }

    await this.authorizedFetch(`${base}/secrets/${secretId}:addVersion`, {
      method: 'POST',
      body: JSON.stringify({
        payload: { data: Buffer.from(replacement.rawSecretForDeployment, 'utf8').toString('base64') },
      }),
    });
  }

  async revokeCredential(context: DetectionContext): Promise<void> {
    const identity = parseServiceAccountKeyJson(context.fileContent);
    const url = `https://iam.googleapis.com/v1/projects/${identity.projectId}/serviceAccounts/${identity.serviceAccountEmail}/keys/${identity.privateKeyId}`;
    await this.authorizedFetch(url, { method: 'DELETE' });
  }
}
