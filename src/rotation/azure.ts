import type { ClientSecretCredential } from '@azure/identity';
import type { CredentialReplacement, DetectionContext, RotationAdapter } from './adapter.js';
import { UnsupportedRotationError } from './adapter.js';

const GRAPH_SCOPE = 'https://graph.microsoft.com/.default';
const VAULT_SCOPE = 'https://vault.azure.net/.default';
const KEY_VAULT_API_VERSION = '7.4';

/** Key Vault secret names may only contain letters, digits, and hyphens. */
function keyVaultSecretName(applicationObjectId: string, keyId: string): string {
  return `client-secret-${applicationObjectId}-${keyId}`.replace(/[^a-zA-Z0-9-]/g, '-');
}

export class AzureAdAdapter implements RotationAdapter {
  readonly provider = 'azure' as const;

  constructor(
    private readonly credential: ClientSecretCredential,
    /** Vault name (not full URL) to deliver rotated secrets to, e.g. "my-team-vault" for
     *  https://my-team-vault.vault.azure.net. Delivery fails loudly if this isn't configured
     *  rather than silently skipping the write. */
    private readonly keyVaultName?: string,
  ) {}

  private async graphFetch(path: string, init: RequestInit): Promise<Response> {
    const token = await this.credential.getToken(GRAPH_SCOPE);
    if (!token?.token) throw new Error('Failed to obtain a Microsoft Graph access token.');

    const response = await fetch(`https://graph.microsoft.com/v1.0${path}`, {
      ...init,
      headers: { ...init.headers, Authorization: `Bearer ${token.token}`, 'Content-Type': 'application/json' },
    });
    if (!response.ok) {
      const body = await response.text();
      throw new Error(`Microsoft Graph call to ${path} failed with ${response.status}: ${body}`);
    }
    return response;
  }

  private requireApplicationObjectId(context: DetectionContext): string {
    if (!context.applicationObjectId) {
      throw new UnsupportedRotationError(
        'Azure client secret rotation requires the App Registration object ID, which cannot be ' +
          'derived from the leaked secret value alone. Add an entry to `azureAppMap` in the config ' +
          'file mapping the leaking file path to its Application Object ID.',
      );
    }
    return context.applicationObjectId;
  }

  async validateCredential(): Promise<boolean | 'unknown'> {
    // Microsoft Graph has no endpoint to check a client secret's validity by value without
    // performing a token exchange, which needs the tenant/client ID pairing and can trip
    // sign-in risk detection. Treated as unknown; rotation + revocation carry the guarantee
    // here instead of pre-validation.
    return 'unknown';
  }

  async createReplacementCredential(context: DetectionContext): Promise<CredentialReplacement> {
    const applicationObjectId = this.requireApplicationObjectId(context);
    const response = await this.graphFetch(`/applications/${applicationObjectId}/addPassword`, {
      method: 'POST',
      body: JSON.stringify({ passwordCredential: { displayName: `auto-rotated-${new Date().toISOString()}` } }),
    });

    const body = (await response.json()) as { keyId?: string; secretText?: string };
    if (!body.keyId || !body.secretText) {
      throw new Error('Microsoft Graph addPassword did not return a complete credential.');
    }

    return {
      ref: `azure-keyvault:${applicationObjectId}/client-secret/${body.keyId}`,
      rawSecretForDeployment: body.secretText,
    };
  }

  /**
   * Writes the new client secret value to Key Vault. Requires `keyVaultName` to have been
   * configured — throwing here rather than silently doing nothing is deliberate: a
   * remediation PR referencing a Key Vault entry that was never written would send whoever
   * merges it straight into an outage with no indication why.
   */
  async deliverReplacementCredential(context: DetectionContext, replacement: CredentialReplacement): Promise<void> {
    if (!this.keyVaultName) {
      throw new UnsupportedRotationError(
        'Azure client secret delivery requires a Key Vault name. Set `azureKeyVaultName` in the ' +
          'config file so the newly issued secret has somewhere to land.',
      );
    }
    const applicationObjectId = this.requireApplicationObjectId(context);
    const keyId = replacement.ref.split('/').pop() ?? '';
    const secretName = keyVaultSecretName(applicationObjectId, keyId);

    const token = await this.credential.getToken(VAULT_SCOPE);
    if (!token?.token) throw new Error('Failed to obtain a Key Vault access token.');

    const url = `https://${this.keyVaultName}.vault.azure.net/secrets/${secretName}?api-version=${KEY_VAULT_API_VERSION}`;
    const response = await fetch(url, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${token.token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ value: replacement.rawSecretForDeployment }),
    });
    if (!response.ok) {
      const body = await response.text();
      throw new Error(`Key Vault call to set secret "${secretName}" failed with ${response.status}: ${body}`);
    }
  }

  async revokeCredential(context: DetectionContext): Promise<void> {
    this.requireApplicationObjectId(context);
    // Graph's removePassword call needs the keyId of the credential to remove, and there is
    // no lookup from a secret's *value* to its keyId — Graph never returns secretText for
    // existing passwordCredentials, by design. Automatic revocation is therefore only
    // possible for the credential this adapter itself just issued (tracked by the caller at
    // issuance time), not for an arbitrary leaked value found in a diff.
    throw new UnsupportedRotationError(
      "Automatic revocation requires the leaked credential's keyId, which Microsoft Graph does not " +
        'expose for an arbitrary secret value. Revoke manually via the app registration\u2019s ' +
        'Certificates & secrets pane, or extend this adapter to track keyId at issuance time for ' +
        'credentials this tool rotated previously.',
    );
  }
}
