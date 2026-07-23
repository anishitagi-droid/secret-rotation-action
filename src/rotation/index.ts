import { IAMClient } from '@aws-sdk/client-iam';
import { SecretsManagerClient } from '@aws-sdk/client-secrets-manager';
import { ClientSecretCredential } from '@azure/identity';
import { GoogleAuth } from 'google-auth-library';
import type { Config } from '../config/schema.js';
import type { Provider } from '../types.js';
import type { RotationAdapter } from './adapter.js';
import { AwsIamAdapter } from './aws.js';
import { GcpIamAdapter } from './gcp.js';
import { AzureAdAdapter } from './azure.js';

/**
 * Builds the set of available rotation adapters from environment configuration. A provider
 * is only registered if its own credentials for talking to that cloud are present — this
 * tool's ability to rotate AWS keys, for example, depends entirely on the IAM permissions of
 * whatever identity the GitHub Action itself runs as (see README for the least-privilege
 * policy this requires). Findings for an unregistered provider fall back to detect-only
 * behavior in the orchestrator.
 *
 * The presence checks below are best-effort signals, not a guarantee the credentials are
 * valid or sufficiently privileged — the AWS/GCP SDKs still resolve and validate credentials
 * lazily on first call. But registering an adapter with no plausible way to authenticate at
 * all just defers a guaranteed failure from "skip this provider" to "throw partway through
 * rotating a real finding," which produces a worse error for less benefit.
 */
export function buildAdapterRegistry(config: Config): ReadonlyMap<Provider, RotationAdapter> {
  const registry = new Map<Provider, RotationAdapter>();

  // The AWS SDK v3 credential provider chain resolves from several sources (long-lived
  // access keys, or the short-lived ones `aws-actions/configure-aws-credentials` exports
  // after an OIDC exchange) but in every case ends up with `AWS_ACCESS_KEY_ID` set in the
  // environment, so its presence is a reasonable signal this provider was actually configured.
  if (process.env.AWS_ACCESS_KEY_ID) {
    registry.set('aws', new AwsIamAdapter(new IAMClient({}), new SecretsManagerClient({})));
  }

  // `google-github-actions/auth` sets one of these two variables after authenticating.
  if (process.env.GOOGLE_APPLICATION_CREDENTIALS || process.env.GOOGLE_GHA_CREDS_PATH) {
    registry.set(
      'gcp',
      new GcpIamAdapter(new GoogleAuth({ scopes: ['https://www.googleapis.com/auth/cloud-platform'] })),
    );
  }

  const tenantId = process.env.AZURE_ROTATOR_TENANT_ID;
  const clientId = process.env.AZURE_ROTATOR_CLIENT_ID;
  const clientSecret = process.env.AZURE_ROTATOR_CLIENT_SECRET;
  if (tenantId && clientId && clientSecret) {
    registry.set(
      'azure',
      new AzureAdAdapter(new ClientSecretCredential(tenantId, clientId, clientSecret), config.azureKeyVaultName),
    );
  }

  return registry;
}
