import type { Provider } from '../types.js';

/** Everything an adapter might need to act on a specific detected match. */
export interface DetectionContext {
  readonly matchedText: string;
  /** Full content of the file the secret was found in, at the PR's head commit. Some
   *  providers (GCP service account keys) need surrounding JSON fields the regex match
   *  alone doesn't capture. */
  readonly fileContent: string;
  /** Azure App Registration object ID, resolved by the orchestrator from `azureAppMap`.
   *  Undefined unless the repo's config maps this file to an app. */
  readonly applicationObjectId?: string;
}

export interface CredentialReplacement {
  /** Non-secret reference to commit into the repo in place of the leaked value (a secrets
   *  manager path, Key Vault reference, etc.) — never the raw new secret. */
  readonly ref: string;
  /** The actual new secret value. Delivered out-of-band to the secrets store; must never
   *  be written to the repo, logs, or the audit trail. */
  readonly rawSecretForDeployment: string;
}

export interface RotationAdapter {
  readonly provider: Provider;
  /** Confirms whether the leaked credential is still live. Returns 'unknown' when the
   *  provider offers no cheap way to check without risking side effects. */
  validateCredential(context: DetectionContext): Promise<boolean | 'unknown'>;
  /** Provisions a new credential to replace the leaked one. Does not revoke the old one. */
  createReplacementCredential(context: DetectionContext): Promise<CredentialReplacement>;
  /**
   * Writes `replacement.rawSecretForDeployment` to the secrets store that `replacement.ref`
   * points at, so that reference is actually resolvable once it lands in the repo via the
   * remediation PR. Without this step the new credential exists only in this process's
   * memory: the orchestrator must not open the remediation PR or revoke the old credential
   * unless this call succeeds, or the PR would ship a reference nothing backs and the old
   * (possibly still-needed) credential could be revoked with no working replacement.
   */
  deliverReplacementCredential(context: DetectionContext, replacement: CredentialReplacement): Promise<void>;
  /** Revokes/deletes the leaked credential. Callers must only invoke this once a
   *  replacement is confirmed safe to rely on. */
  revokeCredential(context: DetectionContext): Promise<void>;
}

/** Raised when a provider adapter cannot act because required identifying information
 *  (e.g. an AWS Access Key ID, an Azure App object ID) is missing from the detection. */
export class UnsupportedRotationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UnsupportedRotationError';
  }
}
