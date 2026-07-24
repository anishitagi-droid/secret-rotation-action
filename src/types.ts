export type Provider = 'aws' | 'gcp' | 'azure';

export type SecretType =
  | 'aws_access_key'
  | 'aws_secret_access_key'
  | 'gcp_service_account_key'
  | 'azure_client_secret';

export type RotationPolicy = 'auto-rotate' | 'propose-only' | 'detect-only';

/** A single detected secret in an added line of a PR diff. */
export interface DetectionMatch {
  readonly secretType: SecretType;
  readonly provider: Provider;
  /** Raw matched secret text. Never logged, emailed, or written to the audit trail directly. */
  readonly matchedText: string;
  readonly file: string;
  readonly line: number;
  readonly ruleId: string;
  readonly entropy: number;
}

/** Outcome of attempting to rotate a leaked credential via its provider adapter. */
export interface RotationResult {
  readonly rotated: boolean;
  /** Non-secret pointer to where the new credential lives (secrets manager path, key vault reference). */
  readonly newCredentialRef: string;
  readonly oldCredentialRevoked: boolean;
  readonly error?: string;
}

/** The full record of one detection from discovery through remediation. */
export interface Finding {
  readonly id: string;
  readonly match: DetectionMatch;
  readonly policy: RotationPolicy;
  readonly validated: boolean | 'unknown';
  readonly rotation?: RotationResult;
  readonly prUrl?: string;
  readonly ownerEmail?: string;
  readonly notified: boolean;
  readonly notificationError?: string;
  readonly detectedAt: string;
}
