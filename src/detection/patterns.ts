import type { Provider, SecretType } from '../types.js';

export interface SignatureRule {
  readonly id: string;
  readonly secretType: SecretType;
  readonly provider: Provider;
  readonly regex: RegExp;
  readonly minEntropy: number;
}

/**
 * High-confidence rules: the secret's own format is a reliable enough signature to detect
 * on its own, without needing surrounding context.
 */
export const SIGNATURE_RULES: readonly SignatureRule[] = [
  {
    id: 'aws-access-key-id',
    secretType: 'aws_access_key',
    provider: 'aws',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    minEntropy: 3.0,
  },
  {
    id: 'gcp-service-account-private-key',
    secretType: 'gcp_service_account_key',
    provider: 'gcp',
    regex: /-----BEGIN PRIVATE KEY-----[\s\S]+?-----END PRIVATE KEY-----/g,
    minEntropy: 4.0,
  },
];

/**
 * Secret types with no distinctive format of their own. A bare 40-char base64 token or a
 * bare Azure secret string is indistinguishable from a hash or a random ID in isolation, so
 * these are only flagged when a relevant keyword appears nearby. This trades recall for
 * precision on purpose: it will miss some leaks, but it won't spam owners and burn rotation
 * API calls on every hex digest that happens to be 40 characters long.
 */
export const CONTEXT_KEYWORDS: Readonly<Record<'aws_secret_access_key' | 'azure_client_secret', readonly string[]>> = {
  aws_secret_access_key: ['aws_secret_access_key', 'AWS_SECRET_ACCESS_KEY', 'secretAccessKey', 'SecretAccessKey'],
  azure_client_secret: ['AZURE_CLIENT_SECRET', 'azure_client_secret', 'clientSecret', 'client_secret'],
};

/** Shape of an AWS secret access key: 40 characters from the base64 alphabet, no padding. */
export const AWS_SECRET_KEY_SHAPE = /\b[A-Za-z0-9/+]{40}\b/g;

/**
 * Shape of a plausible Azure AD client secret value. Azure secret values vary by format
 * generation (older opaque strings vs. newer values containing '~'); this is deliberately
 * loose and relies on the context-keyword requirement above to control false positives.
 */
export const AZURE_SECRET_SHAPE = /\b[A-Za-z0-9_~.-]{34,44}\b/g;
