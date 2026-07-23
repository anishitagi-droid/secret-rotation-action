import type { Provider, SecretType } from '../types.js';

export interface SecretTypeInfo {
  readonly label: string;
  readonly provider: Provider;
}

export const SECRET_TYPE_INFO: Readonly<Record<SecretType, SecretTypeInfo>> = {
  aws_access_key: { label: 'AWS IAM Access Key', provider: 'aws' },
  aws_secret_access_key: { label: 'AWS IAM Secret Access Key', provider: 'aws' },
  gcp_service_account_key: { label: 'GCP Service Account Key', provider: 'gcp' },
  azure_client_secret: { label: 'Azure AD App Registration Client Secret', provider: 'azure' },
};
