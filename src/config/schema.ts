import { z } from 'zod';

export const RotationPolicySchema = z.enum(['auto-rotate', 'propose-only', 'detect-only']);

export const ConfigSchema = z.object({
  policy: z
    .object({
      default: RotationPolicySchema.default('propose-only'),
      aws_access_key: RotationPolicySchema.optional(),
      aws_secret_access_key: RotationPolicySchema.optional(),
      gcp_service_account_key: RotationPolicySchema.optional(),
      azure_client_secret: RotationPolicySchema.optional(),
    })
    .default({ default: 'propose-only' }),

  ownerResolution: z.object({
    strategy: z
      .array(z.enum(['codeowners', 'git-blame', 'static-map', 'fallback-only']))
      .default(['codeowners', 'static-map', 'git-blame']),
    staticMapPath: z.string().default('.secret-owners.yml'),
    fallbackEmail: z.string().email(),
  }),

  notification: z.object({
    smtpHost: z.string(),
    smtpPort: z.number().int().positive().default(587),
    smtpUser: z.string(),
    fromAddress: z.string().email(),
  }),

  /** Azure client-secret rotation requires the App Registration object ID, which cannot be
   *  derived from a leaked secret value. Maps a leaking file path to that object ID. */
  azureAppMap: z.record(z.string(), z.string()).default({}),

  /** Key Vault name (not full URL) that newly rotated Azure client secrets are written to.
   *  Required for Azure rotation to actually deliver a usable secret; without it, Azure
   *  findings will create a new App Registration credential but fail to deliver it anywhere. */
  azureKeyVaultName: z.string().optional(),

  allowlistPath: z.string().default('.secretscanignore'),

  /**
   * File paths to skip scanning entirely, as glob patterns (single `*` wildcard, no `**`).
   * Defaults cover generated/vendored output: a bundled dist/index.js in particular contains
   * third-party SDK source with high-entropy, keyword-adjacent strings (test fixtures, hash
   * constants, base64 blobs) that trip the contextual detectors on every commit that touches
   * it, which would otherwise flood the configured owner with false-positive emails each time
   * this action's own build artifact changes.
   */
  ignorePaths: z
    .array(z.string())
    .default(['dist/*', 'build/*', 'out/*', 'node_modules/*', '*.min.js', '*.bundle.js']),
});

export type Config = z.infer<typeof ConfigSchema>;
