# Rotation-Aware Secret Scanner

[![CI](https://github.com/anishitagi-droid/secret-rotation-action/actions/workflows/ci.yml/badge.svg)](https://github.com/anishitagi-droid/secret-rotation-action/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A GitHub Action that scans pull request diffs for leaked cloud credentials, rotates them via
the provider's own IAM API where that's possible, opens a remediation PR, and emails the
credential's owner — instead of stopping at "found a key."

## What it actually does, precisely

1. **Detect** — scans only lines *added* by the PR (`src/detection`). AWS access key IDs and
   GCP service account private keys are matched by signature; AWS secret access keys and
   Azure client secrets have no fixed format, so they're only flagged when a relevant keyword
   appears nearby *and* the candidate clears an entropy threshold.
2. **Classify** — maps the match to a provider and secret type (`src/classification`).
3. **Rotate** — per-provider adapters (`src/rotation`) call the real IAM API:
   - **AWS**: `iam:GetAccessKeyLastUsed` → `iam:CreateAccessKey` → **deliver the new key pair
     to Secrets Manager** → (policy-gated) `iam:DeleteAccessKey`.
   - **GCP**: `projects.serviceAccounts.keys.create` → **deliver the new key JSON to Secret
     Manager** → (policy-gated) `.keys.delete`.
   - **Azure**: `applications/{id}/addPassword` → **deliver the new secret to Key Vault**.
     Automatic *revocation* is intentionally unsupported — see "Known limitations" below.

   The delivery step is not cosmetic: it's what makes `newCredentialRef` in the remediation PR
   resolvable to something real. If delivery fails, the tool does **not** revoke the old
   credential and does **not** open the PR — it records the failure and leaves the old
   credential live rather than shipping a reference to nothing (see `src/index.ts`,
   `attemptRotation`).
4. **Open a PR** replacing the leaked value with a non-secret reference (never the new raw
   secret) on a new branch off the PR's own head (`src/github/prBot.ts`).
5. **Notify** the owner by email, resolved via CODEOWNERS → static map → git blame
   (`src/notify`), with the leak location, rotation status, and required action.
6. **Audit** every finding to a JSONL log with no secret values in it (`src/audit`).

## Setup

1. `npm install && npm run build`, then **commit `dist/index.js`**. GitHub Actions runs a JS
   action by executing `node <main>` directly against whatever's checked out — it does not
   run `npm install` or a build step for you first. `dist/index.js` is an esbuild bundle with
   every dependency inlined (see `esbuild.config.mjs`); if it's missing, stale, or unbundled
   (i.e. still `import`ing from `node_modules` instead of having everything inlined), the
   action fails immediately with `File not found` or `Cannot find module` the moment anyone
   actually uses it — CI's "Verify dist/ is committed and up to date" step exists specifically
   to catch this before it reaches a consumer.
2. Copy the `.example` files at the repo root and drop the `.example` suffix:
   `.secret-rotation.yml`, `.secret-owners.yml`, `.secretscanignore`.
3. Copy `examples/secret-rotation.workflow-example.yml.txt` to
   `.github/workflows/secret-rotation.yml` and fill in your role ARNs / workload identity
   providers. (It deliberately doesn't live in `.github/workflows/` itself: any file in that
   directory ending in `.yml`/`.yaml` is a real, active workflow to GitHub regardless of
   "example" being in the name — this repo's own dogfood run tripped over exactly that, which
   is why it isn't there.)
4. Grant the identity the workflow assumes the IAM policy below, scoped to *only* the
   accounts/service accounts/app registrations you want this tool touching. Note this now
   includes Secrets Manager / Secret Manager / Key Vault write permissions, not just the IAM
   key lifecycle calls — the tool needs somewhere to put the new credential, not just the
   ability to create one.
5. Set repo secrets: `SECRET_ROTATION_SMTP_PASSWORD`, and if you want Azure rotation,
   `AZURE_ROTATOR_TENANT_ID` / `AZURE_ROTATOR_CLIENT_ID` / `AZURE_ROTATOR_CLIENT_SECRET`.
6. If you want Azure rotation to actually deliver the new secret anywhere, set
   `azureKeyVaultName` in `.secret-rotation.yml` to the vault's name (not full URL). Without
   it, Azure findings will create a new App Registration credential and then correctly refuse
   to proceed, rather than silently dropping it.

### Least-privilege AWS IAM policy for the rotation bot

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SecretRotationBotAccessKeyLifecycle",
      "Effect": "Allow",
      "Action": [
        "iam:GetAccessKeyLastUsed",
        "iam:ListAccessKeys",
        "iam:CreateAccessKey",
        "iam:DeleteAccessKey"
      ],
      "Resource": "arn:aws:iam::*:user/*",
      "Condition": {
        "StringEquals": { "aws:PrincipalTag/allow-secret-rotation": "true" }
      }
    },
    {
      "Sid": "SecretRotationBotSecretsManagerDelivery",
      "Effect": "Allow",
      "Action": ["secretsmanager:PutSecretValue", "secretsmanager:CreateSecret"],
      "Resource": "arn:aws:secretsmanager:*:*:secret:rotatable/*"
    }
  ]
}
```

Scope the `Resource`/`Condition` down further in practice — e.g. to a path prefix
(`arn:aws:iam::123456789012:user/rotatable/*`) so the bot can never touch IAM users outside
an explicitly opted-in set. This policy deliberately excludes `iam:CreateUser`,
`iam:AttachUserPolicy`, and anything that could escalate privilege — the bot rotates keys, it
does not manage identities. Similarly, scope the Secrets Manager resource ARN to a naming
convention (e.g. a `rotatable/` prefix) rather than granting write access to every secret in
the account.

### GCP: minimum role for the rotation bot

Grant `roles/iam.serviceAccountKeyAdmin` on only the specific service accounts you want
rotatable (via a per-resource IAM binding), not at the project level. Also grant
`roles/secretmanager.admin` (or a custom role with `secretmanager.secrets.create` and
`secretmanager.versions.add`) scoped to the project, since the delivery step creates the
Secret Manager container on first use.

### Azure: app registration for the rotation bot

Needs an app registration with `Application.ReadWrite.OwnedBy` (Microsoft Graph, application
permission) — scoped to only rotate apps it owns, not `Application.ReadWrite.All`. It also
needs a Key Vault access policy (or RBAC role `Key Vault Secrets Officer`) granting
`Set`/`Get` on secrets in the vault named by `azureKeyVaultName`.

## Known limitations (by design, not oversight)

- **A leaked AWS secret access key with no adjacent access key ID cannot be auto-rotated.**
  There's no IAM API to look up a credential by its secret value — only by its key ID. This
  surfaces as an `UnsupportedRotationError` and the finding falls back to email-only,
  action-required.
- **Azure client secret revocation is not automated.** Microsoft Graph never returns
  `secretText` for an existing `passwordCredential`, so there's no way to map a leaked value
  back to the `keyId` needed to revoke it via `removePassword`. `createReplacementCredential`
  works; `revokeCredential` always throws and says so. Extending this to auto-revoke would
  require tracking `keyId` at the moment *this tool* first issues a credential — it can't be
  retrofitted onto a secret that already existed before the tool ran.
- **Root AWS account keys are out of scope.** `GetAccessKeyLastUsedCommand` won't return a
  `UserName` for them, and this is deliberate — a bot should never be able to touch root
  credentials.
- Detection is diff-based per PR, not a full-history scan. A separate "deep scan" mode over
  full git history is a natural v2 addition and isn't implemented here.
- **Only `pull_request` events are wired up**, not `push`. The architecture spec this was
  built from asked for both; only the PR path is implemented and tested. Secrets committed
  directly to a protected branch without going through a PR won't be caught by this action as
  shipped.
- **`auto-rotate` revokes as soon as delivery succeeds and the remediation PR is opened — not
  once that PR is merged and deployed.** The spec's three revocation-timing options
  ("auto-revoke immediately", "revoke-after-merge", "flag-only") collapse to two here:
  `auto-rotate` behaves like "immediately," and `propose-only` behaves like "flag-only." A
  true "revoke-after-merge" mode would need a second workflow trigger listening for the
  remediation PR being merged, which isn't implemented. If your credential is actually in use
  by a running service, `auto-rotate` will break that service the moment this action runs,
  before anyone has deployed the new value from the secrets store — treat `auto-rotate` as
  "I am fine with an immediate, unattended cutover," not as a safe default.
- **A leaked AWS access key ID and its adjacent secret value, when both appear in the same
  file (the common case for a `.env` or credentials file), are detected and processed as two
  independent findings**, not correlated into one. The access-key-ID finding rotates the
  credential successfully; the bare-secret finding for the same underlying key will fail with
  `UnsupportedRotationError` and generate its own separate email and audit record. This is
  noisy (duplicate notifications for one incident) but not unsafe — it doesn't cause a double
  rotation or a double revoke, since the second finding can't act on anything.

## Testing

`npm test` covers the deterministic core (entropy, diff parsing, the scanner's signature and
contextual rules, config schema validation, owner resolution including CODEOWNERS location
precedence), the three provider adapters (validation, replacement issuance, delivery, and
revocation, each including their failure paths), and the orchestration in `src/index.ts`
(`attemptRotation`/`processMatch`) with all external I/O mocked — in particular, tests that
lock in the delivery-before-revoke ordering and that the `validated` field on a `Finding`
reflects what `validateCredential` actually returned rather than being inferred from whether
rotation was attempted.

None of this exercises real cloud credentials or a live GitHub API — that would need an
end-to-end run against sandbox AWS/GCP/Azure accounts and a real PR, which is out of scope for
this repo's automated test suite.

## License

MIT — see [LICENSE](LICENSE).
