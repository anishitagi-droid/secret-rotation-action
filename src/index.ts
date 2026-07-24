import { randomUUID } from 'node:crypto';
import { Octokit } from '@octokit/rest';
import { appendAuditRecord } from './audit/log.js';
import { SECRET_TYPE_INFO } from './classification/classify.js';
import { loadAllowlist, loadConfig, resolvePolicy } from './config/load.js';
import type { Config } from './config/schema.js';
import { scan } from './detection/scanner.js';
import { loadActionContext, type ActionContext } from './github/context.js';
import { fetchFileContent, fetchPullRequestDiff, openRemediationPr } from './github/prBot.js';
import { sendOwnerNotification } from './notify/email.js';
import { resolveOwnerEmail } from './notify/ownerResolution.js';
import type { RotationAdapter } from './rotation/adapter.js';
import { UnsupportedRotationError } from './rotation/adapter.js';
import { buildAdapterRegistry } from './rotation/index.js';
import type { DetectionMatch, Finding, RotationPolicy, RotationResult } from './types.js';

const CONFIG_PATH = process.env.SECRET_ROTATION_CONFIG ?? '.secret-rotation.yml';
const AUDIT_LOG_PATH = process.env.SECRET_ROTATION_AUDIT_LOG ?? 'secret-rotation-audit.jsonl';

export interface RotationOutcome {
  readonly validated: boolean | 'unknown';
  readonly rotation: RotationResult | undefined;
  readonly prUrl: string | undefined;
}

/**
 * Runs validation, replacement issuance, delivery, revocation, and PR-opening for a single
 * detected match, in the order that matters: delivery must succeed before revocation is
 * attempted, and the remediation PR is only opened once there's a real, retrievable
 * replacement backing it — never a reference to a secret that only ever existed in this
 * process's memory.
 */
export async function attemptRotation(
  octokit: Octokit,
  ctx: ActionContext,
  config: Config,
  adapter: RotationAdapter,
  match: DetectionMatch,
  policy: RotationPolicy,
  findingId: string,
): Promise<RotationOutcome> {
  const fileContent = await fetchFileContent(octokit, ctx, match.file);
  const applicationObjectId = config.azureAppMap[match.file];
  const context = { matchedText: match.matchedText, fileContent, applicationObjectId };

  let validated: boolean | 'unknown' = 'unknown';

  try {
    validated = await adapter.validateCredential(context);

    if (validated === false) {
      return {
        validated,
        rotation: {
          rotated: false,
          newCredentialRef: '',
          oldCredentialRevoked: false,
          error: 'Credential already inactive; skipped rotation.',
        },
        prUrl: undefined,
      };
    }

    const replacement = await adapter.createReplacementCredential(context);

    try {
      await adapter.deliverReplacementCredential(context, replacement);
    } catch (deliveryError) {
      // The provider now has a live, un-revoked credential nobody but this process ever saw
      // the value of. Do NOT revoke the old one and do NOT open a PR pointing at a reference
      // with nothing behind it — surface this as a failure needing manual follow-up instead.
      return {
        validated,
        rotation: {
          rotated: false,
          newCredentialRef: '',
          oldCredentialRevoked: false,
          error:
            `New credential ${replacement.ref} was created but could not be delivered to its ` +
            `secrets store: ${(deliveryError as Error).message}. It was not revoked and the old ` +
            'credential remains active; the newly created replacement may need manual cleanup.',
        },
        prUrl: undefined,
      };
    }

    let revoked = false;
    let revocationError: string | undefined;
    if (policy === 'auto-rotate') {
      try {
        await adapter.revokeCredential(context);
        revoked = true;
      } catch (error) {
        revocationError = `Rotated but revocation failed: ${(error as Error).message}`;
      }
    }

    const rotation: RotationResult = {
      rotated: true,
      newCredentialRef: replacement.ref,
      oldCredentialRevoked: revoked,
      error: revocationError,
    };

    const findingForPr: Finding = {
      id: findingId,
      match,
      policy,
      validated,
      rotation,
      notified: false,
      detectedAt: new Date().toISOString(),
    };
    const replacedContent = fileContent.replaceAll(match.matchedText, replacement.ref);
    const prUrl = await openRemediationPr(octokit, ctx, findingForPr, replacedContent);

    return { validated, rotation, prUrl };
  } catch (error) {
    return {
      validated,
      rotation: {
        rotated: false,
        newCredentialRef: '',
        oldCredentialRevoked: false,
        error:
          error instanceof UnsupportedRotationError
            ? error.message
            : `Unexpected rotation failure: ${(error as Error).message}`,
      },
      prUrl: undefined,
    };
  }
}

/** Full lifecycle for one detected match: rotation attempt (if applicable), owner
 *  resolution, notification, and audit logging. Returns the finished Finding. */
export async function processMatch(
  octokit: Octokit,
  ctx: ActionContext,
  config: Config,
  adapters: ReadonlyMap<string, RotationAdapter>,
  match: DetectionMatch,
  auditLogPath: string,
): Promise<Finding> {
  const id = randomUUID();
  const detectedAt = new Date().toISOString();
  const policy: RotationPolicy = resolvePolicy(config, match.secretType);
  const adapter = adapters.get(match.provider);

  console.log(`Detected ${SECRET_TYPE_INFO[match.secretType].label} in ${match.file}:${match.line} (policy: ${policy}).`);

  let validated: boolean | 'unknown' = 'unknown';
  let rotation: RotationResult | undefined;
  let prUrl: string | undefined;

  if (policy !== 'detect-only' && adapter) {
    const outcome = await attemptRotation(octokit, ctx, config, adapter, match, policy, id);
    validated = outcome.validated;
    rotation = outcome.rotation;
    prUrl = outcome.prUrl;
  }

  const ownerEmail = await resolveOwnerEmail(octokit, ctx.owner, ctx.repo, match.file, config);

  let notified = false;
  let notificationError: string | undefined;
  try {
    await sendOwnerNotification(
      { id, match, policy, validated, rotation, prUrl, ownerEmail, notified: false, detectedAt },
      config,
      ownerEmail,
    );
    notified = true;
  } catch (error) {
    // A failed send (bad SMTP config, transient mail server outage) must not take down
    // processing of every other finding in this run, and must not silently vanish from the
    // audit trail either — it's recorded as its own honest outcome below.
    notificationError = (error as Error).message;
    console.error(`Failed to email the owner for finding ${id}: ${notificationError}`);
  }

  const finding: Finding = {
    id,
    match,
    policy,
    validated,
    rotation,
    prUrl,
    ownerEmail,
    notified,
    notificationError,
    detectedAt,
  };

  try {
    await appendAuditRecord(finding, auditLogPath);
  } catch (error) {
    // Same principle: one finding's disk-write failure shouldn't erase the audit trail for
    // every finding that came after it in this run.
    console.error(`Failed to write the audit record for finding ${id}: ${(error as Error).message}`);
  }

  return finding;
}

async function run(): Promise<void> {
  const githubToken = process.env.GITHUB_TOKEN;
  if (!githubToken) throw new Error('GITHUB_TOKEN environment variable is required.');

  const octokit = new Octokit({ auth: githubToken });
  const ctx = await loadActionContext();
  const config = await loadConfig(CONFIG_PATH);
  const allowlist = await loadAllowlist(config.allowlistPath);
  const adapters = buildAdapterRegistry(config);

  const diff = await fetchPullRequestDiff(octokit, ctx);
  const matches = scan(diff, { allowlist, ignorePaths: config.ignorePaths });

  if (matches.length === 0) {
    console.log('No secrets detected in this pull request.');
    return;
  }

  let anyMatchFailed = false;
  for (const match of matches) {
    try {
      await processMatch(octokit, ctx, config, adapters, match, AUDIT_LOG_PATH);
    } catch (error) {
      // processMatch already isolates the known failure points (notification, audit) from
      // each other. This is the last line of defense: an unanticipated failure while
      // handling one finding must not prevent every other finding in this diff from being
      // detected, rotated, and recorded — that would be silently incomplete, which is worse
      // than a partial run that's honest about which finding it couldn't finish.
      anyMatchFailed = true;
      console.error(`Failed to fully process a finding in ${match.file}:${match.line}:`, error);
    }
  }

  if (anyMatchFailed) {
    process.exitCode = 1;
  }
}

// Guards against the classic ESM footgun: without this check, `run()` would fire as a side
// effect of merely importing this module (e.g. from a test file that imports `processMatch`),
// not just when this file is actually executed as the action's entrypoint.
import { fileURLToPath } from 'node:url';
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  run().catch((error: unknown) => {
    console.error(error);
    process.exitCode = 1;
  });
}
