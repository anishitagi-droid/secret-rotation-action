import type { Octokit } from '@octokit/rest';
import type { ActionContext } from './context.js';
import type { Finding } from '../types.js';

export async function fetchPullRequestDiff(octokit: Octokit, ctx: ActionContext): Promise<string> {
  const response = await octokit.rest.pulls.get({
    owner: ctx.owner,
    repo: ctx.repo,
    pull_number: ctx.pullNumber,
    mediaType: { format: 'diff' },
  });
  // With mediaType.format 'diff', Octokit returns the raw diff text as `data`, but its
  // TypeScript types don't model per-media-type response shapes — this cast reflects a
  // known limitation of @octokit/rest's typings, not an assumption about runtime behavior.
  return response.data as unknown as string;
}

export async function fetchFileContent(octokit: Octokit, ctx: ActionContext, path: string): Promise<string> {
  const response = await octokit.rest.repos.getContent({ owner: ctx.owner, repo: ctx.repo, path, ref: ctx.headSha });
  if (Array.isArray(response.data) || response.data.type !== 'file' || !response.data.content) {
    throw new Error(`"${path}" is not a readable single file at ${ctx.headSha}.`);
  }
  return Buffer.from(response.data.content, 'base64').toString('utf8');
}

function prBody(finding: Finding): string {
  return [
    `A leaked \`${finding.match.secretType}\` was detected in \`${finding.match.file}:${finding.match.line}\` on this pull request's head commit.`,
    finding.rotation?.rotated
      ? `A new credential has been issued (reference: \`${finding.rotation.newCredentialRef}\`). This PR swaps the leaked value for that reference.`
      : 'Automatic rotation was not performed for this secret type; manual rotation is required.',
    '',
    '**Before merging:**',
    '- [ ] Confirm the new credential reference resolves correctly in every target environment.',
    '- [ ] Confirm the old credential has been revoked (see the notification email for status).',
  ].join('\n');
}

/** Opens a PR against the original PR's head branch that swaps the leaked value for its
 *  non-secret replacement reference. Never commits the raw new secret. */
export async function openRemediationPr(
  octokit: Octokit,
  ctx: ActionContext,
  finding: Finding,
  fileContentAfterReplacement: string,
): Promise<string> {
  const branchName = `secret-rotation/${finding.id.slice(0, 8)}`;

  await octokit.rest.git.createRef({
    owner: ctx.owner,
    repo: ctx.repo,
    ref: `refs/heads/${branchName}`,
    sha: ctx.headSha,
  });

  const existing = await octokit.rest.repos.getContent({
    owner: ctx.owner,
    repo: ctx.repo,
    path: finding.match.file,
    ref: branchName,
  });
  if (Array.isArray(existing.data) || existing.data.type !== 'file') {
    throw new Error(`"${finding.match.file}" is not a single file on branch "${branchName}".`);
  }

  await octokit.rest.repos.createOrUpdateFileContents({
    owner: ctx.owner,
    repo: ctx.repo,
    path: finding.match.file,
    branch: branchName,
    message: `Rotate leaked ${finding.match.secretType} in ${finding.match.file}`,
    content: Buffer.from(fileContentAfterReplacement, 'utf8').toString('base64'),
    sha: existing.data.sha,
  });

  const pr = await octokit.rest.pulls.create({
    owner: ctx.owner,
    repo: ctx.repo,
    title: `Rotate leaked credential in ${finding.match.file}`,
    head: branchName,
    base: ctx.headRef,
    body: prBody(finding),
  });

  return pr.data.html_url;
}
