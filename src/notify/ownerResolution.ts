import { readFile } from 'node:fs/promises';
import { load } from 'js-yaml';
import type { Octokit } from '@octokit/rest';
import type { Config } from '../config/schema.js';
import { matchesGlob } from '../util/globMatch.js';

interface CodeownersEntry {
  readonly pattern: string;
  readonly owners: readonly string[];
}

function isEnoent(error: unknown): boolean {
  return typeof error === 'object' && error !== null && (error as NodeJS.ErrnoException).code === 'ENOENT';
}

function parseCodeowners(content: string): CodeownersEntry[] {
  return content
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#'))
    .map((line) => {
      const [pattern, ...owners] = line.split(/\s+/);
      return { pattern: pattern ?? '', owners };
    })
    .filter((entry) => entry.pattern.length > 0);
}

async function resolveViaCodeowners(filePath: string): Promise<string[]> {
  // GitHub's own precedence order: .github/, then repo root, then docs/. If files exist in
  // more than one location, only the first one found is used — GitHub does not merge them.
  for (const location of ['.github/CODEOWNERS', 'CODEOWNERS', 'docs/CODEOWNERS']) {
    try {
      const content = await readFile(location, 'utf8');
      const entries = parseCodeowners(content);
      const matched = entries.filter((entry) => matchesGlob(filePath, entry.pattern));
      // CODEOWNERS semantics: later matching rules override earlier ones.
      const winner = matched.at(-1);
      if (winner) return winner.owners.map((owner) => owner.replace(/^@/, ''));
      return [];
    } catch (error) {
      if (!isEnoent(error)) throw error;
    }
  }
  return [];
}

async function resolveViaStaticMap(staticMapPath: string, filePath: string): Promise<string[]> {
  try {
    const content = await readFile(staticMapPath, 'utf8');
    const parsed = load(content) as Record<string, string[]> | null;
    if (!parsed) return [];
    for (const [pattern, owners] of Object.entries(parsed)) {
      if (matchesGlob(filePath, pattern)) return owners;
    }
    return [];
  } catch (error) {
    if (isEnoent(error)) return [];
    throw error;
  }
}

async function resolveViaGitBlame(octokit: Octokit, owner: string, repo: string, filePath: string): Promise<string[]> {
  const commits = await octokit.rest.repos.listCommits({ owner, repo, path: filePath, per_page: 1 });
  const email = commits.data[0]?.commit.author?.email;
  return email ? [email] : [];
}

/**
 * GitHub's auto-generated noreply addresses only route through GitHub's own notification
 * system; sending mail to them directly via SMTP will not reach the user.
 *
 * The stricter shape check beyond that exists because, of the three resolution strategies,
 * git-blame is the one whose candidate is NOT repo-owner-controlled: it's whatever string
 * the commit's author put in `git config user.email` before committing, which git never
 * validates and GitHub does not require to match a verified address on the account. Anyone
 * who can open a PR that introduces a leaked secret can also set that string to anything —
 * including another address entirely, multiple comma-separated addresses, or control
 * characters — and it flows directly into nodemailer's `to` field. A single-@,
 * no-embedded-whitespace-or-control-character check is deliberately conservative (it will
 * reject some cosmetically unusual but technically valid RFC 5322 addresses) because the
 * cost of under-validating here is a leaked-secret notification going somewhere the PR
 * author chose rather than the actual file owner, and this fallback only runs when
 * CODEOWNERS and the static map (both repo-controlled) didn't already resolve an owner.
 */
function isDeliverableEmail(candidate: string): boolean {
  const trimmed = candidate.trim();
  if (trimmed !== candidate) return false; // leading/trailing whitespace: not a bare address
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) return false;
  if (/[\r\n\t\0]/.test(trimmed)) return false;
  return !trimmed.toLowerCase().endsWith('users.noreply.github.com');
}

/**
 * Resolves an owner email by trying each configured strategy in order and returning the
 * first deliverable email address found, falling back to the configured fallback address.
 */
export async function resolveOwnerEmail(
  octokit: Octokit,
  repoOwner: string,
  repoName: string,
  filePath: string,
  config: Config,
): Promise<string> {
  for (const strategy of config.ownerResolution.strategy) {
    let candidates: string[] = [];
    if (strategy === 'codeowners') {
      candidates = await resolveViaCodeowners(filePath);
    } else if (strategy === 'static-map') {
      candidates = await resolveViaStaticMap(config.ownerResolution.staticMapPath, filePath);
    } else if (strategy === 'git-blame') {
      candidates = await resolveViaGitBlame(octokit, repoOwner, repoName, filePath);
    }

    const emailCandidate = candidates.find(isDeliverableEmail);
    if (emailCandidate) return emailCandidate;
  }

  return config.ownerResolution.fallbackEmail;
}
