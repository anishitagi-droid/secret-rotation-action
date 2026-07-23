import { readFile } from 'node:fs/promises';
import { load } from 'js-yaml';
import type { Octokit } from '@octokit/rest';
import type { Config } from '../config/schema.js';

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

/** Minimal CODEOWNERS-style glob matcher: '*' as a wildcard, directory-prefix patterns. */
function matchesPattern(filePath: string, pattern: string): boolean {
  const normalized = pattern.startsWith('/') ? pattern.slice(1) : pattern;
  const regexSource = normalized
    .split('*')
    .map((segment) => segment.replace(/[.+?^${}()|[\]\\]/g, '\\$&'))
    .join('.*');
  const suffix = normalized.endsWith('/') ? '' : '(?:/.*)?';
  return new RegExp(`^${regexSource}${suffix}$`).test(filePath);
}

async function resolveViaCodeowners(filePath: string): Promise<string[]> {
  // GitHub's own precedence order: .github/, then repo root, then docs/. If files exist in
  // more than one location, only the first one found is used — GitHub does not merge them.
  for (const location of ['.github/CODEOWNERS', 'CODEOWNERS', 'docs/CODEOWNERS']) {
    try {
      const content = await readFile(location, 'utf8');
      const entries = parseCodeowners(content);
      const matched = entries.filter((entry) => matchesPattern(filePath, entry.pattern));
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
      if (matchesPattern(filePath, pattern)) return owners;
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

/** GitHub's auto-generated noreply addresses only route through GitHub's own notification
 *  system; sending mail to them directly via SMTP will not reach the user. */
function isDeliverableEmail(candidate: string): boolean {
  return candidate.includes('@') && !candidate.toLowerCase().endsWith('users.noreply.github.com');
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
