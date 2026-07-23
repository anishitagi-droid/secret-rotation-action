import { readFile } from 'node:fs/promises';

export interface ActionContext {
  readonly owner: string;
  readonly repo: string;
  readonly pullNumber: number;
  readonly headSha: string;
  readonly headRef: string;
}

interface PullRequestEvent {
  readonly pull_request?: {
    readonly number: number;
    readonly head: { readonly sha: string; readonly ref: string };
  };
}

export async function loadActionContext(): Promise<ActionContext> {
  const eventPath = process.env.GITHUB_EVENT_PATH;
  const repoSlug = process.env.GITHUB_REPOSITORY;
  if (!eventPath || !repoSlug) {
    throw new Error('GITHUB_EVENT_PATH and GITHUB_REPOSITORY must be set; this must run inside a GitHub Action.');
  }

  const [owner, repo] = repoSlug.split('/');
  if (!owner || !repo) {
    throw new Error(`Unexpected GITHUB_REPOSITORY format: "${repoSlug}".`);
  }

  const event = JSON.parse(await readFile(eventPath, 'utf8')) as PullRequestEvent;
  if (!event.pull_request) {
    throw new Error('This action only supports pull_request-triggered events.');
  }

  return {
    owner,
    repo,
    pullNumber: event.pull_request.number,
    headSha: event.pull_request.head.sha,
    headRef: event.pull_request.head.ref,
  };
}
