export interface AddedLine {
  readonly file: string;
  readonly line: number;
  readonly content: string;
}

const HUNK_HEADER = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/;

/**
 * Parses a unified diff (as returned by the GitHub REST API's `diff` media type) and
 * returns only lines added by this change, each tagged with its 1-based line number in the
 * new file. Removed and unchanged context lines are excluded on purpose: a secret that only
 * existed in a removed line was not introduced by this diff, and re-flagging every context
 * line on every PR would make the scanner re-report secrets already handled by prior scans.
 */
export function parseAddedLines(diff: string): AddedLine[] {
  const added: AddedLine[] = [];
  let currentFile: string | null = null;
  let newLineNumber = 0;

  for (const rawLine of diff.split('\n')) {
    if (rawLine.startsWith('+++ ')) {
      const path = rawLine.slice(4).trim();
      currentFile = path === '/dev/null' ? null : path.replace(/^b\//, '');
      continue;
    }

    if (rawLine.startsWith('@@')) {
      const header = HUNK_HEADER.exec(rawLine);
      if (!header?.[1]) {
        throw new Error(`Unparseable hunk header: "${rawLine}"`);
      }
      newLineNumber = Number.parseInt(header[1], 10);
      continue;
    }

    if (currentFile === null) continue;

    if (rawLine.startsWith('+')) {
      added.push({ file: currentFile, line: newLineNumber, content: rawLine.slice(1) });
      newLineNumber += 1;
    } else if (rawLine.startsWith('-')) {
      // Removed line: does not exist in the new file, so it does not consume a line number.
    } else if (rawLine.startsWith('\\')) {
      // "\ No newline at end of file" marker: not a content line.
    } else {
      // Context line: unchanged, present in both old and new file.
      newLineNumber += 1;
    }
  }

  return added;
}
