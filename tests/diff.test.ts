import { describe, expect, it } from 'vitest';
import { parseAddedLines } from '../src/detection/diff.js';

describe('parseAddedLines', () => {
  it('extracts only added lines with correct new-file line numbers', () => {
    const diff = [
      'diff --git a/config.py b/config.py',
      'index 1111111..2222222 100644',
      '--- a/config.py',
      '+++ b/config.py',
      '@@ -1,3 +1,5 @@',
      ' import os',
      '-DEBUG = False',
      '+DEBUG = True',
      '+API_KEY = "AKIAABCDEFGHIJKLMNOP"',
      ' if DEBUG:',
      '     pass',
    ].join('\n');

    const added = parseAddedLines(diff);

    expect(added).toEqual([
      { file: 'config.py', line: 2, content: 'DEBUG = True' },
      { file: 'config.py', line: 3, content: 'API_KEY = "AKIAABCDEFGHIJKLMNOP"' },
    ]);
  });

  it('handles multiple files in one diff and resets state between them', () => {
    const diff = [
      'diff --git a/a.txt b/a.txt',
      '--- a/a.txt',
      '+++ b/a.txt',
      '@@ -1,1 +1,2 @@',
      ' unchanged',
      '+added in a',
      'diff --git a/b.txt b/b.txt',
      '--- a/b.txt',
      '+++ b/b.txt',
      '@@ -5,1 +5,2 @@',
      ' unchanged',
      '+added in b',
    ].join('\n');

    const added = parseAddedLines(diff);

    expect(added).toEqual([
      { file: 'a.txt', line: 2, content: 'added in a' },
      { file: 'b.txt', line: 6, content: 'added in b' },
    ]);
  });

  it('ignores added lines in newly-created binary or deleted-file diffs with /dev/null target', () => {
    const diff = ['diff --git a/deleted.txt b/deleted.txt', '--- a/deleted.txt', '+++ /dev/null', '@@ -1,1 +0,0 @@', '-gone'].join(
      '\n',
    );

    expect(parseAddedLines(diff)).toEqual([]);
  });

  it('throws on an unparseable hunk header', () => {
    const diff = ['--- a/x', '+++ b/x', '@@ garbage @@', '+line'].join('\n');
    expect(() => parseAddedLines(diff)).toThrow(/Unparseable hunk header/);
  });
});
