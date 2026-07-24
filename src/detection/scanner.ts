import type { AddedLine } from './diff.js';
import { parseAddedLines } from './diff.js';
import { shannonEntropy } from './entropy.js';
import { AWS_SECRET_KEY_SHAPE, AZURE_SECRET_SHAPE, CONTEXT_KEYWORDS, SIGNATURE_RULES } from './patterns.js';
import type { DetectionMatch } from '../types.js';
import { matchesGlob } from '../util/globMatch.js';

export interface ScanOptions {
  /** Exact values or substrings from `.secretscanignore`; any match containing one is dropped. */
  readonly allowlist: readonly string[];
  /** Glob patterns for file paths to skip scanning entirely (generated/vendored output). */
  readonly ignorePaths?: readonly string[];
}

function isAllowlisted(value: string, allowlist: readonly string[]): boolean {
  return allowlist.some((entry) => entry.length > 0 && value.includes(entry));
}

function scanSignatures(addedLines: readonly AddedLine[], allowlist: readonly string[]): DetectionMatch[] {
  const matches: DetectionMatch[] = [];

  for (const line of addedLines) {
    for (const rule of SIGNATURE_RULES) {
      // A fresh RegExp instance per line avoids `lastIndex` state leaking across lines
      // for the same global rule object.
      const regex = new RegExp(rule.regex.source, rule.regex.flags);
      for (const match of line.content.matchAll(regex)) {
        const matchedText = match[0];
        if (isAllowlisted(matchedText, allowlist)) continue;

        const entropy = shannonEntropy(matchedText);
        if (entropy < rule.minEntropy) continue;

        matches.push({
          secretType: rule.secretType,
          provider: rule.provider,
          matchedText,
          file: line.file,
          line: line.line,
          ruleId: rule.id,
          entropy,
        });
      }
    }
  }

  return matches;
}

function groupByFile(addedLines: readonly AddedLine[]): Map<string, AddedLine[]> {
  const byFile = new Map<string, AddedLine[]>();
  for (const line of addedLines) {
    const bucket = byFile.get(line.file);
    if (bucket) {
      bucket.push(line);
    } else {
      byFile.set(line.file, [line]);
    }
  }
  for (const bucket of byFile.values()) {
    bucket.sort((a, b) => a.line - b.line);
  }
  return byFile;
}

/**
 * Detects secret types with no fixed signature (AWS secret access keys, Azure client
 * secrets). A candidate token is only flagged when a relevant keyword appears on the same
 * line or within `contextWindowLines` lines above it, and its entropy clears a threshold
 * high enough to rule out identifiers, hashes, and short human-readable strings.
 */
function scanContextual(
  addedLines: readonly AddedLine[],
  allowlist: readonly string[],
  contextWindowLines = 3,
): DetectionMatch[] {
  const matches: DetectionMatch[] = [];
  const byFile = groupByFile(addedLines);

  for (const [file, lines] of byFile) {
    for (let i = 0; i < lines.length; i += 1) {
      const current = lines[i];
      if (!current) continue;

      const windowStart = Math.max(0, i - contextWindowLines);
      const windowText = lines
        .slice(windowStart, i + 1)
        .map((l) => l.content)
        .join('\n');

      if (CONTEXT_KEYWORDS.aws_secret_access_key.some((kw) => windowText.includes(kw))) {
        for (const match of current.content.matchAll(new RegExp(AWS_SECRET_KEY_SHAPE.source, AWS_SECRET_KEY_SHAPE.flags))) {
          const matchedText = match[0];
          if (isAllowlisted(matchedText, allowlist)) continue;
          const entropy = shannonEntropy(matchedText);
          if (entropy < 4.5) continue;
          matches.push({
            secretType: 'aws_secret_access_key',
            provider: 'aws',
            matchedText,
            file,
            line: current.line,
            ruleId: 'aws-secret-access-key-contextual',
            entropy,
          });
        }
      }

      if (CONTEXT_KEYWORDS.azure_client_secret.some((kw) => windowText.includes(kw))) {
        for (const match of current.content.matchAll(new RegExp(AZURE_SECRET_SHAPE.source, AZURE_SECRET_SHAPE.flags))) {
          const matchedText = match[0];
          if (isAllowlisted(matchedText, allowlist)) continue;
          const entropy = shannonEntropy(matchedText);
          if (entropy < 4.2) continue;
          matches.push({
            secretType: 'azure_client_secret',
            provider: 'azure',
            matchedText,
            file,
            line: current.line,
            ruleId: 'azure-client-secret-contextual',
            entropy,
          });
        }
      }
    }
  }

  return matches;
}

/** Runs the full detection pipeline over a unified diff and returns every match found. */
export function scan(diff: string, options: ScanOptions): DetectionMatch[] {
  const ignorePaths = options.ignorePaths ?? [];
  const addedLines = parseAddedLines(diff).filter(
    (line) => !ignorePaths.some((pattern) => matchesGlob(line.file, pattern)),
  );
  return [...scanSignatures(addedLines, options.allowlist), ...scanContextual(addedLines, options.allowlist)];
}
