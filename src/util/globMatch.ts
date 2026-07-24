/**
 * Minimal glob matcher (single `*` as a wildcard spanning any characters, no `**`/`?`
 * support) shared by CODEOWNERS-style owner resolution and path-based scan exclusions. Not a
 * full gitignore-syntax implementation — see callers for the specific limitations that matter
 * for their use case.
 */
export function matchesGlob(filePath: string, pattern: string): boolean {
  const normalized = pattern.startsWith('/') ? pattern.slice(1) : pattern;
  const regexSource = normalized
    .split('*')
    .map((segment) => segment.replace(/[.+?^${}()|[\]\\]/g, '\\$&'))
    .join('.*');
  const suffix = normalized.endsWith('/') ? '' : '(?:/.*)?';
  return new RegExp(`^${regexSource}${suffix}$`).test(filePath);
}
