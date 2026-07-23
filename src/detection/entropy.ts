/**
 * Shannon entropy in bits per character. Used to reject low-entropy matches that fit a
 * secret's shape but are clearly not random (e.g. "AKIAEXAMPLE1234567890", repeated
 * placeholder strings in test fixtures).
 */
export function shannonEntropy(input: string): number {
  if (input.length === 0) return 0;

  const counts = new Map<string, number>();
  for (const char of input) {
    counts.set(char, (counts.get(char) ?? 0) + 1);
  }

  let entropy = 0;
  for (const count of counts.values()) {
    const probability = count / input.length;
    entropy -= probability * Math.log2(probability);
  }
  return entropy;
}
