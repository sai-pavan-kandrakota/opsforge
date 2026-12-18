// Credential-shaped-string detection, run against any text before it is
// sent to a third-party model provider. Intentionally conservative: a
// false positive just blocks one AI call, a false negative could leak a
// secret, so patterns favor catching too much over too little.

const SECRET_PATTERNS: RegExp[] = [
  /AKIA[0-9A-Z]{16}/, // AWS access key id
  /aws_secret_access_key/i,
  /gh[pousr]_[A-Za-z0-9]{20,}/, // GitHub personal/app/oauth tokens
  /github_pat_[A-Za-z0-9_]{20,}/,
  /xox[baprs]-[A-Za-z0-9-]{10,}/, // Slack tokens
  /sk-[A-Za-z0-9]{20,}/, // OpenAI-style secret keys
  /AIza[0-9A-Za-z_-]{30,}/, // Google API keys
  /-----BEGIN (RSA|EC|DSA|OPENSSH|PGP) PRIVATE KEY-----/,
  /-----BEGIN PRIVATE KEY-----/,
];

export function containsLikelySecret(text: string): boolean {
  return SECRET_PATTERNS.some((pattern) => pattern.test(text));
}
