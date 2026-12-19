// Credential-shaped-string detection, run against any text before it is
// sent to a third-party model provider. Intentionally conservative: a
// false positive just blocks one AI call, a false negative could leak a
// secret, so patterns favor catching too much over too little.
import { findMatchingBraceEnd, sanitizeHcl } from "@/app/lib/ai/hclLexer";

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

// --- Generic provider-credential attribute assignments -------------------
//
// Common across many providers (Terraform and otherwise) with no fixed
// token shape of their own, unlike AKIA... or ghp_.... The attribute-name
// group deliberately does NOT use a leading \b: "_" is a regex word
// character, so \b never matches between "db" and "_password" - a naive
// \bpassword\b misses the realistic, prefixed form most real credential
// variables actually use (db_password, rds_master_password,
// stripe_api_key). The (?:[A-Za-z0-9]+_)* prefix group accepts any
// number of leading snake_case segments instead.
//
// Matches a quoted literal in EITHER quote style. Does not match a bare
// reference with no quotes at all (`password = var.x`), which is the
// correct, safe pattern.
const CREDENTIAL_ATTRIBUTE_NAMES =
  "access_key|secret_key|api_key|api_token|client_secret|access_token|password|token|secret";

const CREDENTIAL_ASSIGNMENT = new RegExp(
  `(?:^|[^A-Za-z0-9])(?:[A-Za-z0-9]+_)*(?:${CREDENTIAL_ATTRIBUTE_NAMES})\\s*=\\s*(["'])((?:\\\\.|(?!\\1)[^\\\\\\n])*)\\1`,
  "gi"
);

// Splits a quoted string's content on "${...}" interpolation spans
// (honoring Terraform's "$${" escape for a literal "${", and nested
// braces inside a real interpolation expression such as
// "${jsonencode({foo = "bar"})}"), returning only the literal pieces
// outside those spans.
function literalSegmentsOutsideInterpolation(content: string): string[] {
  const segments: string[] = [];
  let current = "";
  let i = 0;

  while (i < content.length) {
    if (content[i] === "$" && content[i + 1] === "$" && content[i + 2] === "{") {
      current += "${";
      i += 3;
      continue;
    }

    if (content[i] === "$" && content[i + 1] === "{") {
      segments.push(current);
      current = "";
      let depth = 1;
      i += 2;
      while (i < content.length && depth > 0) {
        if (content[i] === "{") depth += 1;
        else if (content[i] === "}") depth -= 1;
        i += 1;
      }
      continue;
    }

    current += content[i];
    i += 1;
  }

  segments.push(current);
  return segments;
}

// A deliberately narrow, defensible heuristic for "this specific token
// looks like a generated credential rather than ordinary text" - used
// ONLY on the literal portions of a string that also contains an
// interpolation (e.g. "${var.env}-hardcodedSuffixSecretValue123"),
// where the broader "any 6+ character literal" rule below would also
// flag harmless trailing text like "-staging" or "-us-east-1". Ordinary
// words are almost always a single character class with no digits;
// region names and hostnames are typically hyphen/dot-separated into
// short pieces. A token that mixes upper, lower, and digit characters,
// or that is a long (16+) character run mixing letters and digits, is
// far more consistent with a generated secret.
function looksLikeHardcodedSecret(segment: string): boolean {
  const tokens = segment.split(/[^A-Za-z0-9]+/).filter(Boolean);

  return tokens.some((token) => {
    if (token.length < 8) return false;

    const hasDigit = /[0-9]/.test(token);
    const hasLower = /[a-z]/.test(token);
    const hasUpper = /[A-Z]/.test(token);

    if (hasDigit && hasLower && hasUpper) return true;
    return token.length >= 16 && hasDigit && (hasLower || hasUpper);
  });
}

// Honest limitation: this is a heuristic, not an entropy calculation. It
// will still miss a short, low-entropy hardcoded secret following an
// interpolation (e.g. "${var.env}-abc123"), and it is not a substitute
// for actually not hardcoding secrets. It exists to avoid blanket-
// rejecting every interpolated string, which "any 6+ character literal
// outside ${...}" would otherwise do to large amounts of harmless
// configuration.
function quotedValueLooksLikeSecret(value: string): boolean {
  if (!value.includes("${")) {
    // No interpolation at all - a plain literal. Use the broader,
    // simpler rule: any non-trivial literal is suspicious enough to
    // block, consistent with this module's stated "catch too much
    // rather than too little" policy for the straightforward case.
    return value.trim().length >= 6;
  }

  return literalSegmentsOutsideInterpolation(value).some(looksLikeHardcodedSecret);
}

function containsCredentialAssignment(text: string): boolean {
  CREDENTIAL_ASSIGNMENT.lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = CREDENTIAL_ASSIGNMENT.exec(text)) !== null) {
    if (quotedValueLooksLikeSecret(match[2])) return true;
  }

  return false;
}

// --- Terraform "sensitive = true" + hardcoded default --------------------
//
// Block-aware: finds each `variable "..." { ... }` block's real extent
// (via sanitizeHcl + findMatchingBraceEnd, so nested braces, comments,
// strings, and heredocs inside the block never confuse where it ends),
// and only associates a `sensitive = true` marker with a `default =
// "..."` literal when both appear inside the SAME block - never across
// two different variables, however close together they are written.
// Matched against sanitizeHcl's output, where the quoted label's own
// quote characters have already been blanked to spaces along with
// everything else inside them - so this must NOT require a literal `"`
// to appear, only that "variable" is eventually followed by "{".
const VARIABLE_BLOCK_HEADER = /\bvariable\b[^{]*\{/gi;
const SENSITIVE_MARKER = /\bsensitive\s*=\s*true\b/i;
const DEFAULT_LITERAL = /\bdefault\s*=\s*"([^"]*)"/gi;

function extractVariableBlocks(sanitized: string, original: string): string[] {
  const blocks: string[] = [];

  VARIABLE_BLOCK_HEADER.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = VARIABLE_BLOCK_HEADER.exec(sanitized)) !== null) {
    const openBraceIndex = match.index + match[0].length - 1;
    const closeBraceIndex = findMatchingBraceEnd(sanitized, openBraceIndex);
    if (closeBraceIndex === null) continue; // unterminated - nothing reliable to extract

    // Sliced from the ORIGINAL text, not the sanitized one, so the real
    // quoted strings inside the block are still visible below.
    blocks.push(original.slice(openBraceIndex, closeBraceIndex + 1));
  }

  return blocks;
}

function blockHasHardcodedSensitiveDefault(block: string): boolean {
  if (!SENSITIVE_MARKER.test(block)) return false;

  DEFAULT_LITERAL.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = DEFAULT_LITERAL.exec(block)) !== null) {
    const literal = match[1].trim();
    if (literal.length > 0 && !literal.startsWith("${")) return true;
  }

  return false;
}

type SensitiveDefaultScan = "found" | "none" | "incomplete";

// sanitizeHcl can fail to fully process its input (an unterminated block
// comment or heredoc blanks everything from that point to the end of the
// file - see sanitizeHcl's own docs). When that happens, this function
// must not silently report "none": a `variable` block carrying a
// hardcoded sensitive default could be sitting in the unprocessed
// remainder, and `extractVariableBlocks` would never see it, through no
// fault of its own block-boundary logic. A genuine "found" (discovered
// before sanitizeHcl gave up, if it gave up at all) still takes priority
// over "incomplete" - there is nothing ambiguous about a sensitive
// default this function actually located.
function scanSensitiveDefaultValue(text: string): SensitiveDefaultScan {
  const { sanitized, ok } = sanitizeHcl(text);
  const blocks = extractVariableBlocks(sanitized, text);

  if (blocks.some(blockHasHardcodedSensitiveDefault)) return "found";
  if (!ok) return "incomplete";
  return "none";
}

// A typed result, not a bare boolean, specifically so "I could not fully
// verify this input" is never silently collapsed into "this input is
// safe" - see containsLikelySecret below for the fail-closed boolean
// wrapper most callers want, and the Terraform route for a caller that
// uses this richer result to give the user an accurate, actionable
// error instead of the generic "credential-shaped value" message.
export type SecretScanResult =
  | { status: "clean" }
  | { status: "secret_detected" }
  | { status: "scan_incomplete" };

export function scanForSecrets(text: string): SecretScanResult {
  if (SECRET_PATTERNS.some((pattern) => pattern.test(text))) {
    return { status: "secret_detected" };
  }
  if (containsCredentialAssignment(text)) {
    return { status: "secret_detected" };
  }

  const sensitiveScan = scanSensitiveDefaultValue(text);
  if (sensitiveScan === "found") return { status: "secret_detected" };
  if (sensitiveScan === "incomplete") return { status: "scan_incomplete" };

  return { status: "clean" };
}

// Fails closed: an incomplete scan is treated the same as a detected
// secret, since nothing here can prove the input is actually clean.
// Kept as the simple boolean API existing callers (the Kubernetes and
// Dockerfile routes) already use; neither needs to change to benefit
// from the fail-closed behavior.
export function containsLikelySecret(text: string): boolean {
  return scanForSecrets(text).status !== "clean";
}
