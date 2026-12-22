// The Dockerfile analyzer's hardcoded-secret rule. It is kept apart from the
// component so that the AI explain route, which runs on the server, can refuse
// to send exactly what the analyzer warns about.
import { HardcodedSecret } from "@/app/lib/ai/hardcodedSecret";

function isLikelyRuntimeVariableReference(value: string): boolean {
  if (!value) return false;
  const normalized = value.trim();
  if (!normalized) return false;

  return /(?:\$\{?[A-Z_][A-Z0-9_]*(?:\.[A-Z_][A-Z0-9_]*)?\}?|\$\w+|\$\{[^}]+\}|var\.|local\.|data\.|file\(|secretmanager|secretsmanager|aws_ssm_parameter|ssm:|vault:|env\.|\${\w+})/i.test(
    normalized
  );
}

function isLikelySensitiveKey(key: string): boolean {
  return /(password|passwd|passphrase|token|api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|client[_-]?secret|secret|credentials?|aws_secret_access_key|aws_access_key_id)/i.test(
    key
  );
}

function isLikelyLiteralSecret(value: string): boolean {
  if (!value) return false;
  const trimmed = value.trim().replace(/^['"]|['"]$/g, "");

  if (!trimmed || trimmed === "${" || trimmed.startsWith("$") || trimmed.includes("${")) {
    return false;
  }

  if (
    /(?:secretmanager|secretsmanager|aws_ssm_parameter|ssm:|vault:|file\(|\$\{?\w+\}?)/i.test(
      trimmed
    )
  ) {
    return false;
  }

  if (/BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY/i.test(trimmed)) {
    return true;
  }

  if (/AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}/.test(trimmed)) {
    return true;
  }

  if (/\b(?:password|token|secret|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret)\s*[:=]/i.test(trimmed)) {
    return true;
  }

  return trimmed.length >= 8 && /[A-Za-z0-9_\-+/=]{8,}/.test(trimmed);
}

// Returns `dockerfileText` with every full-line comment (a line whose first
// non-whitespace character is `#`) replaced by an empty line, while leaving
// every other line — including real instructions, and any `#` that appears
// after content on a non-comment line, which Docker itself does not treat
// as a comment — completely untouched. Line count and newline-separated
// structure are preserved, so this single representation can be consumed
// either as a whole string (for substring/pattern checks) or re-split into
// lines (for line-by-line checks) without any consumer needing its own
// comment-handling logic.
export function stripDockerfileComments(dockerfileText: string): string {
  return dockerfileText
    .split(/\r?\n/)
    .map((line) => (/^\s*#/.test(line) ? "" : line))
    .join("\n");
}

const CREDENTIAL_WORD_VALUE =
  /(?:password|passwd|passphrase|token|api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|client[_-]?secret|aws_secret_access_key|aws_access_key_id|credentials?)[\s:=]+['"]?([^'"\s]+)['"]?/gi;

// The analyzer looks at the first "<credential word> <value>" of a line. With
// `everyPair`, the later ones are included as well.
export function findHardcodedSecrets(dockerfileText: string, everyPair = false): HardcodedSecret[] {
  const found: HardcodedSecret[] = [];

  for (const line of stripDockerfileComments(dockerfileText).split(/\r?\n/)) {
    const envMatch = /^\s*(?:ARG|ENV)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
    if (envMatch) {
      const [, key, value] = envMatch;
      const cleaned = value.trim().replace(/^['"]|['"]$/g, "");
      if (isLikelySensitiveKey(key) && !isLikelyRuntimeVariableReference(cleaned) && isLikelyLiteralSecret(cleaned)) {
        found.push({ text: line, keyIndex: line.indexOf(key), valueIndex: line.length - value.length });
      }
      continue;
    }

    for (const runMatch of line.matchAll(CREDENTIAL_WORD_VALUE)) {
      const candidate = runMatch[1].trim();
      if (
        !isLikelyRuntimeVariableReference(runMatch[1]) &&
        candidate.length >= 6 &&
        !/^(?:\$|\{)/.test(candidate)
      ) {
        const valueIndex = runMatch.index + /^.*?[\s:=]+/.exec(runMatch[0])![0].length;
        found.push({ text: line, keyIndex: runMatch.index, valueIndex });
      }
      if (!everyPair) break;
    }

    if (/AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}/.test(line) || /BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY/i.test(line)) {
      found.push({ text: line, keyIndex: null });
    }
  }

  return found;
}
