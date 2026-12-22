// The Terraform analyzer's hardcoded-secret rules, and the comment/string
// skipping they share with its other checks. They are kept apart from the
// component so that the AI explain route, which runs on the server, can refuse
// to send exactly what the analyzer warns about.
import { HardcodedSecret } from "@/app/lib/ai/hardcodedSecret";

// Returns the index just past the double-quoted string starting at `index`
// (which must point at the opening `"`), honoring `\"` escapes. HCL has no
// single-quoted strings, so `'` is never treated as a string delimiter.
export function skipStringLiteral(text: string, index: number): number {
  let i = index + 1;

  while (i < text.length) {
    if (text[i] === "\\") {
      i += 2;
      continue;
    }
    if (text[i] === '"') {
      return i + 1;
    }
    i += 1;
  }

  return text.length;
}

// Returns the index just past a `#`/`//` line comment starting at `index`.
export function skipLineComment(text: string, index: number): number {
  const newlineIndex = text.indexOf("\n", index);
  return newlineIndex === -1 ? text.length : newlineIndex + 1;
}

// Returns the index just past the closing `*/` of a block comment starting
// at `index` (which must point at the opening `/*`).
export function skipBlockComment(text: string, index: number): number {
  const closeIndex = text.indexOf("*/", index + 2);
  return closeIndex === -1 ? text.length : closeIndex + 2;
}

// Returns `text` with every `#`/`//` line comment and `/* */` block comment
// blanked out (replaced with spaces), while leaving string-literal contents
// and every non-comment character untouched. Newlines inside a blanked
// comment span are preserved exactly, so line numbers and line-by-line
// splitting stay aligned with the original text. Used to make regex-based
// secret scans immune to a secret-shaped value that only appears inside a
// comment, mirroring the comment-safety already applied to block extraction
// via skipLineComment/skipBlockComment/skipStringLiteral.
export function stripComments(text: string): string {
  let result = "";
  let index = 0;

  while (index < text.length) {
    const char = text[index];
    const nextChar = text[index + 1];

    if (char === '"') {
      const end = skipStringLiteral(text, index);
      result += text.slice(index, end);
      index = end;
      continue;
    }

    if (char === "#" || (char === "/" && nextChar === "/")) {
      const end = skipLineComment(text, index);
      result += text.slice(index, end).replace(/[^\n]/g, " ");
      index = end;
      continue;
    }

    if (char === "/" && nextChar === "*") {
      const end = skipBlockComment(text, index);
      result += text.slice(index, end).replace(/[^\n]/g, " ");
      index = end;
      continue;
    }

    result += char;
    index += 1;
  }

  return result;
}

function isTerraformReferenceLike(value: string): boolean {
  const normalized = value.trim();
  if (!normalized) {
    return true;
  }

  return (
    normalized.startsWith("var.") ||
    normalized.startsWith("local.") ||
    normalized.startsWith("data.") ||
    normalized.startsWith("module.") ||
    normalized.includes("${") ||
    normalized.includes("file(") ||
    normalized.includes("sensitive(") ||
    normalized.includes("jsondecode(") ||
    normalized.includes("yamldecode(") ||
    normalized.includes("aws_") ||
    normalized.includes("random_") ||
    normalized.includes("tls_") ||
    normalized.includes("data.") ||
    normalized.includes("lookup(") ||
    normalized.includes("join(")
  );
}

function extractLiteralValue(rawValue: string): string | null {
  const trimmed = rawValue.trim();

  if (!trimmed) {
    return null;
  }

  if ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'"))) {
    return trimmed.slice(1, -1);
  }

  if (/^<<-?\w+/.test(trimmed)) {
    return trimmed.replace(/^<<-?\w+/, "").trim();
  }

  return trimmed;
}

// Variables with a credential-like name and a literal default, but without
// sensitive = true.
export function findUnmarkedSensitiveVariables(
  terraformText: string
): { variableName: string; secret: HardcodedSecret }[] {
  const variableBlocks = terraformText.match(/variable\s+"[^"]+"\s*\{[\s\S]*?\}/gim) || [];

  return variableBlocks.flatMap((block) => {
    const nameMatch = block.match(/variable\s+"([^"]+)"/i);
    const variableName = nameMatch ? nameMatch[1] : "";
    const loweredName = variableName.toLowerCase();
    const isSensitiveName =
      /password|secret|token|key|api_key|client_secret|private_key|credential/i.test(loweredName);
    const isMarkedSensitive = /sensitive\s*=\s*true/i.test(block);
    const literalDefault = /default\s*=\s*["'][^"']+["']/i.exec(block);

    if (!isSensitiveName || isMarkedSensitive || !literalDefault) return [];
    const valueIndex = literalDefault.index + literalDefault[0].search(/["']/);
    return [{ variableName, secret: { text: block, keyIndex: block.indexOf(variableName), valueIndex } }];
  });
}

// The credential word is looked for once per name, in a lookahead: this also
// runs on the server, where "secretsecret..." must not take quadratic time.
const CREDENTIAL_ASSIGNMENT =
  /(?<![A-Za-z0-9_])(?=[A-Za-z0-9_]*(?:password|secret|token|access_key|secret_key|api_key|private_key|client_secret|db_password))([A-Za-z0-9_]+)\s*=\s*(.+)/i;

// "key = value" on one line, quoted or not.
export function findHardcodedLines(terraformText: string): (HardcodedSecret & { key: string })[] {
  return stripComments(terraformText)
    .split(/\r?\n/)
    .filter((line) => /(?:password|secret|token|access_key|secret_key|api_key|private_key|client_secret|db_password)/i.test(line))
    .flatMap((line) => {
      const match = line.match(CREDENTIAL_ASSIGNMENT);
      if (!match) return [];

      const [, key, rawValue] = match;
      const literalValue = extractLiteralValue(rawValue.trim());
      if (
        !literalValue ||
        isTerraformReferenceLike(literalValue) ||
        literalValue === "null" ||
        literalValue === "true" ||
        literalValue === "false"
      ) {
        return [];
      }

      const keyIndex = match.index ?? 0;
      return [{ key, text: line, keyIndex, valueIndex: keyIndex + match[0].length - rawValue.length }];
    });
}

// key = "value", which may continue over lines.
export function findHardcodedAssignments(terraformText: string): HardcodedSecret[] {
  const secretPattern =
    /(^|\s)(?=[A-Za-z0-9_]*(?:password|secret|token|access_key|secret_key|api_key|private_key|client_secret|db_password))([A-Za-z0-9_]+)\s*=\s*["']([^"']+)["']/gim;
  const secretScanText = stripComments(terraformText);

  return [...secretScanText.matchAll(secretPattern)].flatMap((match) => {
    const rawValue = match[3].trim();
    const isNormalReference =
      rawValue.includes("var.") ||
      rawValue.includes("local.") ||
      rawValue.includes("data.") ||
      rawValue.includes("aws_iam") ||
      rawValue.includes("${") ||
      rawValue.includes("file(") ||
      rawValue.includes("jsondecode(") ||
      rawValue.includes("sensitive(") ||
      rawValue.includes("random_");
    if (isNormalReference) return [];

    const valueIndex = match.index + match[0].length - match[3].length - 2;
    return [{ text: secretScanText, keyIndex: match.index + match[1].length, valueIndex }];
  });
}

export function hasAwsAccessKey(terraformText: string): boolean {
  return /(?:\b(?:AKIA|ASIA)[A-Z0-9]{12,}\b|access_key\s*=\s*["'](?:AKIA|ASIA)[A-Z0-9]{12,}["'])/.test(terraformText);
}

// Everything the analyzer reports as a hardcoded credential.
export function findHardcodedSecrets(terraformText: string): HardcodedSecret[] {
  return [
    ...findUnmarkedSensitiveVariables(terraformText).map(({ secret }) => secret),
    ...findHardcodedLines(terraformText),
    ...findHardcodedAssignments(terraformText),
    ...(hasAwsAccessKey(terraformText) ? [{ text: terraformText, keyIndex: null }] : []),
  ];
}
