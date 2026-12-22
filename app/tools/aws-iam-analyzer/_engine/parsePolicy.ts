// Strict JSON reader for IAM policy documents.
//
// Why not JSON.parse: it silently keeps the last of two duplicate keys (so a
// reviewer and the analyzer can read different policies), reports no line
// numbers for evidence, and builds ordinary objects where a "__proto__" key
// is special. This reader walks the text once, character by character, with
// no regular expressions over the document, and returns plain nodes that
// carry their own line numbers and every key as written.
//
// It never throws to its caller: every failure is returned as a ParseFailure.

export const PARSE_LIMITS = {
  // AWS's own limits are far smaller (managed policies 6,144 characters,
  // role inline policies 10,240, the largest resource policies ~20-32 KB);
  // this only bounds the work done in the browser.
  maxChars: 65_536,
  maxDepth: 32,
  maxNodes: 20_000,
} as const;

export type JsonPosition = { line: number; column: number };

export type JsonEntry = { key: string; keyLine: number; value: JsonNode };

export type JsonNode =
  | { kind: "object"; line: number; entries: JsonEntry[] }
  | { kind: "array"; line: number; items: JsonNode[] }
  | { kind: "string"; line: number; value: string }
  | { kind: "number"; line: number; raw: string }
  | { kind: "boolean"; line: number; value: boolean }
  | { kind: "null"; line: number };

export type DuplicateKey = { key: string; line: number; path: string };

export type ParseSuccess = { ok: true; root: JsonNode; duplicateKeys: DuplicateKey[] };
export type ParseFailure = {
  ok: false;
  reason: "empty" | "too_large" | "too_deep" | "too_many_nodes" | "syntax";
  message: string;
  position: JsonPosition | null;
};
export type ParseResult = ParseSuccess | ParseFailure;

class ParseStop extends Error {
  constructor(
    readonly reason: ParseFailure["reason"],
    readonly detail: string,
    readonly offset: number | null
  ) {
    super(detail);
  }
}

const WHITESPACE = new Set([" ", "\t", "\n", "\r"]);

export function parsePolicyJson(text: string): ParseResult {
  if (text.trim().length === 0) {
    return { ok: false, reason: "empty", message: "No policy document was provided.", position: null };
  }
  if (text.length > PARSE_LIMITS.maxChars) {
    return {
      ok: false,
      reason: "too_large",
      message: `The document is ${text.length} characters; the limit is ${PARSE_LIMITS.maxChars}.`,
      position: null,
    };
  }

  const lineStarts = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === "\n") lineStarts.push(i + 1);
  }
  const lineAt = (offset: number) => {
    let low = 0;
    let high = lineStarts.length - 1;
    while (low < high) {
      const mid = (low + high + 1) >> 1;
      if (lineStarts[mid] <= offset) low = mid;
      else high = mid - 1;
    }
    return low + 1;
  };
  const positionAt = (offset: number): JsonPosition => {
    const line = lineAt(offset);
    return { line, column: offset - lineStarts[line - 1] + 1 };
  };

  let index = 0;
  let nodes = 0;
  const duplicateKeys: DuplicateKey[] = [];

  const fail = (detail: string, at: number = index): never => {
    throw new ParseStop("syntax", detail, at);
  };
  const describe = (at: number) =>
    at >= text.length ? "the end of the document" : `"${text[at] === "\n" ? "\\n" : text[at]}"`;

  const skipWhitespace = () => {
    while (index < text.length && WHITESPACE.has(text[index])) index += 1;
    if (text[index] === "/" && (text[index + 1] === "/" || text[index + 1] === "*")) {
      fail("Comments are not allowed in JSON policy documents.");
    }
  };

  const countNode = () => {
    nodes += 1;
    if (nodes > PARSE_LIMITS.maxNodes) {
      throw new ParseStop("too_many_nodes", `The document has more than ${PARSE_LIMITS.maxNodes} values.`, index);
    }
  };

  const readString = (): string => {
    const start = index;
    index += 1; // opening quote
    let result = "";
    while (index < text.length) {
      const char = text[index];
      if (char === '"') {
        index += 1;
        return result;
      }
      if (char === "\\") {
        const next = text[index + 1];
        const simple: Record<string, string> = {
          '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t",
        };
        if (next !== undefined && next in simple) {
          result += simple[next];
          index += 2;
          continue;
        }
        if (next === "u") {
          const hex = text.slice(index + 2, index + 6);
          if (hex.length !== 4 || ![...hex].every((c) => "0123456789abcdefABCDEF".includes(c))) {
            fail("Invalid \\u escape in a string.");
          }
          result += String.fromCharCode(parseInt(hex, 16));
          index += 6;
          continue;
        }
        fail("Invalid escape sequence in a string.");
      }
      if (char.charCodeAt(0) < 0x20) {
        fail("Unescaped control character (such as a line break) inside a string.");
      }
      result += char;
      index += 1;
    }
    return fail("A string is not closed.", start);
  };

  const readNumber = (): string => {
    const start = index;
    if (text[index] === "-") index += 1;
    const isDigit = (c: string | undefined) => c !== undefined && c >= "0" && c <= "9";
    if (text[index] === "0") {
      index += 1;
      if (isDigit(text[index])) fail("Numbers must not have leading zeros.", start);
    } else if (isDigit(text[index])) {
      while (isDigit(text[index])) index += 1;
    } else {
      fail(`Unexpected ${describe(start)}.`, start);
    }
    if (text[index] === ".") {
      index += 1;
      if (!isDigit(text[index])) fail("A decimal point must be followed by digits.");
      while (isDigit(text[index])) index += 1;
    }
    if (text[index] === "e" || text[index] === "E") {
      index += 1;
      if (text[index] === "+" || text[index] === "-") index += 1;
      if (!isDigit(text[index])) fail("An exponent must have digits.");
      while (isDigit(text[index])) index += 1;
    }
    return text.slice(start, index);
  };

  const readLiteral = (word: string) => {
    if (text.startsWith(word, index)) {
      index += word.length;
      return;
    }
    fail(`Unexpected ${describe(index)}.`);
  };

  const readValue = (depth: number, path: string): JsonNode => {
    if (depth > PARSE_LIMITS.maxDepth) {
      throw new ParseStop("too_deep", `Values are nested more than ${PARSE_LIMITS.maxDepth} levels deep.`, index);
    }
    skipWhitespace();
    countNode();
    const start = index;
    const line = lineAt(start);
    const char = text[index];

    if (char === "{") {
      index += 1;
      const entries: JsonEntry[] = [];
      const seen = new Set<string>();
      skipWhitespace();
      if (text[index] === "}") {
        index += 1;
        return { kind: "object", line, entries };
      }
      for (;;) {
        skipWhitespace();
        if (text[index] !== '"') {
          fail(text[index] === "}" ? "Trailing commas are not allowed." : `Expected a quoted key but found ${describe(index)}.`);
        }
        const keyLine = lineAt(index);
        const key = readString();
        skipWhitespace();
        if (text[index] !== ":") fail(`Expected ":" after key "${key.slice(0, 60)}".`);
        index += 1;
        const value = readValue(depth + 1, `${path}.${key}`);
        if (seen.has(key)) duplicateKeys.push({ key, line: keyLine, path: path || "(document)" });
        seen.add(key);
        entries.push({ key, keyLine, value });
        skipWhitespace();
        if (text[index] === ",") {
          index += 1;
          continue;
        }
        if (text[index] === "}") {
          index += 1;
          return { kind: "object", line, entries };
        }
        fail(`Expected "," or "}" but found ${describe(index)}.`);
      }
    }

    if (char === "[") {
      index += 1;
      const items: JsonNode[] = [];
      skipWhitespace();
      if (text[index] === "]") {
        index += 1;
        return { kind: "array", line, items };
      }
      for (;;) {
        skipWhitespace();
        if (text[index] === "]") fail("Trailing commas are not allowed.");
        items.push(readValue(depth + 1, `${path}[${items.length}]`));
        skipWhitespace();
        if (text[index] === ",") {
          index += 1;
          continue;
        }
        if (text[index] === "]") {
          index += 1;
          return { kind: "array", line, items };
        }
        fail(`Expected "," or "]" but found ${describe(index)}.`);
      }
    }

    if (char === '"') return { kind: "string", line, value: readString() };
    if (char === "t") {
      readLiteral("true");
      return { kind: "boolean", line, value: true };
    }
    if (char === "f") {
      readLiteral("false");
      return { kind: "boolean", line, value: false };
    }
    if (char === "n") {
      readLiteral("null");
      return { kind: "null", line };
    }
    if (char === "-" || (char !== undefined && char >= "0" && char <= "9")) {
      return { kind: "number", line, raw: readNumber() };
    }
    if (char === "\uFEFF") fail("The document starts with a byte-order mark (BOM); remove it.");
    return fail(`Unexpected ${describe(index)}.`);
  };

  try {
    const root = readValue(0, "");
    skipWhitespace();
    if (index < text.length) fail(`Unexpected ${describe(index)} after the end of the document.`);
    return { ok: true, root, duplicateKeys };
  } catch (error) {
    if (error instanceof ParseStop) {
      return {
        ok: false,
        reason: error.reason,
        message: error.detail,
        position: error.offset === null ? null : positionAt(Math.min(error.offset, text.length)),
      };
    }
    // RangeError from an engine stack limit or anything unforeseen: never
    // echo the input, never rethrow.
    return { ok: false, reason: "syntax", message: "The document could not be read.", position: null };
  }
}
