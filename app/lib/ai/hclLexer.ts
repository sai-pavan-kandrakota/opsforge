// Shared, minimal HCL lexing helpers used by both the Terraform snippet
// shape validator and the redaction scanner. Neither consumer is, or
// should become, a real HCL parser - this file only answers two narrow
// questions both of them need answered safely: "where do strings,
// comments, and heredocs actually end" and "where does this specific
// brace actually close", both while correctly ignoring delimiter-shaped
// characters that appear inside strings/comments/heredocs rather than
// as real structure.

export type SanitizeResult = { sanitized: string; ok: boolean };

// Replaces every character inside a string, line comment, block comment,
// or heredoc body with a space (preserving line breaks and overall
// length - every index in `sanitized` corresponds to the same index in
// the original text), so brace-balance and block-header checks never
// look inside them. `ok` is false if any of those is left unterminated.
//
// Known heuristic limitation: a double-quoted string containing its own
// unescaped quotes inside a "${...}" interpolation (rare, but allowed by
// real HCL) can cause this to misjudge where the string ends. Treating
// the whole quoted run up to the next unescaped `"` as one opaque unit
// is a deliberate simplification, not an oversight.
export function sanitizeHcl(text: string): SanitizeResult {
  let result = "";
  let i = 0;
  const n = text.length;
  let ok = true;

  while (i < n) {
    const c = text[i];

    if (c === "#" || (c === "/" && text[i + 1] === "/")) {
      let j = i;
      while (j < n && text[j] !== "\n") j += 1;
      result += text.slice(i, j).replace(/[^\n]/g, " ");
      i = j;
      continue;
    }

    if (c === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      if (end === -1) {
        result += text.slice(i).replace(/[^\n]/g, " ");
        return { sanitized: result, ok: false };
      }
      result += text.slice(i, end + 2).replace(/[^\n]/g, " ");
      i = end + 2;
      continue;
    }

    if (c === '"') {
      let j = i + 1;
      let terminated = false;
      while (j < n) {
        if (text[j] === "\\") {
          j += 2;
          continue;
        }
        if (text[j] === '"') {
          j += 1;
          terminated = true;
          break;
        }
        if (text[j] === "\n") break; // a real string never spans a raw newline
        j += 1;
      }
      result += text.slice(i, j).replace(/[^\n]/g, " ");
      i = j;
      if (!terminated) ok = false;
      continue;
    }

    const heredocMatch = /^<<-?[ \t]*([A-Za-z_][A-Za-z0-9_]*)/.exec(text.slice(i));
    if (heredocMatch) {
      const delimiter = heredocMatch[1];
      const markerLength = heredocMatch[0].length;
      const searchFrom = i + markerLength;
      const closePattern = new RegExp(`\\n[ \\t]*${delimiter}\\b`);
      const closeMatch = closePattern.exec(text.slice(searchFrom));
      if (!closeMatch || closeMatch.index === undefined) {
        result += text.slice(i).replace(/[^\n]/g, " ");
        return { sanitized: result, ok: false };
      }
      const closeEndIndex = searchFrom + closeMatch.index + closeMatch[0].length;
      result += text.slice(i, closeEndIndex).replace(/[^\n]/g, " ");
      i = closeEndIndex;
      continue;
    }

    result += c;
    i += 1;
  }

  return { sanitized: result, ok };
}

// Blanks comments only. A heredoc is kept as it is: "#" and "//" in it belong to
// whatever it holds.
export function stripHclComments(text: string): string {
  const blank = (part: string) => part.replace(/[^\n]/g, " ");
  return text.replace(
    /"(?:\\[^\n]|[^"\\\n])*"?|(#|\/\/)[^\n]*|(\/\*)[\s\S]*?(?:\*\/|$)|<<-?[ \t]*([A-Za-z_]\w*)[\s\S]*?(?:\n[ \t]*\3\b|$)/g,
    (part, line, block) => (line || block ? blank(part) : part)
  );
}

export function isBalanced(sanitized: string): boolean {
  const stack: string[] = [];
  const closerFor: Record<string, string> = { "}": "{", "]": "[", ")": "(" };

  for (const c of sanitized) {
    if (c === "{" || c === "[" || c === "(") {
      stack.push(c);
    } else if (c === "}" || c === "]" || c === ")") {
      if (stack.pop() !== closerFor[c]) return false;
    }
  }

  return stack.length === 0;
}

// Given text already run through sanitizeHcl (so brace characters inside
// strings/comments/heredocs are gone), finds the index of the "}" that
// closes the "{" at `openBraceIndex`. Returns null if unterminated. Only
// tracks curly braces, deliberately - this exists to find one HCL
// block's own extent (e.g. a single `variable "x" { ... }`), not to
// validate general delimiter balance (see isBalanced for that).
export function findMatchingBraceEnd(sanitized: string, openBraceIndex: number): number | null {
  if (sanitized[openBraceIndex] !== "{") return null;

  let depth = 0;
  for (let i = openBraceIndex; i < sanitized.length; i += 1) {
    if (sanitized[i] === "{") {
      depth += 1;
    } else if (sanitized[i] === "}") {
      depth -= 1;
      if (depth === 0) return i;
    }
  }

  return null;
}
