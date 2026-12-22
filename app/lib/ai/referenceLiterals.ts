// What a reference can evaluate to besides the thing it refers to: the default
// in ${X:-default}, {{ x | default "y" }} or $(cat file || echo y). A reference
// is only safe if none of these is a credential, so callers judge each of them
// the way they would judge the value itself.

// --- ${...} ----------------------------------------------------------------

export type BraceReference = {
  // What it refers to, e.g. DB_PASSWORD. Empty for a computed expression.
  name: string;
  literals: string[];
  // ${X:+value}: used if X is set, so it is mostly a flag and not a fallback.
  isAlternate?: boolean;
  // Neither a name nor a name with an operator: to be read as an expression.
  isExpression?: boolean;
};

// ${env:X} (PowerShell, Log4j, Serverless), ${ssm:/path}, ${self:custom.x}
const SOURCE = /^(?:env|sys|opt|self|ssm|cf|sls|param):(?=[\w./~$-])/i;
const SOURCED_VALUE = /^(?:env|sys|opt|self|ssm|cf|sls|param):[\w./~${}-]+$/i;

// ${X:0:8}. Longer numbers are not positions: ${DB_PASSWORD:48291038}
const SUBSTRING = /^:\s*(?:-?\d{1,3}|\$\{?\w+\}?)(?::\s*(?:-?\d{1,3}|\$\{?\w+\}?))?$/;

// ${X#v}, ${X%.*}: a pattern mixing letters and digits is not a usual one, but
// it is what a wrapped password looks like (${hunter#2024}).
const patternLiterals = (pattern: string) => (/\d/.test(pattern) && /[A-Za-z]/.test(pattern) ? [pattern] : []);

export function readBrace(inner: string): BraceReference {
  const source = SOURCE.exec(inner)?.[0] ?? "";
  const body = inner.slice(source.length);
  const isShellName = source === "" && !/^[A-Za-z_]\w*(?:\.\w|\[)/.test(body);
  const name = (
    source ? /^[\w./~-]*[\w/~]/ : isShellName ? /^[!#]?[A-Za-z_]\w*/ : /^[A-Za-z_]\w*(?:\.[\w-]+|\[[^\]]*\])+/
  ).exec(body)?.[0];
  const reference = (literals: string[]): BraceReference => ({ name: name ?? "", literals });
  if (name === undefined) return { name: "", literals: [], isExpression: true };

  const rest = body.slice(name.length);
  if (rest === "") return reference([]);

  if (rest[0] === ":" && !(isShellName && (SUBSTRING.test(rest) || rest[1] === "?"))) {
    // ${X:-default}, ${X:=default}, and Spring's ${X:default}
    if (rest[1] === "+") return { ...reference([rest.slice(2)]), isAlternate: true };
    return reference([rest.slice(/[-=]/.test(rest[1] ?? "") ? 2 : 1)]);
  }
  if (isShellName) {
    if (/^:/.test(rest) || rest[0] === "?" || /^@[A-Za-z]$/.test(rest)) return reference([]);
    if (/^(?:,,?|\^\^?)(?:\[[^\]]*\]|.)?$/.test(rest)) return reference([]); // ${X,,}
    if (/^[-=]/.test(rest)) return reference([rest.slice(1)]);
    if (rest[0] === "+") return { ...reference([rest.slice(1)]), isAlternate: true };
    if (/^[#%]/.test(rest)) return reference(patternLiterals(rest));
    if (rest[0] === "/") {
      const replacement = /^\/{1,2}[^/]*\/([\s\S]*)$/.exec(rest); // ${X/a/b}
      return reference(replacement ? [replacement[1]] : patternLiterals(rest));
    }
  }
  if (/^\s*,/.test(rest)) {
    // Serverless: ${env:X, self:custom.x, 'default'}
    const defaults = rest.split(",").slice(1).map((part) => part.trim());
    return reference(defaults.filter((part) => !SOURCED_VALUE.test(part)));
  }
  return { name: "", literals: [], isExpression: true };
}

// --- {{ ... }} ---------------------------------------------------------------

const TEMPLATE_STRING = /"([^"]*)"|'([^']*)'|`([^`]*)`/g;
const TEMPLATE_DEFAULT = /\b(?:default|coalesce|or|ternary|else)\b((?:"[^"]*"|'[^']*'|`[^`]*`|[^|"'`])*)/g;
// Their numbers are lengths and positions: randAlphaNum 32
const SIZED = /\b(?:rand\w+|trunc|substr|gen\w+|repeat|n?indent)(?:[\s(]+-?\d+)+/g;

// The strings in a template, with a placeholder for what printf fills in.
export const templateStrings = (inner: string): string[] =>
  [...inner.matchAll(TEMPLATE_STRING)].map((m) => (m[1] ?? m[2] ?? m[3]).replace(/%[sdvq]/g, "x"));

// Literals that the template falls back to: | default "x", default 1234 .Values.y
export function templateFallbacks(inner: string): string[] {
  return [...inner.matchAll(TEMPLATE_DEFAULT)].flatMap(([, part]) => {
    const strings = templateStrings(part);
    const rest = part.replace(TEMPLATE_STRING, " ").replace(SIZED, " ");
    return [...strings, ...(rest.match(/(?<![\w.$-])\d[\w.]*/g) ?? [])];
  });
}

// --- $(...) and `...` ----------------------------------------------------------

// Splits on ; | && || and newlines, but not inside quotes or a nested $(...).
function splitCommands(text: string): string[] {
  const commands: string[] = [];
  let start = 0;
  let quote = "";
  let depth = 0;

  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (c === "\\" && quote !== "'") i += 1;
    else if (quote === "'") {
      if (c === "'") quote = "";
    } else if (text.startsWith("$(", i)) {
      depth += 1;
      i += 1;
    } else if (depth > 0) {
      if (c === ")") depth -= 1;
    } else if (quote) {
      if (c === quote) quote = "";
    } else if (c === '"' || c === "'") quote = c;
    else if (/[;|\n]/.test(c) || text.startsWith("&&", i)) {
      commands.push(text.slice(start, i));
      start = i + (c === "&" ? 2 : 1);
    }
  }
  return [...commands, text.slice(start)];
}

// Text that the command prints as it is, wherever in the command that happens.
// Output of any other program is not knowable here.
export function commandLiterals(command: string): string[] {
  const heredocs = [...command.matchAll(/<<-?[ \t]*["']?([A-Za-z_]\w*)["']?[^\n]*\n([\s\S]*?)\n[ \t]*\1\b/g)].map((m) => m[2]);
  const hereStrings = [...command.matchAll(/<<<[ \t]*([^|;&\n]*)/g)].map((m) => m[1]);
  const printed = [...command.matchAll(/\bprint\(\s*\\?["']([^"'\\]+)/g)].map((m) => m[1]); // python -c

  const echoed = splitCommands(command).flatMap((part) => {
    const words = /^[\s({!]*(?:(?:then|else|do|command|builtin)\s+)*(?:[\w./-]*\/)?(?:echo|printf)\s+([\s\S]*)$/.exec(part)?.[1];
    if (words === undefined) return [];
    const output = words.replace(/\s2>>?\s*(?!&1)\S+/g, " ");
    if (/(?:^|\s)1?>{1,2}\s*\S/.test(output)) return []; // printed elsewhere: >&2
    return [
      output
        .replace(/^(?:-\w+\s+)+/, "")
        .replace(/^["']?(?:%s|\\n)+["']?\s+(?=\S)/, "")
        .replace(/[\s;})]+$/, (end) => (end.includes("}") && output.includes("{") ? end : "")),
    ];
  });
  return [...heredocs, ...hereStrings, ...printed, ...echoed];
}
