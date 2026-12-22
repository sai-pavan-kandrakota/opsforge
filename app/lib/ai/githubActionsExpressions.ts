// GitHub Actions "${{ ... }}" helpers for the credential scan in redact.ts.
//
// An expression is NOT proof of safety: it can contain real string literals
// (${{ secrets.X || 'ghp_...' }}). So expressions are never removed before
// scanning; these helpers only say which parts of one are references and
// which literals it can evaluate to.

// Single-quoted literals are consumed as a unit, so a "}}" inside a string
// does not end the expression early. The only definition of an expression in
// the credential scan; other patterns are built from it.
export const EXPRESSION_SOURCE = /\$\{\{(?:'[^'\n]*'|[^'}]|\}(?!\}))*\}\}/.source;
const EXPRESSION = new RegExp(EXPRESSION_SOURCE, "g");
const EXPRESSION_AT_START = new RegExp(`^${EXPRESSION_SOURCE}`);

// The expression `text` starts with, if any.
export function leadingExpression(text: string): string | null {
  return EXPRESSION_AT_START.exec(text)?.[0] ?? null;
}

const CONTEXT_REFERENCE =
  /\b(?:secrets|vars|env|inputs|github|steps|needs|matrix|jobs)(?:\.[A-Za-z0-9_-]+)+/g;

// The shared scanner blocks on the bare name AWS_SECRET_ACCESS_KEY. Inside an
// expression, `secrets.AWS_SECRET_ACCESS_KEY` is the recommended, safe form,
// so only the name within such a reference is neutralized.
export function neutralizeSafeSecretNames(text: string): string {
  return text.replace(EXPRESSION, (expression) =>
    expression.replace(CONTEXT_REFERENCE, (reference) =>
      reference.replace(/aws_secret_access_key/gi, "REFERENCED_NAME")
    )
  );
}

// A string ('' is an escaped quote), a name with its properties, or a symbol.
const TOKEN = /'(?:[^']|'')*'|[A-Za-z_][\w-]*(?:\.(?:[\w-]+|\*))*|\d[\w.]*|[=!<>]=|\|\||&&|[^\s]/g;
const COMPARISON = /^(?:[=!<>]=|[<>])$/;
// Their arguments decide the result but are not part of it.
const TESTS = /^(?:contains|startswith|endswith|hashfiles)$/i;
// What a name outside of a string can be. Any other is not a reference, so
// ${{ hunter2 }} is a value that somebody wrapped.
const KNOWN_NAME = /^(?:true|false|null|nan|infinity|github|env|vars|job|jobs|steps|runner|secrets|strategy|matrix|needs|inputs)$/i;

const isString = (token: string | undefined) => token !== undefined && token.startsWith("'");

type ResultLiteral = { text: string; index: number };

const tokenize = (expression: string): string[] => expression.replace(/^\$\{\{|\}\}$/g, "").match(TOKEN) ?? [];

// Literals the expression can evaluate to (${{ x || 'literal' }}, also without
// quotes: || 1234), as opposed to ones merely compared against
// (github.ref == 'refs/...').
export function expressionResultLiterals(expression: string): string[] {
  return resultLiterals(tokenize(expression)).map(({ text }) => text);
}

// The literals that stand in for a reference: in ${{ secrets.X || 'literal' }}
// for secrets.X, but not in secrets.X != '' && 'yes' || 'no'.
export function expressionFallbacks(expression: string): { reference: string; literals: string[] }[] {
  const tokens = tokenize(expression);
  const literals = resultLiterals(tokens);
  if (literals.length === 0) return [];

  return tokens.flatMap((token, i) => {
    const isIndexed = isString(token) && tokens[i - 1] === "[" && tokens[i + 1] === "]"; // secrets['X']
    const reference = isIndexed ? `${tokens[i - 2]}.${token.slice(1, -1)}` : token;
    if (!/^[A-Za-z_][\w-]*\./.test(reference) || COMPARISON.test(tokens[i - 1] ?? "")) return [];

    let next = i + (isIndexed ? 2 : 1);
    while (tokens[next] === ")") next += 1;
    let before = i - (isIndexed ? 3 : 1);
    while (tokens[before] === "(") before -= 1;
    // ${{ secrets.X == '' && 'literal' || secrets.X }}
    const replaced = tokens[before] === "||" ? before - 1 : -1;
    const isFollowed = tokens[next] === "||";
    const after = literals
      .filter(({ index }) => index === replaced || (isFollowed && index > next))
      .map(({ text }) => text);
    return after.length > 0 ? [{ reference, literals: after }] : [];
  });
}

function resultLiterals(tokens: string[]): ResultLiteral[] {
  const literals: ResultLiteral[] = [];
  const open: { name: string; argument: number; isTest: boolean }[] = [];

  tokens.forEach((token, i) => {
    const [previous, next] = [tokens[i - 1], tokens[i + 1]];
    const call = open[open.length - 1];

    if (token === "(" || token === "[") {
      const name = previous !== undefined && /^[\w.*\])-]+$/.test(previous) ? previous : "";
      const isIndex = token === "[" && name !== "";
      open.push({ name, argument: 0, isTest: Boolean(call?.isTest) || isIndex || TESTS.test(name) });
    } else if (token === ")" || token === "]") {
      open.pop();
    } else if (token === ",") {
      if (call) call.argument += 1;
    } else if (call?.isTest) {
      return;
    } else if (isString(token)) {
      // Comparing two literals refers to nothing, so it excuses neither.
      const isCompared =
        (COMPARISON.test(previous ?? "") && !isString(tokens[i - 2])) ||
        (COMPARISON.test(next ?? "") && !isString(tokens[i + 2]));
      if (isCompared) return;

      const text = token.slice(1, -1).replace(/''/g, "'");
      if (/^join$/i.test(call?.name ?? "") && call.argument === 1 && text.length <= 3) return; // separator
      literals.push({ text: /^format$/i.test(call?.name ?? "") ? text.replace(/\{\d+\}/g, "") : text, index: i });
    } else if (/^\d/.test(token)) {
      if (!COMPARISON.test(previous ?? "") && !COMPARISON.test(next ?? "")) literals.push({ text: token, index: i });
    } else if (/^[A-Za-z_][\w-]*$/.test(token) && next !== "(" && next !== "[" && !KNOWN_NAME.test(token)) {
      literals.push({ text: token, index: i });
    }
  });
  return literals;
}
