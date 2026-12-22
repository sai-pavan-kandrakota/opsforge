// Decides whether one value assigned to a credential-named key is a literal
// credential or only a reference to one kept elsewhere. Every detection rule
// in redact.ts goes through this file, so a safe reference is recognized the
// same way everywhere - and a literal next to, or inside, a reference
// (${X:-hunter2}, ${{ secrets.X || 'hunter2' }}) is never masked by it.
//
// Policy: anything not recognizably a reference counts as a literal.
import { CredentialMap, describeEntry, describeKey, Harmless } from "@/app/lib/ai/credentialKeys";
import { hasRandomSegment, isHarmlessMetadata } from "@/app/lib/ai/credentialMetadata";
import { expressionResultLiterals, leadingExpression } from "@/app/lib/ai/githubActionsExpressions";
import { commandLiterals, readBrace, templateFallbacks, templateStrings } from "@/app/lib/ai/referenceLiterals";
import { stripComments } from "@/app/tools/terraform-analyzer/hardcodedSecrets";

// Bounds the work done on adversarial input. A reference longer than this is
// not recognized as one, which makes the value count as a literal.
const MAX_REFERENCE_LENGTH = 1000;
const MAX_VALUE_LENGTH = 2000;
// No real configuration nests a credential map this deeply. Beyond it, the map
// counts as holding a literal rather than being walked.
const MAX_MAP_DEPTH = 20;

const NON_VALUES = /^(?:null|nil|none|undefined|~|true|false|yes|no|on|off)$/i;

// A pointer to an entry in a secret store or a mounted secret file. Each form
// must match as a whole, with at least two path segments.
const MANAGED_REFERENCES: RegExp[] = [
  /^(?:op|vault|ssm|awssm|gcpsm|sm|secretsmanager|secretmanager|keyvault|azurekeyvault|bws|doppler|ref\+[a-z]+):\/\/[\w.${}-]+\/[\w./%+#?=&${}-]+$/i,
  /^vault:[\w.-]+\/[\w./-]+(?:#[\w.-]+)?$/i,
  /^arn:aws[\w-]*:(?:secretsmanager|ssm):[\w-]*:\d*:[\w:/.*+=@-]+$/,
  /^projects\/[\w${}.-]+\/secrets\/[\w${}.-]+(?:\/versions\/\w+)?$/,
  /^\/(?:var\/)?run\/secrets\/[\w./-]+$/,
  // An SSH public key
  /^(?:[\w.-]+:)?(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-[\w-]+) [A-Za-z0-9+/=]+(?: [\w.@-]+)?$/,
];

// Ids that secret stores generate, which are not secret themselves.
const STORE_ID = /[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|(?<![A-Za-z0-9])[a-z0-9]{26}(?![A-Za-z0-9])/g;

// op://prod/db/password, but not op://hunter2hunter2/x: the path has to read
// like one. ARNs and public keys have random parts by nature.
function isManagedReference(value: string): boolean {
  if (!MANAGED_REFERENCES.some((pattern) => pattern.test(value))) return false;
  return /^arn:|ssh-|^ecdsa-|:ecdsa-/.test(value) || !hasRandomSegment(value.replace(STORE_ID, "id"));
}

// BuildKit's "--secret id=npmrc,src=.npmrc" names a secret. Only valid for
// that option: "password: id=hunter2" is a literal.
export function isBuildKitSecret(key: string, value: string): boolean {
  return (
    /^-*secrets?$/i.test(key) &&
    /^["']?(?:type=\w+,)?id=[\w.-]+(?:,(?:src|source|env|type|target)=[\w./~-]+)*["']?(?=[\s\\]|$)/.test(value)
  );
}

function isPlainLiteral(value: string): boolean {
  const trimmed = value.replace(/^[\s"'\\]+|[\s"'\\]+$/g, "");
  if (NON_VALUES.test(trimmed)) return false;
  return /[A-Za-z0-9\u0080-\uffff]/.test(trimmed) || trimmed.length >= 6;
}

export function findClose(text: string, start: number, open: string, close: string): number | null {
  let depth = 1;
  const limit = Math.min(text.length, start + MAX_REFERENCE_LENGTH);
  for (let i = start; i < limit; i += 1) {
    if (text[i] === open) depth += 1;
    else if (text[i] === close) {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return null;
}

// Which reference syntaxes mean something where a value was found. Anything
// else is just characters of a literal.
export type ReferenceRules = {
  // "$name". Without it only $UPPER_CASE counts, since $ecret123 in a place
  // that expands nothing is a literal.
  anyVariable: boolean;
  // $(command) and `command`
  commands: boolean;
  // Kubernetes' own $(VAR_NAME)
  kubernetesVariables?: boolean;
  // "\$" is a dollar sign. Elsewhere it may be meant for a second shell, as in
  // bash -c "... \$TOKEN", so only $UPPER_CASE and the like count after it.
  escapedDollar?: boolean;
  // Accepts literals that look like what the key promises (TOKEN_TTL=3600).
  harmless?: Harmless;
};

export const SHELL: ReferenceRules = { anyVariable: true, commands: true };
// Scripts, but in a spot or quoting style that is probably not expanded.
export const SCRIPT_TEXT: ReferenceRules = { anyVariable: false, commands: true };
// Dockerfile ENV/ARG/LABEL: variables are expanded, commands are not run.
export const DOCKERFILE_ENV: ReferenceRules = { anyVariable: true, commands: false, escapedDollar: true };
// YAML values and other plain data: nothing runs.
export const DATA: ReferenceRules = { anyVariable: false, commands: false };
export const KUBERNETES_DATA: ReferenceRules = { ...DATA, kubernetesVariables: true };

type Reference = { end: number; literals: string[] };

function braceReferenceLiterals(inner: string): string[] {
  const { literals, isExpression } = readBrace(inner);
  return isExpression && hclExpressionHasLiteral(inner, 1) ? [inner] : literals;
}

const LETTERS_AND_DIGITS = /^(?=.*\d)[A-Za-z0-9]+$/;

// $(whoami), $(./mint) or anything with arguments - but not $(hunter2), which
// is far more likely to be a value someone wrapped than a program's name.
function isCommand(inner: string): boolean {
  const body = inner.trim();
  if (/\s|^\(/.test(body)) return true;
  return /^[\w./~$<{}-]+$/.test(body) && !LETTERS_AND_DIGITS.test(body);
}

// {{ .Values.x }}, {{ db_password }}, {{ lookup('env', 'X') }} - but not
// {{hunter2}} or {{p@ss!}}, which no template engine would be given.
function isTemplateExpression(inner: string): boolean {
  const body = inner.replace(/^-|-$/g, "").trim();
  // {{ db-password }} is a name, {{ correct-horse-battery }} need not be.
  if (/^[A-Za-z]\w*(?:-\w+)+$/.test(body) && describeKey(body) === null) return false;
  const syntax = body.replace(/"[^"]*"|'[^']*'/g, '""'); // strings are judged separately
  return !/[^\w\s.$()|"',:[\]/=~+-]/.test(syntax) && !LETTERS_AND_DIGITS.test(body) && body !== "";
}

function readReference(text: string, i: number, rules: ReferenceRules): Reference | null {
  if (text.startsWith("${{", i)) {
    const window = text.slice(i, i + MAX_REFERENCE_LENGTH);
    const expression = leadingExpression(window);
    return expression === null
      ? null
      : { end: i + expression.length, literals: expressionResultLiterals(expression) };
  }

  if (text.startsWith("{{", i)) {
    const end = text.slice(i, i + MAX_REFERENCE_LENGTH).indexOf("}}");
    if (end === -1) return null;
    const inner = text.slice(i + 2, i + end);
    if (!isTemplateExpression(inner)) return null;
    return {
      end: i + end + 2,
      literals: [...templateStrings(inner), ...templateFallbacks(inner)],
    };
  }

  if (text.startsWith("${", i)) {
    const close = findClose(text, i + 2, "{", "}");
    return close === null
      ? null
      : { end: close + 1, literals: braceReferenceLiterals(text.slice(i + 2, close)) };
  }

  if (text.startsWith("$(", i) && !rules.commands) {
    const match = rules.kubernetesVariables
      ? /^\$\([A-Z_][A-Z0-9_]*\)/.exec(text.slice(i, i + 200))
      : null;
    return match ? { end: i + match[0].length, literals: [] } : null;
  }

  if (text.startsWith("$(", i)) {
    // The command inside is scanned in its own right by redact.ts.
    const close = findClose(text, i + 2, "(", ")");
    if (close === null) return null;
    const command = text.slice(i + 2, close);
    if (!isCommand(command)) return null;
    return { end: close + 1, literals: commandLiterals(command) };
  }

  if (text[i] === "`") {
    if (!rules.commands) return null;
    const close = text.slice(i + 1, i + MAX_REFERENCE_LENGTH).indexOf("`");
    const command = text.slice(i + 1, i + 1 + close);
    return close === -1 || !isCommand(command) ? null : { end: i + close + 2, literals: commandLiterals(command) };
  }

  if (text[i] === "$") {
    const pattern =
      rules.anyVariable
        ? /^\$(?:env:)?(?:[A-Za-z_]\w*|[0-9@*#?])/
        : /^\$(?:env:)?[A-Z_][A-Z0-9_]*(?![a-z0-9])/;
    const match = pattern.exec(text.slice(i, i + 200));
    return match ? { end: i + match[0].length, literals: [] } : null;
  }

  return null;
}

// A backslash and what it escapes, if that is a dollar sign or another backslash.
function readEscape(text: string, i: number, rules: ReferenceRules): string {
  if (text[i] !== "\\" || !/[\\$]/.test(text[i + 1] ?? "")) return "";
  const isDeferred = text[i + 1] === "$" && !rules.escapedDollar;
  return isDeferred && readReference(text, i + 1, { ...rules, anyVariable: false }) ? "" : text.slice(i, i + 2);
}

// The only readable text accepted beside a reference ("Bearer ${TOKEN}").
// Anything else (${PREFIX}hunter2, "${var.env}-staging") is ambiguous under a
// credential-named key, so it counts as a literal.
function isOnlyAuthScheme(text: string): boolean {
  return /^[^A-Za-z0-9\u0080-\uffff]*(?:bearer|basic|token)?[^A-Za-z0-9\u0080-\uffff]*$/i.test(text);
}

export function isCredentialLiteral(raw: string, rules: ReferenceRules): boolean {
  const value = raw.trim();
  let remainder = "";
  let outline = ""; // the same with a placeholder for every reference
  let hasReference = false;

  for (let i = 0; i < value.length; ) {
    const escape = readEscape(value, i, rules);
    const reference = "$`{".includes(value[i]) ? readReference(value, i, rules) : null;
    if (escape) {
      remainder += escape;
      outline += escape;
      i += escape.length;
    } else if (reference) {
      hasReference = true;
      if (reference.literals.some((literal) => isCredentialLiteral(literal, rules))) return true;
      outline += "x";
      i = reference.end;
    } else {
      remainder += value[i];
      outline += value[i];
      i += 1;
    }
  }

  const unquoted = value.replace(/^["']|["']$/g, "");
  if (isManagedReference(unquoted)) return false;
  if (hasReference && isOnlyAuthScheme(remainder)) return false;
  return isPlainLiteral(remainder) && !rules.harmless?.(outline);
}

// For a key with a name of its own: the place it is in decides which
// references count, its name decides which literals are fine.
export const withHarmless = (rules: ReferenceRules, harmless: Harmless): ReferenceRules =>
  harmless ? { ...rules, harmless } : rules;

// --- Shell words ----------------------------------------------------------

// Evaluates the shell word starting at `start` (after KEY= or a flag). Quotes
// around the whole `"KEY=value"` are handled: a quote that only closes such
// an outer string ends the word.
export function shellWordIsLiteral(
  text: string,
  start: number,
  rules: ReferenceRules = SHELL
): boolean {
  const limit = Math.min(text.length, start + MAX_VALUE_LENGTH);
  let i = start;
  let word = "";
  let readAnything = false;

  while (i < limit) {
    const quote = /^\\?["']/.exec(text.slice(i, i + 2))?.[0];
    if (quote) {
      const bodyStart = i + quote.length;
      const newline = text.indexOf("\n", bodyStart);
      const lineEnd = newline === -1 ? text.length : newline;
      let close = text.indexOf(quote, bodyStart);
      while (quote === '"' && close > 0 && text[close - 1] === "\\") {
        close = text.indexOf(quote, close + 1);
      }
      const closed = close !== -1 && close < lineEnd;
      const body = text.slice(bodyStart, Math.min(closed ? close : lineEnd, limit));

      const closesOuterString = readAnything ? !closed || /\s/.test(body) : !closed && /^\s/.test(body);
      if (closesOuterString) break;
      if (body && isCredentialLiteral(body, quote.endsWith("'") ? { ...rules, anyVariable: false } : rules)) return true;
      if (!closed) break;
      i = close + quote.length;
      readAnything = true;
      continue;
    }

    const escape = readEscape(text, i, rules);
    const reference = "$`{".includes(text[i]) ? readReference(text, i, rules) : null;
    if (escape) {
      word += escape;
      i += escape.length;
    } else if (reference) {
      word += text.slice(i, reference.end);
      i = reference.end;
    } else if (
      /[\s;&|<>),\]}]/.test(text[i]) ||
      /^\\(?:[nrt]|\r?\n|$)/.test(text.slice(i, i + 3))
    ) {
      break;
    } else {
      word += text[i];
      i += 1;
    }
    readAnything = true;
  }

  return word !== "" && isCredentialLiteral(word, rules);
}

// --- YAML / JSON values ---------------------------------------------------

// The lines of the block scalar whose content starts after the newline that
// `text` starts with.
function blockScalarLines(text: string): string[] {
  const lines = text.split("\n").slice(1);
  const indentOf = (line: string) => /^[ \t]*/.exec(line)?.[0].length ?? 0;
  const indent = indentOf(lines.find((line) => line.trim() !== "") ?? "");
  const end = lines.findIndex((line) => line.trim() !== "" && indentOf(line) < indent);
  return lines.slice(0, end === -1 ? undefined : end).filter((line) => line.trim() !== "");
}

// ["a", "b"] with the opening bracket at `open`, possibly over several lines.
// Lists of mappings are evaluated by braceMapHasLiteral.
function flowListHasLiteral(text: string, open: number, rules: ReferenceRules): boolean {
  const window = text.slice(open + 1, open + MAX_VALUE_LENGTH);
  if (/^\s*(?:\{(?!\{)|$)/.test(window)) return false;
  for (const [item, double, single] of window.matchAll(
    /\\?"((?:[^"\\\n]|\\(?!"))*)\\?"|'([^'\n]*)'|\]|[^\s,\]"'\\]+/g
  )) {
    if (item === "]") return false;
    if (isCredentialLiteral(double ?? single ?? item, rules)) return true;
  }
  return false;
}

// Evaluates the value after "key:". `inline` means the key was not at the
// start of its line (flow mapping, JSON, or text inside a string), so an
// unquoted value ends at the next delimiter instead of at the line end.
export function yamlValueIsLiteral(
  text: string,
  start: number,
  inline: boolean,
  rules: ReferenceRules
): boolean {
  const newline = text.indexOf("\n", start);
  const lineEnd = newline === -1 ? text.length : newline;
  const line = text.slice(start, Math.min(lineEnd, start + MAX_VALUE_LENGTH));
  const value = line.trim().replace(/^(?:[&!][^\s"']*\s+)+/, ""); // anchors and tags

  const quoted = /^\\?["']/.exec(value)?.[0];
  if (quoted) {
    const close = value.indexOf(quoted, quoted.length);
    return isCredentialLiteral(value.slice(quoted.length, close === -1 ? undefined : close), rules);
  }

  if (value.startsWith("{") && !value.startsWith("{{")) return false; // nested mapping
  if (/^\[(?!\[)/.test(value)) return flowListHasLiteral(text, text.indexOf("[", start), rules);

  const isBlockScalar = /^[|>][-+0-9]*\s*(?:#.*)?$/.test(value);
  if (isBlockScalar || value === "" || value.startsWith("#")) {
    // Block scalar, or a plain scalar continued on the next, deeper line.
    const rest = text.slice(lineEnd, lineEnd + MAX_VALUE_LENGTH);
    const next = /^\s*([^\n]*)/.exec(rest)?.[1] ?? "";
    if (isBlockScalar) {
      const lines = blockScalarLines(rest);
      // Several lines of metadata are a file or a document, scanned as such.
      return !(rules.harmless && lines.length > 1) && isCredentialLiteral(lines.join("\n"), rules);
    }
    return (
      /^\n[ \t]+[^\s#-]/.test(rest) &&
      !/:(?:\s|$)|=/.test(next) &&
      isCredentialLiteral(next, rules)
    );
  }

  if (!inline) return isCredentialLiteral(value.replace(/\s#.*$/, ""), rules);

  let i = 0;
  while (
    i < value.length &&
    !/[,}\]"'`]/.test(value[i]) &&
    !/^\\[nrt"']/.test(value.slice(i, i + 2))
  ) {
    const reference = "${".includes(value[i]) ? readReference(value, i, { ...rules, anyVariable: true }) : null;
    i = reference ? reference.end : i + 1;
  }
  return isCredentialLiteral(value.slice(0, i), rules);
}

// --- Credential maps ------------------------------------------------------

// The text-level counterpart of the structural walk in redact.ts, for YAML
// that is embedded in something else. Evaluates every entry nested below the
// "key:" on the line starting at `lineStart`.
export function yamlBlockHasLiteral(
  text: string,
  lineStart: number,
  map: CredentialMap,
  rules: ReferenceRules
): boolean {
  const indentOf = (line: string) => /^[ \t]*/.exec(line)?.[0].length ?? 0;
  const keyColumn = (line: string) => /^[ \t]*(?:-[ \t]+)*/.exec(line)?.[0].length ?? 0;
  let offset = text.indexOf("\n", lineStart) + 1;
  const parentColumn = keyColumn(text.slice(lineStart, lineStart + 200));
  let skipDeeperThan = Infinity;

  while (offset > 0 && offset < text.length) {
    const next = text.indexOf("\n", offset);
    const line = text.slice(offset, next === -1 ? text.length : next);
    const start = offset;
    offset = next === -1 ? 0 : next + 1;
    if (/^\s*(?:#|$)/.test(line)) continue;

    const indent = indentOf(line);
    const isItem = /^\s*-\s/.test(line);
    if (indent < parentColumn || (indent === parentColumn && !isItem)) break;

    const marker = keyColumn(line);
    if (marker > skipDeeperThan) continue;
    skipDeeperThan = Infinity;

    const entry = /^(?:["']([^"'\n]+)["']|([\w./@-]+(?: [\w./@-]+)*))[ \t]*:(?=\s|$)/.exec(line.slice(marker));
    if (entry) {
      const valueStart = start + marker + entry[0].length;
      const harmless = describeEntry(entry[1] ?? entry[2], map);
      if (harmless) skipDeeperThan = marker;
      const inItem = (at: number, entryHarmless: Harmless) =>
        yamlValueIsLiteral(text, at, true, withHarmless(rules, entryHarmless));
      if (
        yamlValueIsLiteral(text, valueStart, false, withHarmless(rules, harmless)) ||
        (!harmless && braceMapHasLiteral(text, valueStart, map, inItem))
      ) {
        return true;
      }
    } else if (isItem && !/^[{[]/.test(line.slice(marker)) && isCredentialLiteral(line.slice(marker), rules)) {
      return true;
    }
  }
  return false;
}

// key = , "any key" = , (var.key) = , "${var.key}" : , and the "=>" of a for
// expression, whose key is computed.
const MAP_ENTRY =
  /[{,\n][ \t]*(?:\(?\\?["']?([\w./-]+)\\?["']?\)?|\\?"((?:[^"\\\n]|\\(?!"))+)\\?"|'([^'\n]+)'|\([^()\n]*\))[ \t]*(?:=(?![=~>])|:)|=>/g;

// The same for { ... } and [{ ... }] values: HCL objects, JSON, flow YAML.
export function braceMapHasLiteral(
  text: string,
  start: number,
  map: CredentialMap,
  valueIsLiteral: (valueStart: number, harmless: Harmless) => boolean
): boolean {
  const open = /^\s*(?:\[\s*)?\{/.exec(text.slice(start, start + 200));
  if (!open) return false;

  let depth = 0;
  let end = start;
  for (; end < text.length; end += 1) {
    if (text[end] === '"') end = skipHclString(text, end) - 1;
    else if ("{[".includes(text[end])) {
      depth += 1;
      if (depth > MAX_MAP_DEPTH) return true;
    } else if ("}]".includes(text[end])) {
      depth -= 1;
      if (depth === 0) break;
    }
  }

  let skipUntil = 0;
  for (const entry of text.slice(start, end).matchAll(MAP_ENTRY)) {
    if (entry.index < skipUntil) continue;
    const valueStart = start + entry.index + entry[0].length;
    const isNested = /^\s*(?:\[\s*)?\{(?!\{)/.test(text.slice(valueStart, valueStart + 50));
    const harmless = describeEntry(entry[1] ?? entry[2] ?? entry[3] ?? "", map);
    if (isNested) {
      if (!harmless) continue; // its entries follow
      const close = findClose(text, text.indexOf("{", valueStart) + 1, "{", "}");
      if (close !== null) skipUntil = close - start;
    } else if (valueIsLiteral(valueStart, harmless)) {
      return true;
    }
  }
  return false;
}

// --- HCL expressions ------------------------------------------------------

// Splits a quoted string's content on "${...}" interpolation spans (honoring
// Terraform's "$${" escape), separating the literal text from what is inside
// the spans.
function splitInterpolation(content: string): { literals: string[]; expressions: string[] } {
  const literals: string[] = [];
  const expressions: string[] = [];
  let current = "";
  let i = 0;

  while (i < content.length) {
    if (content.startsWith("$${", i)) {
      current += "${";
      i += 3;
    } else if (content.startsWith("${", i)) {
      literals.push(current);
      current = "";
      const start = i + 2;
      let depth = 1;
      i = start;
      while (i < content.length && depth > 0) {
        if (content[i] === "{") depth += 1;
        else if (content[i] === "}") depth -= 1;
        i += 1;
      }
      expressions.push(content.slice(start, depth === 0 ? i - 1 : i));
    } else {
      current += content[i];
      i += 1;
    }
  }

  literals.push(current);
  return { literals, expressions };
}

function hclStringIsLiteral(content: string, depth: number, harmless: Harmless): boolean {
  if (isManagedReference(content)) return false;
  if (!content.includes("${")) return isPlainLiteral(content) && !harmless?.(content);

  const { literals, expressions } = splitInterpolation(content);
  return (
    (!isOnlyAuthScheme(literals.join("")) && !harmless?.(literals.join("x"))) ||
    expressions.some((expression) => hclExpressionHasLiteral(expression, depth + 1, harmless))
  );
}

// Index just past the string opening at `start`, following nested strings
// inside interpolations.
function skipHclString(text: string, start: number): number {
  let depth = 0;
  for (let i = start + 1; i < text.length; i += 1) {
    if (text[i] === "\\") i += 1;
    else if (text[i] === "\n") return i;
    else if (text.startsWith("${", i) && text[i - 1] !== "$") {
      depth += 1;
      i += 1;
    } else if (depth > 0 && text[i] === "{") depth += 1;
    else if (depth > 0 && text[i] === "}") depth -= 1;
    else if (depth === 0 && text[i] === '"') return i + 1;
  }
  return text.length;
}

// Whether a string is a function argument that only names, locates, or joins
// the value. It is still judged: replace(var.x, "a", "hunter2") returns its last
// argument, and file("hunter2") is not a path.
function isHarmlessArgument(name: string, index: number, content: string): boolean {
  const outline = splitInterpolation(content).literals.join("x");
  if (/^(?:file|filebase64|templatefile)$/.test(name)) return isHarmlessMetadata(outline, "location");
  if (name === "get_env" || (name === "lookup" && index === 1)) return isHarmlessMetadata(outline, "name");
  if (/^(?:join|split)$/.test(name)) return index === 0 && content.length <= 3;
  return /^(?:replace|trimprefix|trimsuffix|trim)$/.test(name) && index === 1;
}

const HCL_TOKEN =
  /[A-Za-z_][\w-]*(?:\.(?:[\w-]+|\*))*|\d[\w.]*|""|[=!<>]=|=>|&&|\|\||[^\s]/g;
const HCL_KEYWORD = /^(?:true|false|null|for|in|if|else|endif|endfor)$/;
const HCL_COMPARISON = /^(?:[=!<>]=|[<>])$/;
const HCL_ARITHMETIC = /^[-+*/%]$/;
// Their numbers are sizes and positions.
const HCL_SIZED = /^(?:substr|range|slice|element|chunklist|min|max|ceil|floor|pow|log|parseint|format|cidr\w+)$/;

// The same for what is not in quotes: coalesce(var.password, 4829103847), or a
// word that refers to nothing. `isNested` is the inside of "${...}", which may
// use variables of a surrounding for expression.
function hclHasBareLiteral(expression: string, isNested: boolean, harmless: Harmless): boolean {
  if (isManagedReference(expression.trim())) return false;
  let blanked = "";
  // "#" inside "${...}" starts no comment: ${P#ssw0rd}
  const source = isNested ? expression : stripComments(expression);
  for (let i = 0; i < source.length; ) {
    const end = source[i] === '"' ? skipHclString(source, i) : i + 1;
    blanked += source[i] === '"' ? '""' : source[i];
    i = end;
  }
  // ${P@ssw0rd2024!}: characters that no expression has outside of a string.
  if (isNested && /[@#$^~`;\\]|!(?![=\w(])|(?<!&)&(?!&)/.test(blanked)) return true;

  const bound = new Set([...blanked.matchAll(/\bfor\s+([\w-]+)(?:\s*,\s*([\w-]+))?\s+in\b/g)].flatMap((m) => [m[1], m[2]]));
  const tokens: string[] = blanked.match(HCL_TOKEN) ?? [];
  const isOperand = (token = "") => /^[A-Za-z_)\]]/.test(token);
  const open: string[] = [];

  return tokens.some((token, i) => {
    const [previous = "", next = ""] = [tokens[i - 1], tokens[i + 1]];
    if (/^[([{]$/.test(token)) {
      const isIndex = token === "[" && isOperand(previous) && !HCL_KEYWORD.test(previous);
      open.push(isIndex ? "[index]" : token === "(" ? previous : "");
      return false;
    }
    if (/^[)\]}]$/.test(token)) {
      open.pop();
      return false;
    }
    if (previous === "." || open.includes("[index]")) return false;
    const isCompared =
      (HCL_COMPARISON.test(previous) && isOperand(tokens[i - 2])) || (HCL_COMPARISON.test(next) && isOperand(tokens[i + 2]));
    if (isCompared) return false;

    if (/^\d/.test(token)) {
      const isComputed =
        (HCL_ARITHMETIC.test(previous) && isOperand(tokens[i - 2])) || (HCL_ARITHMETIC.test(next) && isOperand(tokens[i + 2]));
      if (isComputed || open.some((name) => HCL_SIZED.test(name))) return false;
      // { port = 5432 }
      const key = /^(?:=|:)$/.test(previous) && tokens[i - 3] !== "?" ? tokens[i - 2] : undefined;
      if (key !== undefined && describeEntry(key, "mixed")?.(token)) return false;
      return !harmless?.(token);
    }

    if (!/^[A-Za-z_][\w-]*$/.test(token) || HCL_KEYWORD.test(token) || bound.has(token)) return false;
    if (/^[([.]$/.test(next) || (/^(?:=|:|=>)$/.test(next) && previous !== "?")) return false;
    if (isNested && !(token.length >= 8 && LETTERS_AND_DIGITS.test(token))) return false;
    return !harmless?.(token);
  });
}

export function hclExpressionHasLiteral(expression: string, depth: number, harmless: Harmless = null): boolean {
  if (depth > 10) return true;
  if (depth === 0 && /^\s*[\w.-]+\s*$/.test(expression)) {
    const isReference = /^\s*[A-Za-z_][\w-]*\./.test(expression);
    return !isReference && isPlainLiteral(expression) && !harmless?.(expression);
  }

  const calls: { name: string; index: number }[] = [];

  for (let i = 0; i < expression.length; i += 1) {
    const c = expression[i];
    if (c === "(") {
      const name = /(\w+)$/.exec(expression.slice(Math.max(0, i - 60), i))?.[1] ?? "";
      calls.push({ name, index: 0 });
    } else if (c === ")") {
      calls.pop();
    } else if (c === "," && calls.length > 0) {
      calls[calls.length - 1].index += 1;
    } else if (c === '"') {
      const end = skipHclString(expression, i);
      const content = expression.slice(i + 1, expression[end - 1] === '"' ? end - 1 : end);
      const before = expression.slice(Math.max(0, i - 20), i).trimEnd();
      const after = expression.slice(end, end + 20).trimStart();
      const call = calls[calls.length - 1];

      const isIndex = /[\w\])]\[$/.test(before) && after.startsWith("]");
      // Comparing two literals refers to nothing, so it excuses neither.
      const isComparison = /[^"\s]\s*[=!]=$/.test(before) || /^[=!]=\s*[^"\s]/.test(after);
      const isArgument = call !== undefined && isHarmlessArgument(call.name, call.index, content);
      if (!isIndex && !isComparison && !isArgument && hclStringIsLiteral(content, depth, harmless)) {
        return true;
      }
      i = end - 1;
    }
  }

  return hclHasBareLiteral(expression, depth > 0, harmless);
}

// Evaluates the HCL expression assigned at `start`, which must be real HCL
// structure (not inside a string, comment, or heredoc).
export function hclValueIsLiteral(text: string, start: number, harmless: Harmless = null): boolean {
  const limit = Math.min(text.length, start + MAX_VALUE_LENGTH);
  // On its own, or as an argument: trimspace(<<EOF
  const heredoc = /^[^"\n#{]*<<-?[ \t]*(\w+)[^\n]*\n/.exec(text.slice(start, start + 200));
  if (heredoc) {
    const bodyStart = start + heredoc[0].length;
    const close = new RegExp(`^[ \\t]*${heredoc[1]}\\b`, "m").exec(text.slice(bodyStart));
    return hclStringIsLiteral(text.slice(bodyStart, close ? bodyStart + close.index : undefined), 0, harmless);
  }

  let depth = 0;
  let i = start;
  while (i < limit) {
    const c = text[i];
    if (c === '"') {
      i = skipHclString(text, i);
      continue;
    }
    if (depth === 0 && (/[\n,)\]}#]/.test(c) || text.startsWith("//", i))) break;
    if ("([{".includes(c)) depth += 1;
    else if (")]}".includes(c)) depth -= 1;
    i += 1;
  }

  const expression = text.slice(start, i);
  // Objects, and lists of them, go through braceMapHasLiteral. A single-quoted
  // value is not valid HCL, but it is still a literal.
  if (/^\s*(?:\[\s*)?\{/.test(expression)) return false;
  if (/^\s*'/.test(expression)) return isPlainLiteral(expression) && !harmless?.(expression.trim().slice(1, -1));
  return hclExpressionHasLiteral(expression, 0, harmless);
}
