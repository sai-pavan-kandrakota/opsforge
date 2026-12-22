// Credentials in program code (application files in a ConfigMap, inline scripts):
// which expressions only look a credential up, and which literals stand in for
// one or are compared with one.
import { describeKey, KeyDescription } from "@/app/lib/ai/credentialKeys";
import { isHarmlessMetadata } from "@/app/lib/ai/credentialMetadata";
import { DATA, isCredentialLiteral, SCRIPT_TEXT, withHarmless } from "@/app/lib/ai/credentialValues";

// --- Lookups ----------------------------------------------------------------

const isName = (value: string) => isHarmlessMetadata(value, "name");
const isPlace = (value: string) => isName(value) || isHarmlessMetadata(value, "location");

// Functions whose first argument says what to look up, not what it is.
const LOOKUP = /(?:^|[._:>])(?:get|fetch|read|load|find|lookup|require|retrieve|resolve|open|env|param|access)|env/;
const PROMPT = /(?:getpass|input|prompt|ask|readline|read_line|question)$/;
// Other string arguments are the result if nothing is found, unless they are
// one of these: get("X", ""), decode("utf-8"), open("path", "r")
const INERT_ARGUMENT = /^(?:utf-?8|ascii|latin-?1|hex|base64|[rwab+]{1,3}|[^A-Za-z0-9]{0,5}|\\[nrt])$/i;

// A format with every part still to be filled in: Sprintf("%s:%s@tcp(%s)/%s", ...)
const EMPTY_FORMAT = /^(?=.*%[sdvq])(?:%[sdvq]|tcp|postgres(?:ql)?|mysql|https?|[^A-Za-z0-9])+$/;

// Objects that configuration is read from: settings.DB_PASSWORD, this.token
const CONFIG_ROOT =
  /^(?:self|this|config|configuration|settings|cfg|conf|options|opts|env|app|request|req|init|ctx|context|props|args|params|secrets|credentials|user|process|import)$/i;

const snakeCase = (name: string) => name.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();

// Reads name.name["key"](arguments) from `start`. Returns where it ends, or
// null if it is not a lookup, or holds anything that could be a credential.
function readLookup(text: string, start: number): number | null {
  const window = text.slice(start, start + 600);
  let i = /^(?:(?:await|yield|return|new)\s+|[!&*])*/.exec(window)![0].length;
  const open: { callee: string; isIndex: boolean; strings: number }[] = [];
  let callee = "";
  let parts: string[] = [];
  let isLookup = false;

  while (i < window.length) {
    const rest = window.slice(i, i + 200);
    const inside = open.at(-1);
    const name = /^[$@]?[A-Za-z_]\w*/.exec(rest)?.[0];
    const quoted = /^(["'])((?:[^"'\\\n]|\\.)*)\1/.exec(rest);

    if (name) {
      if (callee && /[\w)\]]$/.test(callee)) {
        if (!inside) break; // two words in a row: the end, or not code
        callee = "";
      }
      if (!isName(name.replace(/^[$@]/, ""))) return null;
      callee += name;
      if (!inside) parts.push(name);
      i += name.length;
    } else if (quoted && inside) {
      const value = quoted[2];
      const target = snakeCase(inside.callee);
      const isFirst = inside.strings === 0;
      const isWhat =
        (inside.isIndex && isName(value)) ||
        (isFirst && PROMPT.test(target) && isHarmlessMetadata(value, "text")) ||
        (isFirst && LOOKUP.test(target) && isPlace(value) && !/^\d{6,}$/.test(value));
      if (!isWhat && !INERT_ARGUMENT.test(value) && !EMPTY_FORMAT.test(value)) return null;
      inside.strings += 1;
      callee = "";
      i += quoted[0].length;
    } else if (/^(?:\?\.|->|::|\.)(?=[A-Za-z_([])/.test(rest) && callee) {
      const separator = /^(?:\?\.|->|::|\.)/.exec(rest)![0];
      callee += /^(?:\?\.)(?=[([])/.test(rest) ? "" : separator;
      i += separator.length;
    } else if ((rest[0] === "(" || rest[0] === "[") && (callee || inside)) {
      open.push({ callee, isIndex: rest[0] === "[", strings: 0 });
      if (open.length === 1 || callee) isLookup = true;
      callee = "";
      i += 1;
    } else if (inside && rest[0] === (inside.isIndex ? "]" : ")")) {
      open.pop();
      callee = `${inside.callee}()`;
      i += 1;
    } else if (inside && /^\s*[,:=]\s*|^\s+/.test(rest)) {
      callee = "";
      i += /^\s*[,:=]?\s*/.exec(rest)![0].length;
    } else if (inside && /^\d{1,4}(?!\w)/.test(rest)) {
      i += /^\d+/.exec(rest)![0].length;
    } else {
      break;
    }
  }
  if (open.length > 0 || parts.length === 0) return null;
  if (!isLookup) {
    // settings.DB_PASSWORD, process.env.API_TOKEN
    parts = parts.map((part) => part.replace(/^[$@]/, ""));
    if (parts.length < 2 || !CONFIG_ROOT.test(parts[0]) || describeKey(parts.at(-1)!) === null) return null;
  }
  return start + i;
}

// Also what fetch() calls credentials: init.credentials ?? "same-origin"
const NOTHING = /^(?:""|''|(["'])(?:omit|same-origin|include)\1|null|undefined|None|nil|false)(?!\w)/;

// Whether the unquoted value at `start` is code that looks the credential up,
// such as os.environ["X"], process.env.X || "" or await getToken(user).
export function isCodeLookup(text: string, start: number): boolean {
  let end = readLookup(text, start);
  for (let operands = 0; end !== null && operands < 5; operands += 1) {
    const operator = /^!?\s*(?:\|\||\?\?|\?:|or\b)\s*/.exec(text.slice(end, end + 50));
    if (!operator) return /^!?(?:\s+as\s+\w+)?[ \t]*(?:$|[\r\n;,)}\]#]|\/\/|\\[nr])/.test(text.slice(end, end + 60));
    const next = end + operator[0].length;
    const nothing = NOTHING.exec(text.slice(next, next + 20));
    end = nothing ? next + nothing[0].length : readLookup(text, next);
  }
  return false;
}

// --- Fallbacks ----------------------------------------------------------------

const QUOTED = "(?:\"([^\"\\n]{1,200})\"|'([^'\\n]{1,200})'|`([^`\\n]{1,200})`)";
// process.env.X || "literal", os.getenv("X") or "literal", x if y else "literal"
const OPERATOR_FALLBACK = new RegExp(`(\\|\\||\\?\\?|\\?:|\\bor\\b|\\belse\\b|:)\\s*${QUOTED}`, "g");
// Optional.ofNullable(...).orElse("literal"), ENV.fetch("X") { "literal" }
const CALL_FALLBACK = new RegExp(
  `(?:\\.(?:orElse|orElseGet|getOrElse|orDefault|unwrap_or|unwrap_or_else|or_else)\\(\\s*(?:\\|\\w*\\|\\s*|\\(\\)\\s*->\\s*)?|\\)\\s*(?:\\{|do)\\s*)${QUOTED}`,
  "g"
);

// fetch(url, { credentials: "same-origin" })
const FETCH_MODE = /^(?:omit|same-origin|include)$/;

// Whether one of the names in `expression` promises a credential, and `literal`
// looks like one under that name.
function standsInForCredential(expression: string, literal: string): boolean {
  if (FETCH_MODE.test(literal)) return false;
  // Strings count as names in an index or a call only.
  const names = expression.replace(/(^|[^[(\s])(\s*)(["'])[^"'\n]*\3/g, "$1$2 ");
  return (names.match(/[A-Za-z_][\w.-]*/g) ?? []).some((name) => {
    const description = describeKey(name);
    return description !== null && isCredentialLiteral(literal, withHarmless(SCRIPT_TEXT, description.harmless));
  });
}

function expressionBefore(text: string, index: number): string {
  const line = text.slice(Math.max(text.lastIndexOf("\n", index - 1) + 1, index - 200), index);
  return line.split(/(?<![=!<>])=(?![=>~])|[;,{}]/).at(-1) ?? "";
}

export function containsCodeFallback(text: string): boolean {
  for (const match of text.matchAll(OPERATOR_FALLBACK)) {
    const operator = match[1];
    const literal = match[2] ?? match[3] ?? match[4];
    let expression = expressionBefore(text, match.index);
    // secrets.X != '' && 'yes' || 'no' chooses between words, see
    // githubActionsExpressions.ts for expressions in general.
    if (/&&|\$\{\{/.test(expression)) continue;
    if (operator === ":") {
      // condition ? process.env.X : "literal"
      const chosen = /\?([^?]*)$/.exec(expression)?.[1];
      if (chosen === undefined) continue;
      expression = chosen;
    } else if (operator === "else") {
      if (!/\sif\s/.test(expression)) continue;
    } else if (operator === "or") {
      // "a password or 'passphrase'" is prose.
      const start = match.index - expression.length;
      if (text[start - 1] !== "=" && !/\breturn\b/.test(expression)) continue;
    }
    if (standsInForCredential(expression, literal)) return true;
  }
  for (const match of text.matchAll(CALL_FALLBACK)) {
    if (standsInForCredential(expressionBefore(text, match.index), match[1] ?? match[2] ?? match[3])) return true;
  }
  return false;
}

// --- Comparisons ----------------------------------------------------------------

const CLOSERS = `(?:(?::?-)?\\}|["'][\\])]|[\\])])*\\\\?["']?`;
// password == "literal", "$TOKEN" = "literal", password.equals("literal")
const COMPARED = new RegExp(
  `(?<![\\w.-])([A-Za-z_][\\w.-]*?)${CLOSERS}(?:\\s*(?:===?|!==?|=~|-eq|-ne)\\s*|\\.(?:equals|equalsIgnoreCase|eql\\?)\\(\\s*)${QUOTED}`,
  "g"
);
const COMPARED_REVERSED = new RegExp(
  `${QUOTED}(?:\\s*(?:===?|!==?)\\s*|\\.equals\\(\\s*)["'$({]*(?:\\w+\\(){0,3}([A-Za-z_][\\w.-]*)`,
  "g"
);
// [ "$TOKEN" = literal ], [[ $TOKEN == literal ]], test "$TOKEN" = "literal"
const SHELL_TEST = new RegExp(
  `(?:\\[\\[?|\\btest)\\s[^\\n\\]]{0,120}?\\$\\{?(\\w+)${CLOSERS}\\s+(?:==?|!=|=~)\\s+(?:${QUOTED}|([^\\s"'$\\]]{1,200}))`,
  "g"
);
// case "$TOKEN" in literal)
const SHELL_CASE = /\bcase\s+["']?\$\{?(\w+)\}?["']?\s+in\s+["']?([^\s"')|]{1,200})/g;
// hmac.compare_digest(token, "literal")
const COMPARING_CALL = new RegExp(
  `\\b(?:compare_digest|constant_time_compare|hash_equals|timingSafeEqual|strn?cmp)\\([^;\\n]{0,80}?([A-Za-z_][\\w.-]*)[^\\w;\\n]{0,4},\\s*${QUOTED}`,
  "g"
);
// What a value is compared with to see if there is one, or which type it has.
const ORDINARY_OPERAND =
  /^(?:none|empty|unset|missing|undefined|null|nil|default|example|change[-_ ]?me|todo|string|object|number|function|.{1,3}|.*\*)$/i;

export function isComparedCredential(
  name: string,
  literal: string,
  description: Pick<KeyDescription, "harmless"> | null = describeKey(name)
): boolean {
  return (
    description !== null &&
    !ORDINARY_OPERAND.test(literal) &&
    !FETCH_MODE.test(literal) &&
    describeKey(literal) === null && // type == "password"
    isCredentialLiteral(literal, withHarmless(DATA, description.harmless))
  );
}

export function containsComparedCredential(text: string): boolean {
  return (
    [...text.matchAll(COMPARED)].some((m) => isComparedCredential(m[1], m[2] ?? m[3] ?? m[4])) ||
    [...text.matchAll(COMPARED_REVERSED)].some((m) => isComparedCredential(m[4], m[1] ?? m[2] ?? m[3])) ||
    [...text.matchAll(SHELL_CASE)].some((m) => isComparedCredential(m[1], m[2])) ||
    [...text.matchAll(COMPARING_CALL)].some((m) => isComparedCredential(m[1], m[2] ?? m[3] ?? m[4])) ||
    [...text.matchAll(SHELL_TEST)].some((m) => isComparedCredential(m[1], m[2] ?? m[3] ?? m[4] ?? m[5]))
  );
}
