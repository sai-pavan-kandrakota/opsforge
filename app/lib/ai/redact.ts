// Credential detection, run against everything a caller supplies before any
// of it is sent to a third-party model provider. It only ever blocks a
// request; despite the file name, nothing is redacted and forwarded.
// Intentionally conservative: a false positive just blocks one AI call, a
// false negative could leak a secret.
//
// Honest limitation: this is pattern matching, not proof. A secret under an
// unremarkable name, or in a shape nothing here knows, will get through.
import * as yaml from "js-yaml";

import {
  CredentialMap,
  describeEntry,
  describeKey,
  Harmless,
  isCredentialKey,
  KeyDescription,
} from "@/app/lib/ai/credentialKeys";
import { braceFallbackIsLiteral, containsCredentialFallback } from "@/app/lib/ai/credentialFallbacks";
import {
  braceMapHasLiteral,
  DATA,
  DOCKERFILE_ENV,
  findClose,
  hclValueIsLiteral,
  isBuildKitSecret,
  isCredentialLiteral,
  KUBERNETES_DATA,
  ReferenceRules,
  SCRIPT_TEXT,
  SHELL,
  shellWordIsLiteral,
  withHarmless,
  yamlBlockHasLiteral,
  yamlValueIsLiteral,
} from "@/app/lib/ai/credentialValues";
import { containsCodeFallback, containsComparedCredential, isCodeLookup, isComparedCredential } from "@/app/lib/ai/codeExpressions";
import { isHarmlessMetadata } from "@/app/lib/ai/credentialMetadata";
import { EXPRESSION_SOURCE, neutralizeSafeSecretNames } from "@/app/lib/ai/githubActionsExpressions";
import { HardcodedSecret } from "@/app/lib/ai/hardcodedSecret";
import { findMatchingBraceEnd, sanitizeHcl, stripHclComments } from "@/app/lib/ai/hclLexer";
import { containsStatedCredential, saysWhereCredentialIs } from "@/app/lib/ai/plainStatements";
import { blankSafeValues } from "@/app/lib/ai/safeContexts";
import { containsKnownToken } from "@/app/lib/ai/tokenFormats";

// "text" is free text with no syntax of its own, such as a finding's title.
export type ContentFormat = "terraform" | "kubernetes" | "dockerfile" | "github-actions" | "text";

const isYamlFormat = (format: ContentFormat) => format === "kubernetes" || format === "github-actions";

// Blocks on the bare name, not a value - see neutralizeSafeAwsNames for the
// specific contexts in which the name is known to be harmless.
const AWS_SECRET_NAME = /aws_secret_access_key/i;

// --- key = value / key: value --------------------------------------------

type Span = [start: number, end: number];
type Scan = { found: boolean; safeKeys: Span[] };

// What is known about the piece of text being scanned.
type Scope = {
  format: ContentFormat;
  // sanitizeHcl's output for Terraform and null otherwise. A separator that
  // survived sanitizing is real HCL structure; one that was blanked sits in a
  // string, comment, or heredoc and follows shell/YAML rules.
  sanitized: string | null;
  // True for a YAML string that is known to be data rather than a script, so
  // that $(...) and `...` in it are literal characters.
  isData: boolean;
  // Where Dockerfile ENV/ARG/LABEL instructions are.
  envSpans: Span[];
  // Results by value position: overlapping rules look at the same values.
  evaluated: Map<number, boolean>;
};

function textScope(format: ContentFormat, text: string): Scope {
  return {
    format,
    sanitized: format === "terraform" ? sanitizeHcl(text).sanitized : null,
    isData: format === "text",
    envSpans: format === "dockerfile" ? findEnvSpans(text) : [],
    evaluated: new Map(),
  };
}

const dataRules = (format: ContentFormat) => (format === "kubernetes" ? KUBERNETES_DATA : DATA);

// Linear: the lookbehind means each identifier is only tried once.
// The key may be quoted, have an index, or be one: "password": , PASSWORDS[0]= ,
// config["password"] =
const ASSIGNMENT =
  /(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]+)(\\?["'][\])]?|\]|\[[^\]\n]{0,80}\])?([ \t]*)(:=|=>|\+=|\?=|[=:])/g;

// What may precede a "key:" for it to be a key rather than prose.
const LINE_START = /^[ \t#>*/-]*["']?$/;
const INLINE_KEY_START = /(?:[{,(["'`;[]\s*|\\|\b(?:echo|printf)\s+)\\?["']?$/;

const HCL_REFERENCE_WORD =
  /^[ \t]*(?:var|local|data|module|each|self)\.[\w.[\]"*-]+[ \t]*(?:[\r\n#]|$)/;

// Which references to believe in the value at `start`.
function rulesFor(text: string, start: number, separator: string, isSpaced: boolean, scope: Scope): ReferenceRules {
  if (scope.isData) return dataRules(scope.format);
  const inEnv = scope.envSpans.some(([from, to]) => start >= from && start < to);

  if (separator === ":") {
    if (inEnv) return DATA;
    // Text inside a script may look like YAML (echo "password: $(gen)"). In
    // the YAML formats, values that are not in a script are judged by the
    // structural walk below, which can tell the difference.
    if (scope.format === "terraform" && !text.includes("#!")) return DATA;
    const line = text.slice(text.lastIndexOf("\n", start - 1) + 1, start);
    return /^\s*#/.test(line) ? dataRules(scope.format) : SCRIPT_TEXT;
  }
  if (inEnv) return DOCKERFILE_ENV;
  // "key = value" is not shell syntax, so "$name" is less likely a variable.
  return isSpaced ? SCRIPT_TEXT : SHELL;
}

// A bare $X, ${...}, $(...), or `...` outside a string is not HCL, so the line
// is not either.
const isShellValue = (text: string, start: number) =>
  /^[^"\n]*(?:\$[\w{(]|`)/.test(text.slice(start, start + 300));

function evaluateValue(
  text: string,
  separatorIndex: number,
  separator: string,
  inline: boolean,
  scope: Scope,
  { map, harmless }: KeyDescription
): boolean {
  const { sanitized } = scope;
  let start = separatorIndex + separator.length;
  if (separator !== ":") {
    // A quoted value may sit on the line after the "=".
    start += /^\s*\n\s*(?=["'])/.exec(text.slice(start, start + 200))?.[0].length ?? 0;
  }
  if (sanitized && sanitized[separatorIndex] === separator[0] && !isShellValue(text, start)) {
    return (
      hclValueIsLiteral(text, start, harmless) ||
      (map !== null && braceMapHasLiteral(text, start, map, (at, entry) => hclValueIsLiteral(text, at, entry)))
    );
  }
  if (sanitized && HCL_REFERENCE_WORD.test(text.slice(start, start + 300))) return false;

  const gap = /^[ \t]*/.exec(text.slice(start, start + 200))?.[0].length ?? 0;
  const inEnv = scope.envSpans.some(([from, to]) => start >= from && start < to);
  if (!inEnv && isCodeLookup(text, start + gap)) return false;
  if (separator === ":" && /^[ \t]*(?:#|\/\/)/.test(text.slice(text.lastIndexOf("\n", separatorIndex) + 1, separatorIndex))) {
    if (saysWhereCredentialIs(/^[^\r\n]{0,300}/.exec(text.slice(start, start + 300))![0])) return false;
  }
  const baseRules = rulesFor(text, start, separator, /\s/.test(text[start - 1]) || gap > 0, scope);
  const rules = withHarmless(baseRules, harmless);
  const entryIsLiteral = (at: number, entry: Harmless) =>
    yamlValueIsLiteral(text, at, true, withHarmless(baseRules, entry));
  if (map && braceMapHasLiteral(text, start, map, entryIsLiteral)) return true;
  if (separator !== ":") return shellWordIsLiteral(text, start + gap, rules);

  if (map && !inline && /^[ \t]*(?:#[^\n]*)?\r?\n/.test(text.slice(start, start + 300))) {
    const lineStart = text.lastIndexOf("\n", separatorIndex) + 1;
    if (/^[ \t]*#/.test(text.slice(lineStart, lineStart + 200))) {
      const uncommented = text.slice(lineStart, lineStart + 4000).replace(/^([ \t]*)#/gm, "$1 ");
      if (yamlBlockHasLiteral(uncommented, 0, map, rules)) return true;
    } else if (yamlBlockHasLiteral(text, lineStart, map, rules)) return true;
  }
  return yamlValueIsLiteral(text, start, inline, rules);
}

function valueIsLiteral(
  text: string,
  separatorIndex: number,
  separator: string,
  inline: boolean,
  scope: Scope,
  description: KeyDescription
): boolean {
  const known = scope.evaluated.get(separatorIndex);
  if (known !== undefined) return known;
  const result = evaluateValue(text, separatorIndex, separator, inline, scope, description);
  scope.evaluated.set(separatorIndex, result);
  return result;
}

// "secretKey" is a real credential name, except in an ExternalSecret entry,
// where it names the key to create: { secretKey: password, remoteRef: ... }
function isExternalSecretEntry(key: string, text: string, index: number): boolean {
  if (key !== "secretKey") return false;
  const before = text.slice(Math.max(0, index - 300), index).split(/\n[ \t]*-[ \t]/).at(-1);
  const after = text.slice(index, index + 300).split(/\n[ \t]*-[ \t]/)[0];
  return /\bremoteRef["']?[ \t]*:/.test(`${before}${after}`);
}

const TERRAFORM_REFERENCE_ROOT = /^(?:var|local|data|module|each|self)\./;

// "cond ? var.password : null", as opposed to "{ password : null }".
function isTernarySeparator(text: string, key: string, keyIndex: number): boolean {
  if (TERRAFORM_REFERENCE_ROOT.test(key)) return true;
  return /\?\s*["(]*$/.test(text.slice(Math.max(0, keyIndex - 200), keyIndex));
}

const QUOTED_VALUE = /^[ \t]*(\\?["'])[^"'\s;&|][^"'\n]*["']/;

function scanAssignments(text: string, scope: Scope): Scan {
  const { sanitized, format } = scope;
  const safeKeys: Span[] = [];

  for (const match of text.matchAll(ASSIGNMENT)) {
    const [, key, quote, space, separator] = match;
    // config["password"] = "...": the name is in the index.
    const index = /^\[\\?["']?:?([\w.-]+)/.exec(quote ?? "")?.[1];
    const description = describeKey(key) ?? (index ? describeKey(index) : null);
    if (description === null) continue;

    const separatorIndex = match.index + match[0].length - separator.length;
    const valueStart = separatorIndex + separator.length;
    const next = text[valueStart] ?? "\n";
    const value = text.slice(valueStart, valueStart + 300);
    const live = sanitized !== null && sanitized[separatorIndex] === separator[0];
    const lineStart = text.lastIndexOf("\n", match.index - 1) + 1;
    const before = text.slice(Math.max(lineStart, match.index - 200), match.index);
    const atLineStart = LINE_START.test(before);

    if (separator === "=" && /[=~]/.test(next)) continue; // see containsComparedCredential
    if (quote && quote[0] !== "[" && /\$\{?$/.test(before)) continue; // [ "$TOKEN" = "x" ]
    if (/\bchecksum\/$/.test(before)) continue; // checksum/secret: <hash>
    if (key.toLowerCase() === "authorization" && separator === ":" && AUTHORIZATION_SCHEME.test(value)) {
      continue; // judged by AUTHORIZATION_HEADER
    }
    if (separator === ":") {
      if (live && space && isTernarySeparator(text, key, match.index)) continue;
      if (!live && !atLineStart && !INLINE_KEY_START.test(before) && !QUOTED_VALUE.test(value)) {
        continue; // prose
      }
      if (!quote && !/[\s"'\\]/.test(next)) continue; // name:tag, C::D, scheme://
    }
    // The OIDC permission, not a token.
    if (key === "id-token" && /^[ \t]*["']?(?:write|read|none)\b/.test(value)) continue;
    const mayNameBuildKitSecret = key.startsWith("-") || (key === "secrets" && isYamlFormat(format));
    if (mayNameBuildKitSecret && isBuildKitSecret(key, value.trimStart())) continue;
    if (format === "kubernetes" && isExternalSecretEntry(key, text, match.index)) continue;
    if (key === "secrets" && separator === ":" && isYamlFormat(format)) {
      // Passing all secrets on, or a listing that secretListingIsLiteral checks.
      if (/^[ \t]*(?:inherit[ \t]*(?:[\r\n#]|$)|[|>])/.test(value)) continue;
    }

    if (valueIsLiteral(text, separatorIndex, separator, !atLineStart, scope, description)) {
      return { found: true, safeKeys };
    }
    safeKeys.push([match.index, match.index + key.length]);
  }

  return { found: false, safeKeys };
}

// --- { name: DB_PASSWORD, value: ... } pairs -------------------------------

const NAME_FIELD = /(?<![\w.-])(?:name|key)\\?["']?[ \t]*[:=][ \t]*\\?["']?([A-Za-z0-9_./-]+)/gi;
const VALUE_FIELD = /(?<![\w.-])value\\?["']?[ \t]*([:=])/gi;
const PAIR_WINDOW = 400;

function containsNamedCredentialValue(text: string, scope: Scope): boolean {
  const seen = new Set<number>();
  for (const match of text.matchAll(NAME_FIELD)) {
    const description = describeKey(match[1]);
    if (description === null) continue;

    // Stay inside the same list item / block on either side of the name.
    const end = match.index + match[0].length;
    const after = text.slice(end, end + PAIR_WINDOW);
    const stop = after.search(/\}|\n[ \t]*-[ \t]|(?<![\w.-])(?:name|key)\\?["']?[ \t]*[:=]/i);
    const windowStart = Math.max(0, match.index - PAIR_WINDOW);
    const before = text.slice(windowStart, match.index);
    const from = Math.max(
      0,
      ...[...before.matchAll(/(?<!\$)\{|\n[ \t]*-[ \t]/g)].map((m) => m.index + m[0].length)
    );

    const regions: Span[] = [
      [end, end + (stop === -1 ? after.length : stop)],
      [windowStart + from, match.index],
    ];
    for (const [regionStart, regionEnd] of regions) {
      for (const value of text.slice(regionStart, regionEnd).matchAll(VALUE_FIELD)) {
        const separatorIndex = regionStart + value.index + value[0].length - 1;
        if (seen.has(separatorIndex)) continue; // within reach of several names
        seen.add(separatorIndex);
        const line = text.slice(text.lastIndexOf("\n", separatorIndex) + 1, separatorIndex);
        const inline = !/^[ \t#-]*["']?value["']?[ \t]*$/i.test(line);
        if (valueIsLiteral(text, separatorIndex, value[1], inline, scope, { map: null, harmless: description.harmless })) return true;
      }
    }
  }

  return false;
}

// --- Command lines --------------------------------------------------------

// --password VALUE, "--password", "VALUE", and the YAML list / continued-line
// spellings. --password=VALUE is already covered by scanAssignments.
const FLAG =
  /(?<![A-Za-z0-9_-])--?([A-Za-z][A-Za-z0-9_-]*)(?:\\?["'][ \t]*,\s*|["']?[ \t]*\r?\n[ \t]*-[ \t]+|[ \t]*\\\r?\n[ \t]*|[ \t]+)(?=\S)/g;

// Commands whose credential flag has no telling name. Each `credential`
// pattern ends where the credential itself starts.
const COMMAND_CREDENTIALS: { command: RegExp; credential: RegExp }[] = [
  {
    command: /\b(?:docker|podman|buildah|skopeo|oras|helm|crane|nerdctl)\b.*\blogin\b/,
    credential: /\s-p[ \t=]*/g,
  },
  { command: /\b(?:az\b.*\blogin|useradd|usermod)\b/, credential: /\s-p[ \t=]+/g },
  { command: /\bhtpasswd\b.*\s-\w*b/, credential: /\s-\w*b\w*[ \t]+(?:-\w+[ \t]+)*(?:[^\s-]\S*[ \t]+){1,2}(?=\S+[ \t]*["']?$)/g },
  { command: /\bopenssl\b/, credential: /\bpass:/g },
  { command: /\bConvertTo-SecureString\b/i, credential: /ConvertTo-SecureString[ \t]+(?:-String[ \t]+)?(?!-)/gi },
  // Any command with a user and -p or -P, unless that is a port or a directory.
  {
    command: /^(?!.*\b(?:mkdir|cp|install|run|create|ssh|scp)\b).*\s(?:-u|-U|--user(?:name)?)\b/,
    credential: /\s-[pP][ \t]+(?!["']?[\d.:-]+(?:\/\w+)?["']?(?:\s|$))/g,
  },
  { command: /\b(?:zip|unzip)\b/, credential: /\s-P[ \t]+/g },
  { command: /\bconan\b.*\buser\b/, credential: /\s-p[ \t]+/g },
  { command: /\brabbitmqctl\b/, credential: /\b(?:add_user|change_password)[ \t]+\S+[ \t]+/g },
  { command: /\bvault\b.*\blogin\b/, credential: /\blogin[ \t]+(?:-(?!method)\S+[ \t]+)*(?![-\w]+=|-)/g },
  { command: /\bsnyk\b/, credential: /\bauth[ \t]+(?!-)/g },
  { command: /\bnuget\b.*\bpush\b/, credential: /\s-k[ \t]+/g },
  { command: /\bput-parameter\b.*\bSecureString\b/, credential: /\s--value[ \t=]+/g },
  { command: /passwd\b.*<<</, credential: /<<<[ \t]*/g },
  // SQL: CREATE USER a IDENTIFIED BY '...', ALTER USER a WITH PASSWORD '...'
  { command: /\bidentified\b/i, credential: /\bidentified[ \t]+(?:with[ \t]+\S+[ \t]+)?(?:by|as)[ \t]+(?=\\?["'])/gi },
  { command: /\bpassword\b/i, credential: /\bpassword[ \t]+(?=\\?["'])/gi },
  { command: /\bset[ \t]+password[ \t]+for\b/i, credential: /\bfor\b[^=]{1,80}=[ \t]*/gi },
  { command: /\buser[ \t]+\S+[ \t]+(?:on|off)\b/, credential: /[ \t]>(?=\S)/g }, // Redis ACL
  { command: /\bsshpass\b/, credential: /\s-p[ \t]*/g },
  { command: /\b(?:mysql|mysqldump|mysqladmin|mariadb)\b/, credential: /\s-p(?=\S)/g },
  { command: /\bredis-cli\b/, credential: /\s-a[ \t]+/g },
  { command: /\bcurl\b/, credential: /\s(?:-u|--user|--proxy-user)[ \t=]*["']?[^\s:"']*:/g },
  { command: /\bnpm\b.*\bset\b/, credential: /_(?:authToken|auth|password)[ \t]+/g },
  { command: /<<</, credential: /--(?:with-token|password-stdin)\s*<<<\s*/g },
  { command: /\bgh\b.*\bsecret\s+set\b/, credential: /\s(?:-b[ \t=]*|--body[ \t=]+)/g },
  { command: /\bmachine\b.*\blogin\b/, credential: /\spassword[ \t]+/g }, // .netrc
  { command: /\bkubectl\b/, credential: /--from-literal[ \t=]+["']?[\w.-]+=/g },
  // Everything set with these is a secret, whatever it is called.
  { command: /\b(?:fly|flyctl|doppler|supabase)\b.*\bsecrets?[ \t]+set\b/, credential: /\s["']?[A-Za-z_]\w*=/g },
  { command: /\bldap(?:search|modify|add|delete|passwd|whoami|compare)\b/, credential: /\s-w[ \t]*/g },
  { command: /\bmysqladmin\b/, credential: /\spassword[ \t]+(?!-)/g },
  { command: /\bredis-cli\b/, credential: /\sauth[ \t]+(?!-)/gi },
  { command: /\bngrok\b/, credential: /\b(?:add-)?authtoken[ \t]+(?!-)/g },
  { command: /\bopenssl[ \t]+(?:enc|aes|des)/, credential: /\s-[kK][ \t]+/g },
  { command: /\bopenssl[ \t]+passwd\b/, credential: /\bpasswd[ \t]+(?:-(?:salt[ \t]+\S+|\w+)[ \t]+)*(?!-)/g },
  { command: /\b(?:7z[ar]?|7za|rar|unrar)\b/, credential: /\s-(?:p|hp)(?=\S)/g },
  { command: /\bsmbclient\b/, credential: /\s-U[ \t]*["']?[^\s%"']+%/g },
  { command: /\bnet[ \t]+use\b/i, credential: /\s\/user:\S+[ \t]+/gi },
  { command: /\bbw\b.*\blogin\b/, credential: /\blogin[ \t]+\S+@\S+[ \t]+(?!-)/g },
  { command: /\bhttp-basic\./, credential: /\bhttp-basic\.\S+[ \t]+\S+[ \t]+/g }, // poetry, composer
  { command: /\bsonar/, credential: /-Dsonar\.login=/g },
  // sqlplus user/VALUE@host
  { command: /\b(?:sqlplus|expdp|impdp|sqlldr)\b/, credential: /\s["']?\w+\/(?=[^\s/@])/g },
];

// setx NAME value, read NAME <<< value
// .NET's SetEnvironmentVariable("NAME", value), and define("NAME", "value")
const NAMED_ARGUMENT_COMMANDS =
  /(?<![\w-])(?:set[ \t]+-g?[xU]+g?[ \t]+|set[ \t]+(?=\$)|setenv[ \t]+|--arg(?:json)?[ \t]+|configure[ \t]+set[ \t]+|config[ \t]+(?:(?:set|--\w+)[ \t]+)+|git[ \t]+config[ \t]+(?:--\w+[ \t]+)*(?!-)|(?:kv|etcdctl)[ \t]+put[ \t]+|printf[ \t]+-v[ \t]+)["']?\$?([\w./:-]+)["']?[ \t]+(?:["']%s["'][ \t]+)?(?=[^\s|;&])/gi;
const NAMED_ARGUMENT =
  /\b(?:setx[ \t]+([\w-]+)[ \t]+|read[ \t]+(?:-\w+[ \t]+)*(\w+)[ \t]*<<<[ \t]*|SetEnvironmentVariable\(\s*["']([\w-]+)["']\s*,\s*|\w{1,40}\(\s*["']([\w-]+)["']\s*,\s*(?=["']))(?=\S)/g;

// /password:VALUE and -password:VALUE, but not the volume /secret:ro
const COLON_FLAG = /(?<=\s)[/-]([A-Za-z][\w-]*):(?=[^\s:/])(?!(?:ro|rw|z)\b)/gi;

// vault kv put secret/app key=VALUE ... The path is a secret's, so all of its
// entries are, except those that describe the account.
const describeSecretEntry = (key: string): Harmless => (key === "key" ? null : describeEntry(key, "mixed"));
const VAULT_WRITE = /\bvault[ \t]+(?:kv[ \t]+(?:put|patch)|write)[ \t]+([^\n|;&]*)/g;

function vaultWriteHasCredential(text: string): boolean {
  return [...text.matchAll(VAULT_WRITE)].some(([command, rest]) => {
    if (!/\bkv\b/.test(command) && !/(?:^|\s)(?:secret|kv)\//.test(rest)) return false;
    return [...rest.matchAll(/(?:^|\s)["']?([\w.-]+)=/g)].some((entry) =>
      shellWordIsLiteral(rest, entry.index + entry[0].length, withHarmless(SHELL, describeSecretEntry(entry[1])))
    );
  });
}

// sed 's/DB_PASSWORD_PLACEHOLDER/VALUE/'
const REPLACEMENT = /\bs([/|#@,])([^\n/|#@,]{1,80})\1([^\n]{1,200}?)\1[a-z]*(?=["'\s;]|$)/g;

function replacementHasCredential(text: string): boolean {
  return [...text.matchAll(REPLACEMENT)].some(([, , pattern, value]) => {
    const name = /^\W*([\w.-]+?)\W*$/.exec(pattern)?.[1].replace(/^_+|_+$/g, "").replace(/[_-]?(?:placeholder|here)$/i, "");
    if (!name || !/[A-Z]{3}|__|[{%@]/.test(pattern) || !isCredentialKey(name)) return false;
    return describeKey(value) === null && isCredentialLiteral(value, SHELL);
  });
}

// "Authorization: Bearer VALUE", and nginx' proxy_set_header Authorization "..."
const AUTHORIZATION_HEADER =
  /authorization(?:\\?["']?\s*[:=]\s*\\?["']?|[ \t]+\\?["'])(?:bearer|basic|token|api-?key|digest)[ \t]+/gi;
const AUTHORIZATION_SCHEME = /^\s*\\?["']?(?:bearer|basic|token|api-?key|digest)[ \t]+/i;

// Lines that write a credential somewhere under its name. Each pattern ends
// where the value starts.
const NAMED_LINES: RegExp[] = [
  /()::add-mask::/g, // no name needed
  // setPassword("VALUE"), but not getPassword("name") or getpass("Password: ")
  /\b(?!getpass\b|(?:get|fetch|read|load|find|lookup|delete|create|has|is|list|from)[A-Z_])(\w{1,60})\(\s*(?=\\?["'][^"'\n]*["']\s*\))/g,
];

// XML, whose elements may go over several lines.
const XML_VALUE = "\\s*(?:<!\\[CDATA\\[)?([^<]{1,500})</";
const XML_ELEMENTS: RegExp[] = [
  new RegExp(`<([\\w:.-]+)(?:\\s[^<>]*)?(?<!/)>${XML_VALUE}\\1\\s*>`, "g"), // <password>VALUE</password>
  new RegExp(`<[\\w:.-]+\\s[^<>]*?\\b(?:name|key)=["']([\\w.-]+)["'][^<>]*(?<!/)>${XML_VALUE}`, "g"), // <property name="password">VALUE
  // <name>password</name> <value>VALUE</value>
  new RegExp(`<(?:name|key)>\\s*([\\w.-]+)\\s*</(?:name|key)>\\s*<(?:value|string)>${XML_VALUE}`, "g"),
];

function xmlHasCredential(text: string): boolean {
  return XML_ELEMENTS.some((pattern) =>
    [...text.matchAll(pattern)].some(([, name, content]) => {
      const description = describeKey(name.split(":").at(-1)!);
      const value = content.replace(/\]\]>\s*$/, "").trim();
      return (
        description !== null &&
        value !== "" &&
        isCredentialLiteral(value, withHarmless(SCRIPT_TEXT, description.harmless))
      );
    })
  );
}

// Commands that read the credential from standard input.
const READS_CREDENTIAL =
  /--password-stdin|--with-token|--stdin|\bchpasswd\b|\bsudo[ \t]+(?:-\w+[ \t]+)*-S\b|\bpasswd\b|\bcryptsetup\b|\bsecret[ \t]+(?:set|put)\b|\bsecrets[ \t]+(?:create|versions[ \t]+add)\b.*--data-file=-/;

function namedLineHasCredential(line: string): boolean {
  for (const match of NAMED_LINES.flatMap((pattern) => [...line.matchAll(pattern)])) {
    const description = match[1] === "" ? { harmless: null } : describeKey(match[1]);
    const value = line.slice(match.index + match[0].length);
    if (description && shellWordIsLiteral(value, 0, withHarmless(SCRIPT_TEXT, description.harmless))) return true;
  }

  // requirepass VALUE, in a configuration file. Two plain words are prose.
  const directive = /^[ \t]*([\w.-]+)[ \t]+["']?([^\s"';]+)["']?[ \t]*;?[ \t]*\r?$/.exec(line);
  if (directive && isCredentialKey(directive[1]) && !/^[-{<|&>=:\\]/.test(directive[2])) {
    const isDirective = /^(?:requirepass|masterauth)$/i.test(directive[1]) || /\d|[^\w.-]/.test(directive[2]);
    if (isDirective && isCredentialLiteral(directive[2], SHELL)) return true;
  }

  // localhost:5432:db:user:VALUE, the .pgpass format
  const pgpass = line.matchAll(/(?<![\w.:/-])(?:[\w.-]+|\*):(?:\d{2,5}|\*):(?:[\w-]+|\*):[\w.-]+:([^\s:"']+)/g);
  if ([...pgpass].some((entry) => isCredentialLiteral(entry[1], SCRIPT_TEXT))) return true;

  // echo VALUE > password.txt
  const writes = line.matchAll(/\b(?:echo|printf)[ \t]+(?:-\w+[ \t]+)?([^|;&]*?)[ \t]*>>?[ \t]*["']?([^\s"';&|]+)/g);
  return [...writes].some((written) => {
    const file = written[2].split("/").at(-1)!.replace(/\.\w+$/, "");
    if (!isCredentialKey(file) || /\s\S+\s/.test(written[1])) return false;
    return shellWordIsLiteral(written[1].replace(/^["']%s(?:\\n)?["'][ \t]+/, ""), 0);
  });
}

// cat <<EOF | docker login --password-stdin, and the multi-line form of
// $GITHUB_ENV: echo "PASSWORD<<EOF" >> $GITHUB_ENV. The value is on the next line.
function heredocHasCredential(text: string): boolean {
  const lines = text.split("\n");
  return lines.some((line, i) => {
    const heredoc = /(?<![\w-])([\w-]*)[ \t]*<<-?[ \t]*["']?([A-Za-z_]\w*)/.exec(line);
    if (!heredoc) return false;
    const isInput = READS_CREDENTIAL.test(line);
    const isNamed = /\becho\b/.test(line) && isCredentialKey(heredoc[1]);
    if (!isInput && !isNamed) return false;

    const value = (lines[i + 1] ?? "")
      .replace(/>>?[ \t]*["']?\$\{?\w+\}?["']?[ \t]*\r?$/, "")
      .replace(/^[ \t]*(?:(?:echo|printf)[ \t]+)?/, "");
    return value.trim() !== heredoc[2] && shellWordIsLiteral(value, 0);
  });
}

function scanCommandLines(text: string): Scan {
  const safeKeys: Span[] = [];
  const found: Scan = { found: true, safeKeys };

  for (const match of text.matchAll(FLAG)) {
    const description = describeKey(match[1]);
    if (description === null) continue;
    const valueStart = match.index + match[0].length;
    // Followed by another flag or the end of the command, not a value.
    if (/^["']?(?:--?[A-Za-z]|[|&;<>)\\])/.test(text.slice(valueStart, valueStart + 4))) continue;
    if (isBuildKitSecret(match[1], text.slice(valueStart, valueStart + 300))) continue;
    if (shellWordIsLiteral(text, valueStart, withHarmless(SHELL, description.harmless))) return found;
    safeKeys.push([match.index, valueStart]);
  }

  for (const match of text.matchAll(NAMED_ARGUMENT)) {
    const description = describeKey(match[1] ?? match[2] ?? match[3] ?? match[4]);
    if (description === null) continue;
    const rules = withHarmless(SHELL, description.harmless);
    if (shellWordIsLiteral(text, match.index + match[0].length, rules)) return found;
  }

  for (const match of text.matchAll(NAMED_ARGUMENT_COMMANDS)) {
    // The key may be a path, or npm's //registry/:_authToken
    const description = describeKey(match[1].split(/[/:]/).at(-1)!);
    if (description === null) continue;
    if (shellWordIsLiteral(text, match.index + match[0].length, withHarmless(SHELL, description.harmless))) return found;
  }

  for (const match of text.matchAll(COLON_FLAG)) {
    const description = describeKey(match[1]);
    if (description === null) continue;
    if (shellWordIsLiteral(text, match.index + match[0].length, withHarmless(SHELL, description.harmless))) return found;
  }

  if (vaultWriteHasCredential(text) || replacementHasCredential(text)) return found;

  for (const match of text.matchAll(AUTHORIZATION_HEADER)) {
    if (shellWordIsLiteral(text, match.index + match[0].length)) return found;
  }

  if (heredocHasCredential(text)) return found;

  // ["redis-cli", "-a", "VALUE"] is the same command as redis-cli -a VALUE.
  const commandLines = text
    .replace(/\\\r?\n/g, " ")
    .split("\n")
    .flatMap((line) => (/\[\s*\\?["']/.test(line) ? [line, line.replace(/\\?["']\s*,\s*\\?["']/g, " ")] : [line]));

  for (const line of commandLines) {
    if (namedLineHasCredential(line)) return found;

    // echo hunter2 | docker login --password-stdin, gh secret set X <<< hunter2
    const commands = line.split(/(\|\|?|&&|;|<<<)/);
    const lastReader = commands.findLastIndex((command) => READS_CREDENTIAL.test(command));
    for (let i = 0; i + 2 < commands.length; i += 2) {
      const isPiped = commands[i + 1] === "|" && lastReader >= i + 2;
      const isHereString = commands[i + 1] === "<<<" && READS_CREDENTIAL.test(commands[i]);
      if (!isPiped && !isHereString) continue;
      const input = isHereString
        ? commands[i + 2]
        : (/(?:^|[\s(])(?:echo|printf|yes)\s+(?:-\w+\s+)?(.*)$/.exec(commands[i])?.[1] ?? "");
      const value = input.trim().replace(/^["']%s(?:\\n)?["']\s+/, "").replace(/^(["']?)[\w-]+:/, "$1");
      if (!/^["']?(?:y|n)["']?$/i.test(value) && shellWordIsLiteral(value, 0)) return found;
    }

    for (const part of line.split(/[;&|]+/)) {
      for (const { command, credential } of COMMAND_CREDENTIALS) {
        if (!command.test(part)) continue;
        for (const match of part.matchAll(credential)) {
          if (shellWordIsLiteral(part, match.index + match[0].length)) return found;
        }
      }
    }
  }

  return { found: false, safeKeys };
}

// scheme://user:password@host and scheme://token@host, unless the password or
// token is only a reference.
const URL_PART = `${EXPRESSION_SOURCE}|\\$(?!\\{\\{)`;
const URL_CREDENTIAL = new RegExp(
  `://((?:${URL_PART}|[^\\s:@/"'<>$])*)(?::((?:${URL_PART}|[^\\s@/"'$])+))?@`,
  "g"
);

// The same without a scheme: user:password@tcp(host:3306)/db, as Go's MySQL
// driver has it, and Oracle's jdbc:oracle:thin:user/password@host
const DSN_CREDENTIALS = [
  new RegExp(`:((?:${URL_PART}|[^\\s"'\`$:])+)@(?:tcp6?|unix|udp|cloudsql(?:-\\w+)?)?\\(`, "g"),
  new RegExp(`jdbc:oracle:\\w+:(?:${URL_PART}|[^\\s/@"'$])+/((?:${URL_PART}|[^\\s@"'$])+)@`, "gi"),
];
// postgres://%s:%s@%s/, to be filled in
const isFormatVerb = (value: string) => /^%(?:\d\$)?[sdvq]$/.test(value);

function containsUrlCredential(text: string): boolean {
  return (
    [...text.matchAll(URL_CREDENTIAL)].some(([, user, password]) => {
      if (isFormatVerb(password ?? user)) return false;
      return password === undefined
        ? isCredentialLiteral(user, withHarmless(SHELL, (name) => isHarmlessMetadata(name, "name")))
        : isCredentialLiteral(password, SHELL);
    }) ||
    DSN_CREDENTIALS.flatMap((pattern) => [...text.matchAll(pattern)]).some(
      ([, password]) => !isFormatVerb(password) && isCredentialLiteral(password, SHELL)
    )
  );
}

// --- Dockerfile -----------------------------------------------------------

// The extent of every ENV, ARG and LABEL instruction, and of files written with
// COPY <<EOF. Docker expands variables in them but runs nothing, so `...` and
// $(...) there are literal text.
function findEnvSpans(text: string): Span[] {
  const spans: Span[] = [];
  let offset = 0;
  let current: Span | null = null;
  let heredoc: string | null = null;

  for (const line of text.split("\n")) {
    const end = offset + line.length + 1;
    if (heredoc !== null) {
      spans.push([offset, end]);
      if (line.trim() === heredoc) heredoc = null;
      offset = end;
      continue;
    }
    heredoc = /^\s*(?:ONBUILD\s+)?(?:COPY|ADD)\b.*<<-?["']?([A-Za-z_]\w*)/i.exec(line)?.[1] ?? null;
    if (current) current[1] = end;
    else if (/^\s*(?:ONBUILD\s+)?(?:ENV|ARG|LABEL)\s/i.test(line)) spans.push((current = [offset, end]));
    const continues = /[\\`]\s*$/.test(line) || (current !== null && /^\s*(?:#|$)/.test(line));
    if (!continues) current = null;
    offset = end;
  }
  return spans;
}

function hasBalancedQuotes(text: string): boolean {
  let quote = "";
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === "\\" && quote !== "'") i += 1;
    else if (quote) {
      if (text[i] === quote) quote = "";
    } else if (text[i] === '"' || text[i] === "'") quote = text[i];
    else if (text[i] === "#" && /\s/.test(text[i - 1] ?? "")) break; // trailing shell comment
  }
  return quote === "";
}

// Joins continued lines and drops comments and heredoc bodies. `ok` is false
// if an instruction has an unterminated quote or heredoc, i.e. the file could
// not be split into instructions reliably.
function readDockerfileInstructions(text: string): { instructions: string[]; ok: boolean } {
  const lines = text.split(/\r?\n/);
  const instructions: string[] = [];
  let ok = true;

  for (let i = 0; i < lines.length; i += 1) {
    if (/^\s*(?:#|$)/.test(lines[i])) continue;

    let instruction = lines[i];
    while (/[\\`][ \t]*$/.test(instruction) && i + 1 < lines.length) {
      i += 1;
      // Neither comments nor (deprecated, but accepted) empty lines end it.
      const next = /^\s*(?:#|$)/.test(lines[i]) ? "\\" : lines[i];
      instruction = `${instruction.replace(/[\\`][ \t]*$/, "")} ${next}`;
    }

    if (/^\s*(?:ONBUILD\s+)?(?:RUN|COPY|ADD)\b/i.test(instruction)) {
      for (const heredoc of instruction.matchAll(/(?<!<)<<-?["']?([A-Za-z_]\w*)["']?/g)) {
        const close = lines.findIndex((line, index) => index > i && line.trim() === heredoc[1]);
        if (close === -1) ok = false;
        else i = close;
      }
    }

    const hasShellSyntax = /^\s*(?:ONBUILD\s+)?(?:ENV|ARG|RUN|CMD|ENTRYPOINT|LABEL)\b/i.test(instruction);
    if (hasShellSyntax && !hasBalancedQuotes(instruction)) ok = false;
    instructions.push(instruction);
  }

  return { instructions, ok };
}

// The legacy "ENV KEY value" form; "KEY=value" is covered by scanAssignments.
function containsDockerfileEnvCredential(instructions: string[]): boolean {
  return instructions.some((instruction) => {
    const match = /^\s*(?:ONBUILD\s+)?(?:ENV|ARG)\s+([\w.-]+)\s+([^=\s].*)$/i.exec(instruction);
    const description = match && describeKey(match[1]);
    return Boolean(
      description && isCredentialLiteral(match[2], withHarmless(DOCKERFILE_ENV, description.harmless))
    );
  });
}

// --- YAML structure (Kubernetes, GitHub Actions) --------------------------

// Everything needed while walking one document.
type Walk = { format: ContentFormat; seen: Record<CredentialMap | "none", Set<object>> };

const newSeen = (): Walk["seen"] => ({ none: new Set(), strict: new Set(), mixed: new Set() });

function scalarIsLiteral(value: unknown, walk: Walk, harmless: Harmless = null): boolean {
  const isScalar =
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "bigint" ||
    value instanceof Date ||
    value instanceof Uint8Array;
  if (!isScalar) return false;
  const text = value instanceof Date ? value.toISOString() : String(value);
  // Several lines of metadata are a file or a document, and scanned as such.
  if (harmless && text.trim().includes("\n")) return false;
  return isCredentialLiteral(text, withHarmless(dataRules(walk.format), harmless));
}

// Keys whose strings are run by a shell, where $(...) and `...` are commands.
const SCRIPT_KEY =
  /(?:run|cmd|commands?|args|arguments|scripts?|entrypoint|exec|user-?data|\.(?:sh|bash|zsh|ps1))$/i;

function stringHasCredential(value: string, key: string, walk: Walk): boolean {
  const isScript = SCRIPT_KEY.test(key) || /^\s*#!/.test(value);
  const scope = { ...textScope("text", value), format: walk.format, isData: !isScript };
  if (containsCredentialText(value, scope).found) return true;
  const joined = joinContinuedLines(value, walk.format);
  if (joined !== value && containsCredentialText(joined, { ...textScope("text", joined), format: walk.format, isData: !isScript }).found) {
    return true;
  }
  if (!/^\s*[{[]/.test(value)) return false;
  try {
    // e.g. a Secret inside a last-applied-configuration annotation
    return yamlNodeHasCredential(JSON.parse(value), walk);
  } catch {
    return false; // not JSON; already scanned as text above
  }
}

// The multi-line "secrets:" input of actions that fetch or mount secrets:
// NAME=value, name:path/to/secret, or "path key | NAME ;" per line.
function secretListingIsLiteral(value: string, walk: Walk): boolean {
  return value.split("\n").some((raw) => {
    const line = raw.trim();
    if (/^[\w.-]+\/\S+[ \t]+[\w.-]+(?:[ \t]*\|[ \t]*\w+)?[ \t]*;?$/.test(line)) return false;
    if (isBuildKitSecret("secrets", line)) return false;
    return scalarIsLiteral(/^["']?[\w.-]+[=:](.*)$/.exec(line)?.[1] ?? line, walk);
  });
}

function generatorHasLiteral(generator: { literals?: unknown } | null, walk: Walk): boolean {
  const literals = Array.isArray(generator?.literals) ? generator.literals : [];
  return literals.some((literal) => {
    const [, key, value] = /^([^=]*)=([\s\S]*)$/.exec(String(literal)) ?? [];
    return value !== undefined && scalarIsLiteral(value.replace(/^["']|["']$/g, ""), walk, describeSecretEntry(key));
  });
}

function hasAnyLiteral(values: unknown, walk: Walk, depth = 0): boolean {
  if (!values || typeof values !== "object" || depth > 10) return scalarIsLiteral(values, walk);
  return Object.values(values).some((value) => hasAnyLiteral(value, walk, depth + 1));
}

// Walks the parsed document, which sees through quoting styles, block
// scalars, aliases, and key order that the text rules can miss. `map` is set
// inside a map whose entries are credentials whatever they are called.
function yamlNodeHasCredential(
  node: unknown,
  walk: Walk,
  key = "",
  map: CredentialMap | null = null
): boolean {
  if (typeof node === "string") return stringHasCredential(node, key, walk);
  if (!node || typeof node !== "object" || walk.seen[map ?? "none"].has(node)) return false;
  walk.seen[map ?? "none"].add(node);

  if (Array.isArray(node)) {
    return node.some((item, index) => {
      if (map && scalarIsLiteral(item, walk)) return true;
      const flag = typeof item === "string" ? /^--?([A-Za-z][\w-]*)$/.exec(item)?.[1] : undefined;
      const description = flag ? describeKey(flag) : null;
      const next: unknown = node[index + 1];
      if (
        flag &&
        description &&
        !/^--?[A-Za-z]/.test(String(next)) &&
        !isBuildKitSecret(flag, String(next)) &&
        scalarIsLiteral(next, walk, description.harmless)
      ) {
        return true;
      }
      return yamlNodeHasCredential(item, walk, key, map);
    });
  }

  const record = node as Record<string, unknown>;

  // Everything in a Secret is secret, whatever its key is called. A Secret
  // without values (or any other resource that refers to one) is fine.
  if (typeof record.kind === "string" && /^secret(?:list)?$/i.test(record.kind)) {
    const secrets = /list$/i.test(record.kind) && Array.isArray(record.items) ? record.items : [record];
    if (secrets.some((secret) => [secret?.data, secret?.stringData].some((values) => values && hasAnyLiteral(values, walk)))) {
      return true;
    }
  }

  // Only Secrets and templates of them (SealedSecret, ExternalSecret) have it.
  if (record.stringData && hasAnyLiteral(record.stringData, walk)) return true;

  // kustomize makes a Secret of these: literals: [key=VALUE]
  if (Array.isArray(record.secretGenerator) && record.secretGenerator.some((entry) => generatorHasLiteral(entry, walk))) {
    return true;
  }

  // command: [redis-cli] and args: [-a, VALUE] are one command line.
  const words = [record.command, record.entrypoint, record.args].flat().filter((word) => typeof word === "string");
  if (words.length > 1 && scanCommandLines(words.join(" ")).found) return true;

  for (const label of [record.name, record.key]) {
    const description = typeof label === "string" ? describeKey(label) : null;
    if (description && scalarIsLiteral(record.value, walk, description.harmless)) return true;
  }

  return Object.entries(record).some(([entryKey, value]) => {
    const isReferenceName =
      (entryKey === "id-token" && /^(?:write|read|none)$/.test(String(value))) ||
      (entryKey === "secrets" && value === "inherit") ||
      (entryKey === "secretKey" && "remoteRef" in record && isHarmlessMetadata(String(value), "name"));
    const description = isReferenceName ? null : describeKey(entryKey);
    const isEntry = map !== null && !isReferenceName;
    const entryHarmless = isEntry ? describeEntry(entryKey, map) : null;

    if (description || isEntry) {
      const isListing = entryKey === "secrets" && typeof value === "string" && /\n|=/.test(value);
      const harmless = isEntry ? entryHarmless : (description?.harmless ?? null);
      if (isListing ? secretListingIsLiteral(value, walk) : scalarIsLiteral(value, walk, harmless)) return true;
    }
    const nested = description?.map ?? (isEntry && !entryHarmless ? map : null);
    return yamlNodeHasCredential(value, walk, entryKey, nested);
  });
}

function scanYamlStructure(text: string, format: ContentFormat): "found" | "none" | "incomplete" {
  try {
    const walk: Walk = { format, seen: newSeen() };
    return yaml.loadAll(text).some((document) => yamlNodeHasCredential(document, walk))
      ? "found"
      : "none";
  } catch {
    return "incomplete"; // not parseable, or nested too deeply to walk
  }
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
    // quoted strings inside the block are still visible below. Includes the
    // header, so the variable's own name can be checked too.
    blocks.push(original.slice(match.index, closeBraceIndex + 1));
  }

  return blocks;
}

// Whether the first `attribute = ...` in `block` is a literal, or a map or list
// holding one.
function attributeIsLiteral(block: string, attribute: string, map: CredentialMap | null, harmless: Harmless): boolean {
  const assignment = new RegExp(`\\b${attribute}\\s*=(?!=)`).exec(block);
  if (!assignment) return false;
  const start = assignment.index + assignment[0].length;
  if (hclValueIsLiteral(block, start, harmless)) return true;
  return map !== null && braceMapHasLiteral(block, start, map, (at, entry) => hclValueIsLiteral(block, at, entry));
}

function blockHasHardcodedSensitiveDefault(block: string): boolean {
  const name = /^variable\s+"([^"]*)"/i.exec(block)?.[1] ?? "";
  const description = describeKey(name);
  if (description && attributeIsLiteral(block, "default", description.map, description.harmless)) return true;

  if (!SENSITIVE_MARKER.test(block)) return false;
  // Marked as sensitive, so what it holds is, whatever it is called.
  if (attributeIsLiteral(block, "default", "strict", null)) return true;

  DEFAULT_LITERAL.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = DEFAULT_LITERAL.exec(block)) !== null) {
    const literal = match[1].trim();
    if (literal.length > 0 && !literal.startsWith("${")) return true;
  }

  return false;
}

// Blocks whose label says that a plainly named attribute is a credential:
// output "password" { value = ... }, resource "kubernetes_secret" { data = ... }
const LABELED_BLOCK = /\b(?:output|resource|set_sensitive)\b[^{\n]*\{/g;
const SECRET_RESOURCE = /(?:secret|password|credentials?)(?:_(?:v\d|version))*$/;
const SECRET_ATTRIBUTES = ["value", "plaintext_value", "data", "binary_data", "content"];

// vault_kv_secret_v2's data_json with a placeholder for every reference.
const isJsonOfReferences = (json: string) => !/:\s*(?!"x*"|[[{])\S/.test(json) && /^\s*\{/.test(json);

function containsLabeledBlockCredential(sanitized: string, original: string): boolean {
  return [...sanitized.matchAll(LABELED_BLOCK)].some((match) => {
    const open = match.index + match[0].length - 1;
    const close = findMatchingBraceEnd(sanitized, open);
    if (close === null) return false;
    const block = original.slice(open, close + 1);
    const [type, label = ""] = original.slice(match.index, open).replace(/"/g, "").trim().split(/\s+/);

    if (type === "output") {
      const description = describeKey(label);
      return Boolean(description && attributeIsLiteral(block, "value", description.map, description.harmless));
    }
    const isSecret = type === "set_sensitive" || SECRET_RESOURCE.test(label) || /\btype\s*=\s*"SecureString"/.test(block);
    return (
      isSecret &&
      // The entries of data may also name the account: username = "app"
      (SECRET_ATTRIBUTES.some((name) => attributeIsLiteral(block, name, name === "data" ? "mixed" : "strict", null)) ||
        attributeIsLiteral(block, "data_json", "strict", isJsonOfReferences))
    );
  });
}

// credentials { admin = "..." } - a block rather than a map assigned with "=".
function containsCredentialBlock(sanitized: string, original: string): boolean {
  return [...sanitized.matchAll(/^[ \t]*([\w-]+)[ \t]*(?=\{)/gm)].some((match) => {
    const map = describeKey(match[1])?.map ?? null;
    const start = match.index + match[0].length;
    return (
      map !== null &&
      braceMapHasLiteral(original, start, map, (at, entry) => hclValueIsLiteral(original, at, entry))
    );
  });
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
  if (containsCredentialBlock(sanitized, text)) return "found";
  if (containsLabeledBlockCredential(sanitized, text)) return "found";
  if (!ok) return "incomplete";
  return "none";
}

// A typed result, not a bare boolean, specifically so "I could not fully
// verify this input" is never silently collapsed into "this input is
// safe" - see the AI explain routes, which reject both and use the
// difference to give the user an accurate, actionable error.
export type SecretScanResult =
  | { status: "clean" }
  | { status: "secret_detected" }
  | { status: "scan_incomplete" };

// --- Entry points ---------------------------------------------------------

function containsCredentialText(text: string, scope: Scope): Scan {
  const assignments = scanAssignments(text, scope);
  if (assignments.found) return assignments;

  const commands = scanCommandLines(text);
  return {
    found:
      commands.found ||
      containsKnownToken(text) ||
      containsNamedCredentialValue(text, scope) ||
      containsCredentialFallback(text, scope.format === "terraform") ||
      containsCodeFallback(text) ||
      containsComparedCredential(text) ||
      xmlHasCredential(text) ||
      containsStatedCredential(text, scope.format === "text") ||
      containsUrlCredential(text),
    safeKeys: [...assignments.safeKeys, ...commands.safeKeys],
  };
}

// Blanks the AWS secret's NAME only where it is known to carry no value: a
// key whose value was just verified to be empty or a reference, a variable
// being read, or a declaration. Anywhere else the name still blocks.
const AWS_NAME = "[\\w-]*aws_secret_access_key[\\w-]*";
const SAFE_AWS_NAMES: Record<ContentFormat, RegExp[]> = {
  terraform: [
    new RegExp(`\\b(?:var|local)\\.${AWS_NAME}`, "gi"),
    new RegExp(`\\bvariable\\s+"${AWS_NAME}"`, "gi"),
  ],
  kubernetes: [
    new RegExp(`\\bname:[ \\t]*["']?${AWS_NAME}["']?[ \\t]*\\n[ \\t]*valueFrom:`, "gi"),
    new RegExp(`\\bkey:[ \\t]*["']?${AWS_NAME}["']?[ \\t]*$`, "gim"),
  ],
  dockerfile: [
    new RegExp(`^[ \\t]*ARG[ \\t]+${AWS_NAME}[ \\t]*\\r?$`, "gim"),
    new RegExp(`\\b(?:id|env)=${AWS_NAME}(?=[,\\s]|$)`, "gi"),
  ],
  "github-actions": [],
  text: [],
};
const SHELL_AWS_REFERENCE =
  /\$(?:aws_secret_access_key\b|\{aws_secret_access_key\}|\(aws_secret_access_key\))/gi;

function neutralizeSafeAwsNames(text: string, format: ContentFormat, safeKeys: Span[]): string {
  let result = text;
  for (const [start, end] of safeKeys) {
    result = result.slice(0, start) + " ".repeat(end - start) + result.slice(end);
  }
  for (const pattern of [SHELL_AWS_REFERENCE, ...SAFE_AWS_NAMES[format]]) {
    result = result.replace(pattern, " ");
  }
  return format === "github-actions" ? neutralizeSafeSecretNames(result) : result;
}

// What a shell makes of lines that end in a backslash: PASSWORD=\<newline>VALUE.
// A space before the backslash, or after the newline, still ends the word.
function joinContinuedLines(text: string, format: ContentFormat): string {
  const escape = format === "dockerfile" && /^#[ \t]*escape=`/im.test(text.slice(0, 500)) ? "`" : "\\\\";
  return text
    .replace(new RegExp(`${escape}[ \\t]*\\r?\\n(?:[ \\t]*#[^\\n]*\\n)*`, "g"), "\\\n")
    .replace(/=[ \t]+\\\n[ \t]*|=\\\n[ \t]+/g, '="" ')
    .replace(/\\\n/g, "");
}

export function scanForSecrets(submitted: string, format: ContentFormat = "terraform"): SecretScanResult {
  const detected: SecretScanResult = { status: "secret_detected" };
  const isTerraform = format === "terraform";
  const text = blankSafeValues(submitted, format);

  const credentials = containsCredentialText(text, textScope(format, text));
  if (credentials.found) return detected;
  if (
    AWS_SECRET_NAME.test(text) &&
    AWS_SECRET_NAME.test(neutralizeSafeAwsNames(text, format, credentials.safeKeys))
  ) {
    return detected;
  }

  // Terraform can be embedded in any format, but only in Terraform itself is
  // "/*" a comment; elsewhere it is a glob (lists/*, src/**) and is split so
  // that it cannot blank out the text after it.
  // A comment may stand between a key and its value: password = # db
  const uncommented = isTerraform ? stripHclComments(text) : text;
  if (uncommented !== text) {
    if (containsCredentialText(uncommented, textScope(format, uncommented)).found) return detected;
    if (scanSensitiveDefaultValue(uncommented) === "found") return detected;
  }

  const joined = joinContinuedLines(text, format);
  if (joined !== text && containsCredentialText(joined, textScope(format, joined)).found) return detected;

  const sensitive = scanSensitiveDefaultValue(isTerraform ? text : text.replace(/\/(?=\*)/g, "/ "));
  if (sensitive === "found") return detected;

  let incomplete = isTerraform && sensitive === "incomplete";

  if (format === "dockerfile") {
    const { instructions, ok } = readDockerfileInstructions(text);
    if (containsDockerfileEnvCredential(instructions)) return detected;
    incomplete = !ok;
  }

  if (isYamlFormat(format)) {
    const structure = scanYamlStructure(text, format);
    if (structure === "found") return detected;
    incomplete = structure === "incomplete";
  }

  return { status: incomplete ? "scan_incomplete" : "clean" };
}

// --- What the analyzers report --------------------------------------------

// Whether a value that an analyzer reports as hardcoded is one that must not be
// sent. The analyzers only look at names, so they also report values that are
// plainly not credentials; the exceptions are exactly these:
//   - the value is a reference, without a literal to fall back to:
//     GITHUB_TOKEN: ${{ github.token }}
//   - it is code that looks the credential up: os.environ["DB_PASSWORD"]
//   - it is a comparison with nothing that could be one: var.token == null
//   - it looks like the metadata the name promises: token_ttl = "3600"
//   - (Dockerfile) the "<word> <value>" pair is other syntax, see below
// Everything else is refused, whether or not the rules above recognize the key.
function isReportedCredential(secret: HardcodedSecret, format: ContentFormat): boolean {
  if (secret.keyIndex === null) return true;
  const { text, keyIndex, valueIndex } = secret;
  const start = keyIndex - (/[\w.-]*$/.exec(text.slice(Math.max(0, keyIndex - 100), keyIndex))?.[0].length ?? 0);
  const name = /^[\w.-]+/.exec(text.slice(start, valueIndex))?.[0] ?? "";
  const isEnv = format === "dockerfile" && /^\s*(?:ARG|ENV)\b/i.test(text);
  if (!isEnv && isCodeLookup(text, valueIndex + /^[ \t]*/.exec(text.slice(valueIndex, valueIndex + 200))![0].length)) return false;
  const harmless = (describeKey(name) ?? { harmless: (value: string) => isHarmlessMetadata(value, "name") }).harmless;

  // var.token == null: the analyzers read a comparison as an assignment. What is
  // compared with is judged, the rest of the expression is not a value.
  const separatorStart = valueIndex - (/[=!\s]*$/.exec(text.slice(start, valueIndex))?.[0].length ?? 0);
  const compared = /^\s*!?={2,3}\s*(?:(["'])([^"'\n]*)\1|([^\s?&|:;)]+))/.exec(text.slice(separatorStart, separatorStart + 300));
  if (compared && !isEnv) {
    const [, quote, quoted, word] = compared;
    if (!quote) return shellWordIsLiteral(word, 0, withHarmless(SHELL, (value) => isHarmlessMetadata(value, "name")));
    if (format === "terraform" && !hclValueIsLiteral(`"${quoted}"`, 0, harmless)) return false;
    return isComparedCredential(name, quoted, { harmless });
  }

  if (format === "terraform") {
    return isShellValue(text, valueIndex)
      ? shellWordIsLiteral(text, valueIndex, withHarmless(SHELL, harmless))
      : hclValueIsLiteral(text, valueIndex, harmless);
  }
  if (format === "github-actions") {
    if (name === "id-token" && /^\s*["']?(?:write|read|none)\b/.test(text.slice(valueIndex, valueIndex + 30))) return false;
    const gap = /^[ \t]*/.exec(text.slice(valueIndex, valueIndex + 200))?.[0].length ?? 0;
    return shellWordIsLiteral(text, valueIndex + gap, withHarmless(SCRIPT_TEXT, harmless));
  }

  if (isEnv) {
    return shellWordIsLiteral(text, valueIndex, withHarmless(DOCKERFILE_ENV, harmless));
  }
  const before = text.slice(0, start);
  if (before.endsWith("${")) {
    // ${TOKEN:-value}: the analyzer reads the fallback as the value.
    const close = findClose(text, start, "{", "}");
    return close === null || braceFallbackIsLiteral(text.slice(start, close));
  }
  // "<word> <value>" with only spaces between them is mostly not a name and its
  // value: a file name (COPY credentials /app), a variable that is read
  // ($TOKEN https://...), a BuildKit secret's id, or the start of other syntax.
  // What follows still has to look like a path or a name.
  const isSpaced = /\s$/.test(text.slice(0, valueIndex)) && !/[:=]/.test(text.slice(start, valueIndex));
  const isImage = /^\s*FROM\b/i.test(text) || /--(?:from|chown)=\S*$/i.test(before);
  if (isImage) return false;
  const next = text.slice(valueIndex, valueIndex + 100);
  if (isSpaced && /^["']?(?:--[a-z]|-[A-Za-z]+(?=[\s=]|$)|[|&;<>\\])/.test(next)) return false;
  const assigned = isSpaced ? (/^["']?\w+=/.exec(next)?.[0].length ?? 0) : 0;
  const isVolume = /(?:^|\s)\/$/.test(before) && next.startsWith("/"); // -v /token:/token
  const isOtherSyntax =
    assigned > 0 ||
    isVolume ||
    (isSpaced && /^\s*(?:COPY|ADD|WORKDIR)\b/i.test(text)) ||
    /(?:[$.]|\bid=)$/.test(before) ||
    name.startsWith(".");
  if (isOtherSyntax) {
    const isPathOrName = (value: string) => isHarmlessMetadata(value, "location") || isHarmlessMetadata(value, "name");
    return shellWordIsLiteral(text, valueIndex + assigned, withHarmless(SHELL, isPathOrName));
  }
  return shellWordIsLiteral(text, valueIndex, withHarmless(SHELL, harmless));
}

// What to judge of something the Terraform analyzer reports. It looks for
// comments everywhere, so it cuts a command in a heredoc off at "http://", and it
// does not know the values that blankSafeValues does.
function asWritten(secret: HardcodedSecret, format: ContentFormat, content: string): HardcodedSecret[] {
  if (format !== "terraform" || secret.keyIndex === null) return [secret];
  const { text, valueIndex } = secret;
  if (text.includes("\n")) return [{ ...secret, text: blankSafeValues(text, format) }];

  const isShell = isShellValue(text, valueIndex);
  const blanked = blankSafeValues(content, format).split(/\r?\n/);
  const originals = content.split(/\r?\n/).flatMap((line, i) => {
    if (!line.startsWith(text.trimEnd())) return [];
    return [{ ...secret, text: isShell ? line : blanked[i] === line ? text : blanked[i] }];
  });
  return originals.length > 0 ? originals : [secret];
}

// What every AI explain route calls. `metadata` is all other caller-supplied
// text that would reach the provider (finding fields, resource names), and
// `reported` what the route's own analyzer finds hardcoded in `content`.
export function scanRequestForSecrets(
  format: ContentFormat,
  content: string,
  metadata: (string | undefined)[],
  reported: HardcodedSecret[]
): SecretScanResult {
  const isReported = reported.some((secret) =>
    asWritten(secret, format, content).some((original) => isReportedCredential(original, format))
  );
  if (isReported) return { status: "secret_detected" };
  const metadataScan = scanForSecrets(metadata.filter(Boolean).join("\n"), "text");
  return metadataScan.status === "clean" ? scanForSecrets(content, format) : metadataScan;
}
