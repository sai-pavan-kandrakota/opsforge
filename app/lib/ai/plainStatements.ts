// Credentials that are written down in a sentence rather than assigned:
//   # The admin password is hunter2!
//   description = "DB password, currently hunter2!"
// What follows "is" is mostly an ordinary word (required, stored in Vault), so
// the value has to look like a credential, or end the sentence without being
// the kind of word that describes one.
import { describeKey } from "@/app/lib/ai/credentialKeys";
import { hasRandomSegment, isHarmlessMetadata } from "@/app/lib/ai/credentialMetadata";
import { isCredentialLiteral, SHELL } from "@/app/lib/ai/credentialValues";

const TECHNICAL_TERM =
  /^(?:sha-?\d+|md5|base\d+(?:-?encoded)?|bcrypt|scrypt|argon2\w*|pbkdf2|scram(?:-sha-?\d+)*|pkcs#?\d+|oauth-?\d?|oidc|hs\d+|rs\d+|es\d+|v\d[\w.]*|utf-?8|aes-?\d*(?:-\w+)?|x\.?509|ed25519|rsa-?\d*|[23]fa|k8s|i18n|jwts?|s3|ec2|iam|[<>=~]*\d{1,3}(?:-\d{1,3})?\+?|\d+[-\w]*(?:bits?|bytes?|chars?|characters?|days?|hours?|minutes?|mins?|seconds?|secs?)|\d+[smhd])$/i;
const FILE = /\.(?:md|txt|json|ya?ml|env|ini|conf|cfg|toml|properties|tf|tfvars|html?|py|js|ts|go|sh|pem|key|crt|pub)$/i;
const CONSTANT = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/; // DB_PASSWORD

// Adjectives and the like that end a sentence about a credential.
const DESCRIBING_WORD =
  /(?:ed|en|ing|able|ible|less|ful|ive|ory|ary|al|ic|ent|ant|ly|only|based|specific|sensitive|side|wide|free|read|here|there|below|above|now|later|too)$/i;
const ORDINARY_WORD =
  /^(?:set|unset|not|null|none|empty|blank|missing|wrong|correct|incorrect|right|bad|good|ok|okay|valid|invalid|weak|strong|long|short|old|new|same|different|safe|unsafe|secure|insecure|secret|public|private|unique|unknown|known|random|plain|plaintext|plain-text|clear-text|cleartext|literal|exposed|visible|up-to-date|out-of-date|fine|stale|fresh|absent|present|yours|theirs|it|this|that|a|an|the|in|on|at|from|via|by|for|to|as|if|when|your|our|their|passed|kept|taken|put|sent|true|false|yes|no|required|optional|default|defaults|deprecated|password|passwords|token|tokens|username|user|admin|root|string|strings|text|value|values|vault|aws|you|me|us|also|still|never|always|just|both|one|two|three|case-insensitive|write-once|read-write|opaque|dynamic|static|global|local|shared|enough|important|obsolete|active|inactive|unused|reused|base64|hardcoded)$/i;

const isOrdinary = (value: string) =>
  TECHNICAL_TERM.test(value) ||
  FILE.test(value) ||
  CONSTANT.test(value) ||
  /^[\w.]+\(|^[([]/.test(value) || // a call, a Markdown link
  (/^(?:[a-z][a-z+.-]*:\/\/|[~.]{0,2}\/|\w+\/\w+\/)/i.test(value) && !hasRandomSegment(value)) ||
  describeKey(value) !== null;

// Digits or symbols that words do not have, e.g. hunter2! or xK9mPq
function looksLikeCredential(value: string): boolean {
  if (value.length < 4 || isOrdinary(value)) return false;
  return /\d/.test(value) ? !isHarmlessMetadata(value, "amount") || /^\d{4,}$/.test(value) : /[!@#$%^&*+=?~]/.test(value) || hasRandomSegment(value);
}

function endsStatement(value: string): boolean {
  return (
    value.length >= 5 &&
    /^[A-Za-z][A-Za-z-]*$/.test(value) &&
    !isOrdinary(value) &&
    !ORDINARY_WORD.test(value) &&
    !DESCRIBING_WORD.test(value)
  );
}

// "# secrets: see docs/secrets.md" says where a credential is, not what it is.
const WHEREABOUTS =
  /^[ \t]*(?:see|(?:is |are )?(?:stored|kept|managed|taken|read|loaded|provided|injected|generated|set|mounted|passed)[ \t]+(?:in|on|at|by|from|via|through|as|with)|(?:comes?|from)\b(?:[ \t]+from)?)[ \t]+(?=\S)/i;

export function saysWhereCredentialIs(value: string): boolean {
  const start = WHEREABOUTS.exec(value)?.[0].length;
  if (start === undefined) return false;
  const words = value.slice(start).trim().split(/\s+/);
  return words.every((word) => !looksLikeCredential(word.replace(/^["'`(]+|["'`).,;:]+$/g, "")));
}

const STATEMENT =
  /(?:\b(?:(?:is|was|are|were)(?:[ \t]+(?:now|currently|still|just))?|equals|currently|defaults? to|set to|changed to|reset to|(?:will|should|must|shall) be|has been|has (?:the )?(?:literal )?value(?: of)?)\b[:,]?|['\u2019]s|[ \t]->|[ \t]=>|\u2192|[ \t][-\u2013\u2014](?=[ \t])|\)[ \t]*[=:])[ \t]+/gi;
// Between the credential's name and the verb: "password (prod) is", "password
// for the admin user is", "password, currently"
const BETWEEN = /^(?:[ \t]+\([^()]*\)?:?)?(?:[ \t]+(?:for|of|to|on|in|at|used by)(?:[ \t]+[\w.@-]+){1,5})?[ \t]*(?:,[ \t]*)?(?:(?:which|(?:that[ \t]+)?(?:I|we|you)[ \t]+use)[ \t]*)?(?:(?:env(?:ironment)?[ \t]+)?(?:var(?:iable)?)[ \t]*)?(?:(?:is|was|has been)[ \t]+)?(?:(?:now|currently|still|just|always|temporarily)[ \t]*)?$/i;

// The last credential's name in `before`, if only the above follows it.
function endsWithCredentialName(before: string): boolean {
  const words = [...before.matchAll(/[A-Za-z_][\w-]*/g)];
  for (let i = words.length - 1; i >= 0 && i >= words.length - 9; i -= 1) {
    const word = words[i][0];
    const isCredential =
      describeKey(word)?.harmless === null || (i > 0 && /^keys?$/i.test(word) && describeKey(`${words[i - 1][0]}_${word}`)?.harmless === null);
    if (isCredential) return BETWEEN.test(before.slice(words[i].index + word.length).replace(/^["'`]/, ""));
  }
  return false;
}

// "X", 'X', `X` or X up to the next space, without the sentence's punctuation.
function readValue(after: string): { value: string; isQuoted: boolean; isLast: boolean } {
  const quoted = /^\\?(["'`])([^"'`\n\\]+)\\?\1/.exec(after);
  if (quoted) return { value: quoted[2], isQuoted: true, isLast: true };
  const word = /^[^\s"'`\\<]*/.exec(after)![0];
  const value = word.replace(/[.,;:)\]]+$/, "").replace(/^[*_]+|[*_]+$/g, ""); // **emphasis**
  const next = after.slice(word.length);
  return { value, isQuoted: false, isLast: value !== word || /^\s*(?:$|["'`\\(<]|\*\/|-->)/.test(next) };
}

const isCredentialText = (value: string) => isCredentialLiteral(value, SHELL);

function isStatedCredential(after: string, mustLookRandom: boolean): boolean {
  const { value, isQuoted, isLast } = readValue(after);
  if (value === "" || !isCredentialText(value)) return false;
  if (looksLikeCredential(value)) return true;
  if (mustLookRandom) return false;
  return isQuoted ? !isOrdinary(value) && !ORDINARY_WORD.test(value) && !/\s/.test(value) : isLast && endsStatement(value);
}

// "admin / hunter2!" after creds, login, and the like
const ACCOUNT_PAIR =
  /\b(?:creds?|credentials?|log[ -]?in|logins?|sign in|account|user\/pass(?:word)?)\b[^\n/]{0,40}?[ \t:("'`][\w.@-]+[ \t]*\/[ \t]*(?=[^\s/])/gi;
// "use hunter2! as the password", "hunter2! is the admin password"
const REVERSED = /["'`]?([^\s"'`]{4,200})["'`]?[ \t]+(?:as|is)[ \t]+(?:the|your|our|a)[ \t]+((?:[\w-]+[ \t]+){0,3}[\w-]+)/gi;
// Free text: a comment, or the value of a descriptive key.
const FREE_TEXT = /(?:^|\s)(?:#|\/\/|\/\*|(?:\*|--)(?=[ \t]))[ \t]*(?=\S)|(?:description|note|comment|message|title|summary|help)\\?["']?[ \t]*[:=][ \t]*/i;
// password hunter2!, hardcoded credential "hunter2!"
const ADJACENT = /([A-Za-z_][\w-]*)[ \t]+(?=["'`]?[^\s"'`=:|-])/g;

export function containsStatedCredential(text: string, isFreeText: boolean): boolean {
  return text.split("\n").some((line) => {
    for (const match of line.matchAll(STATEMENT)) {
      const end = match.index + match[0].length;
      // Dashes and arrows separate all kinds of things, and "the token's" is
      // mostly followed by a property of it.
      const isWord = /^[a-z)]/i.test(match[0]);
      const before = line.slice(Math.max(0, match.index - 150), match.index + (match[0][0] === ")" ? 1 : 0));
      if (endsWithCredentialName(before) && isStatedCredential(line.slice(end, end + 300), !isWord)) return true;
    }
    for (const match of line.matchAll(ACCOUNT_PAIR)) {
      if (isStatedCredential(line.slice(match.index + match[0].length), true)) return true;
    }
    for (const [, value, name] of line.matchAll(REVERSED)) {
      if (looksLikeCredential(value.replace(/[.,;:)]+$/, "")) && isCredentialText(value) && endsWithCredentialName(name)) return true;
    }

    const free = isFreeText ? 0 : line.search(FREE_TEXT);
    if (free === -1) return false;
    const prose = line.slice(free);
    // "Default password: hunter2!". A key on its own is judged as an assignment.
    for (const match of prose.matchAll(/(?<=[ \t][\w-]+):[ \t]+/g)) {
      const before = prose.slice(Math.max(0, match.index - 60), match.index);
      if (endsWithCredentialName(before) && isStatedCredential(prose.slice(match.index + match[0].length), true)) return true;
    }
    return [...prose.matchAll(ADJACENT)].some((match) => {
      const after = prose.slice(match.index + match[0].length);
      const previous = /[A-Za-z]+[ \t]+$/.exec(prose.slice(Math.max(0, match.index - 30), match.index))?.[0].trim();
      const isNamed = [match[1], /^keys?$/i.test(match[1]) ? `${previous}_${match[1]}` : ""].some((name) => describeKey(name)?.harmless === null);
      return isNamed && isStatedCredential(after, !/^["'`]/.test(after));
    });
  });
}
