// Decides, from a key's name alone, whether its value should be a credential.
//
// The name is split into words (DB_PASSWORD_PROD, dbPasswordProd and
// db-password-prod all become "db password prod"), so a credential word counts
// anywhere in it. What FOLLOWS the credential word can turn the name into
// metadata about a credential instead: PASSWORD_FILE, TOKEN_TTL, secretName.
// Its value is then only accepted if it looks like that metadata, see
// credentialMetadata.ts. An unknown trailing word changes nothing - an
// ambiguous name counts as a credential.
import { isHarmlessMetadata, MetadataKind } from "@/app/lib/ai/credentialMetadata";

const CREDENTIAL_WORD =
  /password(?!less)s?|passwd|passwrd|pswd|passphrases?|passcodes?|secret(?!ar[yi]|s?manager|less)s?|token(?!iz|ise|less|s?review)s?|credentials?/gi;
const IS_CREDENTIAL_WORD = new RegExp(`^(?:${CREDENTIAL_WORD.source})$`, "i");

// Written together ("apikey"), so there is no boundary to split on.
const JOINED_KEY =
  /(secret|api|access|private|encryption|signing|auth|account|master|shared|ssh)(keys?)(?!space|board|note|store|word|ring|chain)/gi;

const list = (words: string) => new Set(words.split(/\s+/));

// "key" is far too common a word on its own (cache_key, topologyKey), so it
// only counts after one of these.
const KEY_QUALIFIERS = list(
  `secret api access private encryption encrypt decryption signing sign auth account master shared ssh
   app application deploy deployment session service license jwt hmac aes rsa gpg pgp pem tls ssl client
   webhook admin root storage subscription integration stripe github gitlab aws azure gcp google openai
   anthropic sendgrid mailgun twilio datadog newrelic sentry slack algolia pagerduty cloudflare jira okta maps
   digitalocean heroku firebase paypal square shopify huggingface npm pypi`
);

// Trailing words that only say which one it is.
const QUALIFIERS = list(
  `prod production prd stage staging stg dev development test testing qa uat live sandbox local
   old new current previous prev next primary secondary backup legacy tmp temp default main`
);

// Trailing words that make it metadata about a credential, not the credential.
// "hash" and "digest" are not among them: a password hash can be cracked.
const METADATA_WORDS: [MetadataKind, string][] = [
  ["location", `file files filename path paths dir directory uri url urls endpoint host hostname location`],
  ["amount",
   `port ttl expiry expires expire expiration lifetime duration timeout validity age days hours minutes
    seconds interval rotation schedule length size count limit limits quota min max minimum maximum version
    versions revision strength complexity history attempts reuse prevention enabled disabled required optional
    dummy`], // Rails' SECRET_KEY_BASE_DUMMY=1
  ["text", `hint prompt label labels description message error title`],
  ["digest", `checksum fingerprint`],
  ["pattern", `pattern regex validation`],
  ["list", `scope scopes audience audiences usage policy policies rule rules`],
  ["name",
   `mount name names prefix suffix namespace ref refs reference references selector from id ids arn arns bucket
    region type types kind format encoding algorithm alg mode method validator reset issuer header field param
    parameter variable var authentication encryption provider store stores template class annotations engine`],
];
const METADATA = new Map(
  METADATA_WORDS.flatMap(([kind, words]) => [...list(words)].map((word) => [word, kind] as const))
);

// Same, but as names of software. Not used for the entries of a credential
// map, where they could be account names ("passwords: { operator: ... }").
const COMPONENTS = list(
  `manager operator controller injector rotator refresher generator exporter reloader reload sync syncer`
);

// These hold a credential often enough that the value has to look like a name,
// not often enough to block every value. The same goes for an unknown *_KEY.
const AMBIGUOUS = list("hmac cookie cookies license licence pin");
const ORDINARY_KEYS = list("public cache restore topology sort hash range partition object s3 state");

// Words that end in "pass" without being about a password.
const NOT_A_PASSWORD = /^(?:by|com|encom|tres|over|under|sur|kee)pass$/;

const FILE_NAME = /\.(?:ya?ml|json|properties|conf|cfg|ini|toml|env|sh|txt|tpl|tf|tfvars|pem|crt)$/i;

// The plural "s" of a match can really be the start of the next word: secretStore.
const separate = (word: string) =>
  /[a-z]S$/.test(word) ? `_${word.slice(0, -1).toLowerCase()}_S` : `_${word.toLowerCase()}_`;

function splitWords(key: string): string[] {
  return key
    .replace(JOINED_KEY, (_match, qualifier: string, word: string) => `_${qualifier}${separate(word)}`)
    .replace(CREDENTIAL_WORD, separate)
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z])([A-Z][a-z])/g, "$1_$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

function dropQualifiers(words: string[]): string[] {
  let end = words.length;
  while (end > 0 && (/^v?\d+$/.test(words[end - 1]) || QUALIFIERS.has(words[end - 1]))) end -= 1;
  return words.slice(0, end).map((word) => word.replace(/\d+$/, "") || word);
}

// The credential word a name is about. `kind` is set if the name does not
// promise a credential, and says what its value should look like instead.
type Classification = { word: string; kind: MetadataKind | null };

function classify(key: string): Classification | null {
  if (key === "PWD" || key === "OLDPWD") return null;
  if (key === "_auth") return { word: "auth", kind: null }; // .npmrc
  if (FILE_NAME.test(key)) {
    const named = classify(key.replace(FILE_NAME, ""));
    return named?.kind === null ? { word: named.word, kind: "file" } : null; // password.txt: ...
  }

  const words = splitWords(key);
  for (let i = words.length - 1; i >= 0; i -= 1) {
    const isKey = /^keys?$/.test(words[i]) && KEY_QUALIFIERS.has(words[i - 1]);
    if (!isKey && !IS_CREDENTIAL_WORD.test(words[i])) continue;

    const word = words[i];
    const before = words.slice(0, i);
    const after = words.slice(i + 1);
    if (after[0] === "stdin") return null; // --password-stdin
    if (isKey && words[i - 1] === "access" && after[0] === "id") after.shift(); // half of the pair

    if (before.includes("existing")) return { word, kind: "name" }; // existingSecret
    if (/^secrets?$/.test(word)) {
      if (before.includes("checksum")) return { word, kind: "digest" }; // checksum/secret
      // imagePullSecrets, agent-inject-secret-*
      if (before.some((part) => part === "pull" || part === "inject")) return { word, kind: "name" };
    }
    if (word === "tokens" && before.some((part) => /^(?:max|min|num|total|http)$/.test(part))) {
      return { word, kind: "amount" }; // max_tokens, and http_tokens (the EC2 metadata setting)
    }

    // GOOGLE_APPLICATION_CREDENTIALS is the path of a file.
    if (word === "credentials" && words[i - 1] === "application") return { word, kind: "location" };

    const last = dropQualifiers(after).at(-1) ?? "";
    const kind = METADATA.get(last) ?? (COMPONENTS.has(last) ? "name" : null);
    if (kind === "digest" && /^pass/.test(word)) return { word, kind: null };
    return { word, kind: kind === "name" && words.includes("kms") ? "kms" : kind };
  }

  return classifyLastWord(key, dropQualifiers(words));
}

// Words that only count at the end of a name, because they mean something else
// elsewhere (pass_rate), and those that do not always name a credential.
function classifyLastWord(key: string, words: string[]): Classification | null {
  const word = words.at(-1) ?? "";
  const previous = words.at(-2) ?? "";

  if (/(?:pass|pwd|pw)$/.test(word) && !NOT_A_PASSWORD.test(word)) {
    return { word, kind: previous === "proxy" ? "location" : null }; // nginx' proxy_pass
  }
  if (/^(?:pat|psw|cred)$|(?:creds|credz)$/.test(word)) return { word, kind: null };
  if (word === "auth" && /^(?:npm|redis|basic|docker|registry|proxy)$/.test(previous)) {
    return { word, kind: null };
  }
  if (/^(?:auth|authorization|bearer|jwts?)$/.test(word)) return { word, kind: "scheme" };
  if (word === "header" && /^auth(?:orization)?$/.test(previous)) return { word, kind: "header" };
  if (word === "webhook") return { word, kind: "location" };
  if (word === "dsn" || /connection_?string$/.test(words.join("_"))) return { word, kind: "connection" };

  const isKey = word === "key" && (previous !== "" || key === "KEY") && !ORDINARY_KEYS.has(previous);
  const isAccount = word === "account" && /^(?:svc|service)$/.test(previous);
  if (isKey || isAccount || AMBIGUOUS.has(word)) {
    return { word, kind: words.includes("kms") ? "kms" : "name" };
  }
  return null;
}

// What a value has to look like to be accepted although it is a literal, or
// null if every literal is a credential.
export type Harmless = ((value: string) => boolean) | null;

const harmless = (kind: MetadataKind | null): Harmless =>
  kind && ((value) => isHarmlessMetadata(value, kind));

export type KeyDescription = { map: CredentialMap | null; harmless: Harmless };

// null if the name has nothing to do with credentials.
export function describeKey(key: string): KeyDescription | null {
  const found = classify(key);
  return found && { map: found.kind === null ? mapKind(found.word) : null, harmless: harmless(found.kind) };
}

// Whether any literal under this key counts as a credential.
export function isCredentialKey(key: string): boolean {
  return describeKey(key)?.harmless === null;
}

// --- Maps under a credential key ------------------------------------------

// passwords: { admin: ... } holds a credential per entry, whatever the entry
// is called. credentials: { username: ..., password: ... } and
// secret: { name: ..., key: ... } ("mixed") also hold the account's details.
export type CredentialMap = "strict" | "mixed";

const mapKind = (word: string): CredentialMap =>
  /^(?:credentials?|creds?|secrets?|auth)$/.test(word) ? "mixed" : "strict";

const SAFE_ENTRIES = list("key in scheme property items metadata external create immutable");
const ACCOUNT_DETAILS = list("user username login email account registry");

// An entry that describes the credential or points at it, with what its value
// has to look like. Null for an entry that is a credential itself.
export function describeEntry(key: string, map: CredentialMap): Harmless {
  if (isCredentialKey(key)) return null;
  const last = dropQualifiers(splitWords(key)).at(-1) ?? "";
  const isDetail = SAFE_ENTRIES.has(last) || (map === "mixed" && ACCOUNT_DETAILS.has(last));
  return harmless(METADATA.get(last) ?? (isDetail ? "name" : null));
}
