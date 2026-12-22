// Judges the values of keys that are ABOUT a credential rather than holding
// one: PASSWORD_FILE, TOKEN_TTL, secret_name. Such a name is not proof that the
// value is harmless (PASSWORD_FILE=hunter2hunter2), so the value has to look
// like what the name promises. Anything else counts as a credential.

// --- Random-looking text --------------------------------------------------

// v1beta1, i18n-style words with digits inside that are not random.
const KNOWN_MIXED_WORD = /^(?:v?\d+(?:alpha|beta|rc)\d+|oauth2\w{0,6}|pkcs\d+\w{0,3}|aes\d+[a-z]{3}|rs\d+k1|x86)$/i;

function isRandomSegment(segment: string): boolean {
  if (segment.length <= 4 || KNOWN_MIXED_WORD.test(segment)) return false;
  if (/^\d+$/.test(segment)) return segment.length > 12; // longer than an account id

  const switches = segment.match(/[A-Za-z](?=\d)|\d(?=[A-Za-z])/g)?.length ?? 0;
  if (switches >= 2) return true; // hunter2hunter2
  if (/[a-z]/.test(segment) && /[A-Z]/.test(segment)) {
    if (/\d{3}/.test(segment)) return true; // Password123
    const humps = segment.match(/[a-z](?=[A-Z])/g)?.length ?? 0;
    return humps * 3 > segment.length; // hTgkWqLz, not GitHubActionsRole
  }
  return /[A-Za-z]{20}/.test(segment); // correcthorsebatterystaple
}

export function hasRandomSegment(value: string): boolean {
  const segments = value.split(/[^A-Za-z0-9]+/).filter(Boolean);
  // Generated names end in a short random part: api-7f9c4, prod/db-a1B2c3
  if (segments.length >= 3 && segments[segments.length - 1].length <= 6) segments.pop();
  return segments.some(isRandomSegment);
}

// --- Kinds of metadata ----------------------------------------------------

const MAX_LENGTH = 300;
const UUID = /[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/gi;

// A single word with a number behind it is as likely a password ("hunter2").
const WORD_AND_NUMBER = /^(?!(?:argon|oauth|pbkdf|curve|python)\d)[A-Za-z]{5,}\d+$/i;
const isName = (value: string) =>
  /^[\w./:@*,+#~-]+$/.test(value) && !WORD_AND_NUMBER.test(value) && !hasRandomSegment(value);

// A path, host, or URL: more than a single word.
const isLocation = (value: string) =>
  /^[\w./:*,+#~\\?&=%[\]-]+$/.test(value) && /[./:\\~]|^(?:localhost|tokens?|secrets?|passwords?|credentials|key|kv)$/.test(value) && !hasRandomSegment(value);

const UNIT = "(?:ms|s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?|d|days?|w|weeks?|months?|y|years?|[kmg]i?b?)";
const QUANTITY = new RegExp(`^(?:[<>=~^!]+|[<>=~^!]*(?:\\d{1,12}${UNIT})*\\d{1,12}(?:\\.\\d{1,6})?[_-]?${UNIT}?|${UNIT})$`, "i");
const AMOUNTS: RegExp[] = [
  /^[~^>=< ]*v?\d{1,4}(?:\.\d{1,6}){1,3}(?:-[a-z]{1,8}\.?\d{0,3})?$/i, // 1.2.3-rc.1
  /^\d{4}-\d{2}-\d{2}(?:[T ][\d:.]+(?:Z|[+-]\d{2}:?\d{2})?)?$/, // a date
  /^P(?:\d+[YMWD])*(?:T(?:\d+[HMS])+)?$/, // ISO 8601 duration
  /^(?:rate|cron)\([\w ,*?/#-]{1,60}\)$|^@(?:hourly|daily|weekly|monthly|yearly)$|^[\d*/,-]{1,12}(?: [\d*/,?L#-]{1,12}){4,5}$/, // schedule
  /^(?:required|optional|enabled?|disabled?|never|always|auto|automatic|default|latest|unlimited|infinite|strong|high|medium|low|hourly|daily|weekly|monthly|yearly|aws(?:current|previous|pending))$/i,
];
const isAmount = (value: string) =>
  AMOUNTS.some((pattern) => pattern.test(value)) ||
  (/\d/.test(value) && value.split(/[ ,]+/).every((part) => QUANTITY.test(part))); // 3600, 1h30m, ">= 12"

// A sentence, e.g. a description or a prompt.
const isText = (value: string) =>
  isName(value) || (value.trim().split(/\s+/).length >= 3 && !hasRandomSegment(value));

const AUTH_SCHEMES =
  /^(?:none|basic|bearer|digest|token|api-?key|jwt|jwks?|oauth2?|oidc|openid|saml2?|ldaps?|iam|aws|gcp|gcloud|azure|google|github|gitlab|kubernetes|k8s|approle|kerberos|negotiate|ntlm|mtls|tls|cert(?:ificate)?|password|anonymous|native|local|plain|login|internal|external|scram-sha-(?:1|256|512)|md5|trust|peer)$/i;

const KINDS = {
  name: isName,
  location: (value: string) => isLocation(value) || isAmount(value),
  amount: isAmount,
  text: isText,
  // Names and values of scopes, audiences, and the like, possibly several.
  list: (value: string) => value.split(/[\s,;]+/).filter(Boolean).every((item) => isName(item)),
  digest: (value: string) => /^(?:(?:sha\d+|md5)[:=-])?(?:[0-9a-f]{2}:?){16,64}$/i.test(value) || isName(value),
  pattern: (value: string) => isName(value) || /^\^.*[[(\\.].*|.*[\])+*}]\$$/.test(value),
  // Cloud KMS keys are identified by a UUID, which is not secret.
  kms: (value: string) => isName(value.replace(UUID, "id")),
  // Which way to authenticate, as opposed to the credential used for it.
  scheme: (value: string) => AUTH_SCHEMES.test(value) || isAmount(value) || (/[/.]/.test(value) && isLocation(value)),
  header: (value: string) => AUTH_SCHEMES.test(value) || (/^[A-Za-z][A-Za-z-]*$/.test(value) && /-|^authorization$/i.test(value)),
  // host=... user=..., with any password in it under its own key.
  connection: (value: string) => /[=:/]/.test(value) && !hasRandomSegment(value),
  // The content of a file. Beyond one line it is scanned as such.
  file: (value: string) => /\n|[=:{<[]/.test(value.trim()),
} satisfies Record<string, (value: string) => boolean>;

export type MetadataKind = keyof typeof KINDS;

export function isHarmlessMetadata(value: string, kind: MetadataKind): boolean {
  const trimmed = value.trim().replace(/^["']|["']$/g, "").trim();
  return kind === "file" ? KINDS.file(value) : trimmed.length <= MAX_LENGTH && KINDS[kind](trimmed);
}
