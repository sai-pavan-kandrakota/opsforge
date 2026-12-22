// Places where a credential-like name has a value that is known not to be one.
// Each is blanked before the scan, but only if the value also looks the way it
// has to there, so that a credential in its place is still found.
import { isHarmlessMetadata } from "@/app/lib/ai/credentialMetadata";

// A value sealed for a cluster: base64 of a 2-byte key length (256 or 512), the
// encrypted session key, and the ciphertext.
const SEALED_VALUE = /^([ \t]+[^\s:#][^:\n]*:[ \t]+)(["']?)A[gQ][A-D][A-Za-z0-9+/]{37,}={0,2}\2[ \t]*$/gm;

function blankSealedValues(text: string): string {
  if (!/^kind:[ \t]*["']?SealedSecret\b/m.test(text)) return text;
  return text.replace(/^([ \t]*)encryptedData:[ \t]*\n(?:\1[ \t]+[^\n]*(?:\n|$))+/gm, (block) =>
    block.replace(SEALED_VALUE, "$1null")
  );
}

// nginx.ingress.kubernetes.io/auth-secret: the name of a Secret
const SECRET_ANNOTATION =
  /(ingress\.kubernetes\.io\/(?:auth|auth-tls|proxy-ssl)-secret["']?[ \t]*:[ \t]*)(["']?)([^\s"']+)\2(?=[ \t]*(?:[\r\n#,}]|$))/g;

// aws_cognito_user_pool_client: token_validity_units { access_token = "minutes" }
const VALIDITY_UNITS = /\btoken_validity_units\s*(?:=\s*)?\{[^{}]*\}/g;

export function blankSafeValues(text: string, format: string): string {
  if (format === "kubernetes") {
    return blankSealedValues(text).replace(SECRET_ANNOTATION, (match, key: string, _quote, value: string) =>
      isHarmlessMetadata(value, "name") ? `${key}null` : match
    );
  }
  if (format === "terraform") {
    // Keeps every index, because the analyzer reports positions in this text.
    return text.replace(VALIDITY_UNITS, (block) =>
      block.replace(/"(?:seconds|minutes|hours|days)"/g, (unit) => "null".padEnd(unit.length))
    );
  }
  return text;
}
