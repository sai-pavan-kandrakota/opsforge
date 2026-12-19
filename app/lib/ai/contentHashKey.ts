// Cheap, non-cryptographic hash (djb2) used only to build a React key
// that changes whenever the underlying analyzer input text changes. Used
// by any analyzer whose findings are derived from one flat input string
// (Dockerfile, Terraform, ...) so that a finding card whose AI
// explanation was generated against OLDER input is forced to remount -
// and so reset its own local explain state - rather than silently
// surviving into a render for a finding computed from different input.
// Not a security or correctness primitive; collisions are acceptable and
// expected to be astronomically rare for this purpose, not adversarial.
export function hashContentForKey(text: string): string {
  let hash = 5381;
  for (let i = 0; i < text.length; i += 1) {
    hash = (hash * 33) ^ text.charCodeAt(i);
  }
  return (hash >>> 0).toString(36);
}
