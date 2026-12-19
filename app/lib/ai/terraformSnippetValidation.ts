import { CorrectedSnippetStatus } from "@/app/lib/ai/explainShared";
import { isBalanced, sanitizeHcl } from "@/app/lib/ai/hclLexer";

// Lightweight shape check only - NOT an HCL parser, NOT a Terraform
// validator, and NOT a security review. It cannot tell you a resource
// argument is spelled wrong, that a reference points at something that
// doesn't exist, or that a provider schema is violated - only `terraform
// validate` (or a real HCL grammar) can do that, and neither is used
// here (see the Phase 2B blueprint for why: no Terraform CLI exists on
// this deployment, and every current npm HCL parser candidate is either
// unmaintained or unverified against this project's bundler). This
// checks four things only: every string/comment/heredoc is properly
// terminated, every brace/bracket/paren is balanced outside of those, at
// least one recognized top-level Terraform block header is present with
// a plausible number of string labels for its keyword, and the one
// unambiguous malformed-assignment shape. A snippet that passes can
// still be a bad idea - a security group open to the entire internet is
// syntactically perfect and will classify as "valid" here. That
// judgment is for the human reviewing it, never for this check.

// How many quoted string labels each top-level block keyword takes in
// real Terraform. Listed as a set of ALLOWED counts rather than one
// fixed number for "check", since this heuristic is less confident
// about a block type introduced relatively recently (Terraform 1.5+)
// and would rather under-enforce there than wrongly reject it.
const ALLOWED_LABEL_COUNTS: Record<string, number[]> = {
  resource: [2],
  data: [2],
  variable: [1],
  output: [1],
  module: [1],
  provider: [1],
  terraform: [0],
  locals: [0],
  moved: [0],
  import: [0],
  check: [0, 1],
};

// A value expression never legitimately starts with a bare "=" in HCL -
// so "name = = value" (and never a genuine "==" comparison, which always
// has a real left-hand expression before it, not another "=" right after
// the first one) is unambiguously a malformed assignment, safe to flag
// without risking a false positive on valid code such as
// `condition = var.a == var.b`.
const MALFORMED_ASSIGNMENT = /^[ \t]*[A-Za-z_][A-Za-z0-9_-]*[ \t]*=[ \t]*=(?!=)/m;

const BLOCK_HEADER = /\b([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:"[^"\n]*"\s*)*\{/g;
const QUOTED_LABEL = /"[^"\n]*"/g;

function countLabels(headerText: string): number {
  const matches = headerText.match(QUOTED_LABEL);
  return matches ? matches.length : 0;
}

// Walks every `keyword ... {` header found in the sanitized text (so a
// block-shaped phrase inside a string/comment/heredoc is never
// considered), and for each one recognized as a top-level Terraform
// keyword, counts the real quoted labels from the ORIGINAL text at that
// same character range - sanitizeHcl preserves length and position, so
// indices line up exactly, but the labels themselves only exist in the
// original text (sanitizeHcl blanks quote characters along with
// everything else inside them).
//
// Requires BOTH: at least one recognized top-level block exists, AND
// every recognized top-level block's header has an allowed label count -
// not just the first one found. A snippet with one well-formed block
// alongside one malformed one (e.g. a correct `resource "x" "y" {}` next
// to a label-less `resource {}`) must not be waved through just because
// something else in it happened to be valid.
function hasOnlyValidTopLevelBlockHeaders(sanitized: string, original: string): boolean {
  BLOCK_HEADER.lastIndex = 0;
  let match: RegExpExecArray | null;
  let sawRecognizedBlock = false;

  while ((match = BLOCK_HEADER.exec(sanitized)) !== null) {
    const keyword = match[1];
    const allowedCounts = ALLOWED_LABEL_COUNTS[keyword];
    if (!allowedCounts) continue; // not a top-level keyword - e.g. a nested "ingress" block

    sawRecognizedBlock = true;

    const headerStart = match.index;
    const headerEnd = match.index + match[0].length;
    const labelCount = countLabels(original.slice(headerStart, headerEnd));

    if (!allowedCounts.includes(labelCount)) {
      return false; // a malformed recognized header invalidates the whole snippet
    }
  }

  return sawRecognizedBlock;
}

export function classifyCorrectedTerraformSnippet(
  snippet: string | null
): CorrectedSnippetStatus {
  if (!snippet || snippet.trim().length === 0) {
    return "none";
  }

  const { sanitized, ok } = sanitizeHcl(snippet);
  if (!ok) return "invalid";
  if (!isBalanced(sanitized)) return "invalid";
  if (MALFORMED_ASSIGNMENT.test(sanitized)) return "invalid";
  if (!hasOnlyValidTopLevelBlockHeaders(sanitized, snippet)) return "invalid";

  return "valid";
}
