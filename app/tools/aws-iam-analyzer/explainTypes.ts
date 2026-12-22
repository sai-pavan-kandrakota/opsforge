// Request contract for "Explain with AI" on the AWS IAM Policy Analyzer.
//
// Unlike the other analyzers' routes, the client does not send the finding
// itself: it sends the policy it analyzed and the finding's stable ID, and
// the route re-runs the deterministic analyzer to obtain the finding. So a
// caller cannot change a finding's title, severity or wording, and cannot
// ask for an explanation of a finding the analyzer did not produce.
export type IamPolicyTypeChoice = "auto" | "identity" | "resource" | "trust";

export type ExplainIamFindingRequest = {
  policyText: string;
  findingId: string;
  policyType: IamPolicyTypeChoice;
};

export const LIMITS = {
  policyText: 20_480,
  findingId: 200,
} as const;

// Findings that describe a document the analyzer could not read: there is no
// statement to explain, so neither the UI nor the route offers one.
const NOT_EXPLAINABLE_RULES: readonly string[] = [
  "IAM-STRUCT-001",
  "IAM-STRUCT-002",
  "IAM-STRUCT-003",
  "IAM-STRUCT-004",
  "IAM-STRUCT-099",
];

export function isExplainableFinding(finding: { ruleId: string; severity: string }): boolean {
  return finding.severity !== "PASS" && !NOT_EXPLAINABLE_RULES.includes(finding.ruleId);
}

const POLICY_TYPES: readonly string[] = ["auto", "identity", "resource", "trust"];

const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f]/;

export function validateExplainIamFindingRequest(value: unknown): value is ExplainIamFindingRequest {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const body = value as Record<string, unknown>;

  if (typeof body.policyText !== "string") return false;
  if (body.policyText.trim().length === 0 || body.policyText.length > LIMITS.policyText) return false;

  if (typeof body.findingId !== "string") return false;
  if (body.findingId.length === 0 || body.findingId.length > LIMITS.findingId) return false;
  if (CONTROL_CHARACTERS.test(body.findingId)) return false;

  if (typeof body.policyType !== "string" || !POLICY_TYPES.includes(body.policyType)) return false;

  return true;
}
