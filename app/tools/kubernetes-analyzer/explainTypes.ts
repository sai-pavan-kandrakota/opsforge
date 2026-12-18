// Shared request/response contract for the "Explain with AI" feature on the
// Kubernetes Analyzer. Used by both the client component and the route
// handler so the two sides cannot drift apart.

export type ExplainSeverity = "pass" | "warning" | "critical";

export type ExplainFindingRequest = {
  resourceKind: string;
  resourceName: string;
  resourceNamespace: string;
  finding: {
    title: string;
    severity: ExplainSeverity;
    description: string;
    recommendation?: string;
  };
  resourceYaml: string;
};

export type ExplainFindingResult = {
  explanation: string;
  whyItMatters: string;
  potentialImpact: string;
  remediation: string;
  correctedYaml: string | null;
  risks: string;
  assumptions: string[];
};

// Whether correctedYaml parses as a YAML mapping. Computed independently by
// the route handler via the existing js-yaml dependency - the model never
// sets this itself, so it cannot claim its own output is valid. This is a
// syntax check only: it says nothing about whether the snippet is correct,
// complete, or safe to apply to a real cluster.
export type CorrectedYamlStatus = "none" | "valid" | "invalid";

export type ExplainFindingResponse = {
  result: ExplainFindingResult;
  disclaimer: string;
  correctedYamlStatus: CorrectedYamlStatus;
};

export type ExplainErrorKind =
  | "invalid_request"
  | "rate_limited"
  | "unavailable"
  | "provider_error"
  | "invalid_model_output";

export type ExplainErrorResponse = {
  error: ExplainErrorKind;
  message: string;
};

// Input size limits, enforced before anything is sent to a model.
export const LIMITS = {
  title: 300,
  description: 2000,
  recommendation: 1000,
  resourceKind: 100,
  resourceName: 200,
  resourceNamespace: 200,
  resourceYaml: 6000,
} as const;

function isNonEmptyString(value: unknown, max: number): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= max;
}

function isOptionalString(value: unknown, max: number): value is string | undefined {
  return value === undefined || (typeof value === "string" && value.length <= max);
}

export function validateExplainFindingRequest(
  value: unknown
): value is ExplainFindingRequest {
  if (!value || typeof value !== "object") return false;
  const body = value as Record<string, unknown>;

  if (!isNonEmptyString(body.resourceKind, LIMITS.resourceKind)) return false;
  if (!isNonEmptyString(body.resourceName, LIMITS.resourceName)) return false;
  if (!isNonEmptyString(body.resourceNamespace, LIMITS.resourceNamespace)) return false;
  if (!isNonEmptyString(body.resourceYaml, LIMITS.resourceYaml)) return false;

  const finding = body.finding;
  if (!finding || typeof finding !== "object") return false;
  const f = finding as Record<string, unknown>;

  if (!isNonEmptyString(f.title, LIMITS.title)) return false;
  if (f.severity !== "pass" && f.severity !== "warning" && f.severity !== "critical") return false;
  if (!isNonEmptyString(f.description, LIMITS.description)) return false;
  if (!isOptionalString(f.recommendation, LIMITS.recommendation)) return false;

  return true;
}

export function isValidExplainFindingResult(
  value: unknown
): value is ExplainFindingResult {
  if (!value || typeof value !== "object") return false;
  const r = value as Record<string, unknown>;

  if (typeof r.explanation !== "string" || r.explanation.length === 0) return false;
  if (typeof r.whyItMatters !== "string" || r.whyItMatters.length === 0) return false;
  if (typeof r.potentialImpact !== "string" || r.potentialImpact.length === 0) return false;
  if (typeof r.remediation !== "string" || r.remediation.length === 0) return false;
  if (r.correctedYaml !== null && typeof r.correctedYaml !== "string") return false;
  if (typeof r.risks !== "string" || r.risks.length === 0) return false;
  if (!Array.isArray(r.assumptions) || !r.assumptions.every((a) => typeof a === "string")) {
    return false;
  }

  return true;
}

// Rebuilds the result using only the known fields. Called after
// isValidExplainFindingResult passes, so that an extra, unexpected key in
// the model's raw output (e.g. a "severity" field it was never asked for)
// can never reach the client, even though it would not fail validation on
// its own - validation checks the required fields are present and typed
// correctly, it does not remove anything extra.
export function pickExplainFindingResult(value: ExplainFindingResult): ExplainFindingResult {
  return {
    explanation: value.explanation,
    whyItMatters: value.whyItMatters,
    potentialImpact: value.potentialImpact,
    remediation: value.remediation,
    correctedYaml: value.correctedYaml,
    risks: value.risks,
    assumptions: [...value.assumptions],
  };
}
