// Analyzer-agnostic pieces of the "Explain with AI" feature. Anything here
// is shared verbatim across every analyzer that adds this feature; nothing
// here should ever reference Kubernetes, Dockerfile, or any other specific
// analyzer by name.

// The deterministic analyzers each use their own severity casing
// ("pass" | "warning" | "critical" for Kubernetes, "PASS" | "WARNING" |
// "CRITICAL" for Dockerfile/Terraform/GitHub Actions). This canonical form
// is used ONLY on the wire between the browser and the AI route - it never
// touches, and never feeds back into, a deterministic analyzer's own
// output or displayed severity.
export type CanonicalSeverity = "pass" | "warning" | "critical";

export function toCanonicalSeverity(severity: string): CanonicalSeverity | null {
  const normalized = severity.trim().toLowerCase();
  if (normalized === "pass" || normalized === "warning" || normalized === "critical") {
    return normalized;
  }
  return null;
}

export type ExplainFindingCore = {
  title: string;
  severity: CanonicalSeverity;
  description: string;
  recommendation?: string;
};

export type FindingCoreLimits = {
  title: number;
  description: number;
  recommendation: number;
};

export function isNonEmptyString(value: unknown, max: number): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= max;
}

export function isOptionalString(value: unknown, max: number): value is string | undefined {
  return value === undefined || (typeof value === "string" && value.length <= max);
}

// Validates the common finding shape every analyzer's request carries, by
// this point severity must already be in canonical lowercase form - that
// normalization happens client-side, before the request is ever built.
export function validateFindingCore(
  value: unknown,
  limits: FindingCoreLimits
): value is ExplainFindingCore {
  if (!value || typeof value !== "object") return false;
  const f = value as Record<string, unknown>;

  if (!isNonEmptyString(f.title, limits.title)) return false;
  if (f.severity !== "pass" && f.severity !== "warning" && f.severity !== "critical") return false;
  if (!isNonEmptyString(f.description, limits.description)) return false;
  if (!isOptionalString(f.recommendation, limits.recommendation)) return false;

  return true;
}

export type ExplainFindingResult = {
  explanation: string;
  whyItMatters: string;
  potentialImpact: string;
  remediation: string;
  correctedYaml: string | null;
  risks: string;
  assumptions: string[];
};

export function isValidExplainFindingResult(value: unknown): value is ExplainFindingResult {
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

// Rebuilds the result using only the known fields, so an extra, unexpected
// key in the model's raw output (e.g. a smuggled "severity") can never
// reach the client - isValidExplainFindingResult checks the required
// fields are present and typed correctly, it does not remove anything
// extra, so this step is still required even after validation passes.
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

// Whether a model-suggested snippet (YAML, a Dockerfile fragment, etc.)
// passes its format's own lightweight syntax check. "correctedYamlStatus"
// is kept as the field name on ExplainFindingResponse below for every
// analyzer, YAML or not, so the shared AiExplainPanel component and every
// route handler can use one field name regardless of snippet format - the
// name is a carried-over misnomer for non-YAML analyzers, not a new one.
export type CorrectedSnippetStatus = "none" | "valid" | "invalid";
export type CorrectedYamlStatus = CorrectedSnippetStatus;

export type ExplainFindingResponse = {
  result: ExplainFindingResult;
  disclaimer: string;
  correctedYamlStatus: CorrectedSnippetStatus;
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
