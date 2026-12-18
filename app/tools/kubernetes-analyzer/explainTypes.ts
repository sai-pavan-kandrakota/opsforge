// Request/response contract for the "Explain with AI" feature on the
// Kubernetes Analyzer. The request shape here is Kubernetes-specific (a
// resource kind/name/namespace plus its own YAML); everything analyzer-
// agnostic (the result shape, error shape, validators) now lives in
// app/lib/ai/explainShared.ts and is re-exported below so every existing
// import of this file keeps working unchanged.
import {
  CanonicalSeverity,
  ExplainErrorKind,
  ExplainErrorResponse,
  ExplainFindingResponse,
  ExplainFindingResult,
  CorrectedSnippetStatus,
  CorrectedYamlStatus,
  isValidExplainFindingResult,
  pickExplainFindingResult,
  validateFindingCore,
} from "@/app/lib/ai/explainShared";

export type {
  ExplainErrorKind,
  ExplainErrorResponse,
  ExplainFindingResponse,
  ExplainFindingResult,
  CorrectedSnippetStatus,
  CorrectedYamlStatus,
};
export { isValidExplainFindingResult, pickExplainFindingResult };

export type ExplainSeverity = CanonicalSeverity;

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

export function validateExplainFindingRequest(
  value: unknown
): value is ExplainFindingRequest {
  if (!value || typeof value !== "object") return false;
  const body = value as Record<string, unknown>;

  if (!isNonEmptyString(body.resourceKind, LIMITS.resourceKind)) return false;
  if (!isNonEmptyString(body.resourceName, LIMITS.resourceName)) return false;
  if (!isNonEmptyString(body.resourceNamespace, LIMITS.resourceNamespace)) return false;
  if (!isNonEmptyString(body.resourceYaml, LIMITS.resourceYaml)) return false;

  if (!validateFindingCore(body.finding, LIMITS)) return false;

  return true;
}
