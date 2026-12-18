// Request contract for the "Explain with AI" feature on the Dockerfile
// Analyzer. The analyzer-agnostic result/error/response shapes and
// validators live in app/lib/ai/explainShared.ts; this file only holds
// what's specific to Dockerfile: the request shape (a finding plus the
// Dockerfile text itself - there is no per-resource split here the way
// Kubernetes manifests have one, since a Dockerfile is a single flat
// artifact) and its own size limits.
import { CanonicalSeverity, validateFindingCore } from "@/app/lib/ai/explainShared";

export type ExplainFindingRequest = {
  finding: {
    title: string;
    severity: CanonicalSeverity;
    description: string;
    recommendation?: string;
  };
  dockerfileText: string;
};

// Input size limits, enforced before anything is sent to a model.
export const LIMITS = {
  title: 300,
  description: 2000,
  recommendation: 1000,
  dockerfileText: 6000,
} as const;

function isNonEmptyString(value: unknown, max: number): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= max;
}

export function validateExplainFindingRequest(value: unknown): value is ExplainFindingRequest {
  if (!value || typeof value !== "object") return false;
  const body = value as Record<string, unknown>;

  if (!isNonEmptyString(body.dockerfileText, LIMITS.dockerfileText)) return false;
  if (!validateFindingCore(body.finding, LIMITS)) return false;

  return true;
}
