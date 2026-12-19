// Request contract for the "Explain with AI" feature on the Terraform
// Analyzer. The analyzer-agnostic result/error/response shapes and
// validators live in app/lib/ai/explainShared.ts; this file only holds
// what's specific to Terraform: the request shape (a finding plus the
// Terraform configuration text itself - there is no per-resource split
// here, since analyzeTerraform's findings carry no resource/block
// attribution) and its own size limits.
import { CanonicalSeverity, validateFindingCore } from "@/app/lib/ai/explainShared";

export type ExplainFindingRequest = {
  finding: {
    title: string;
    severity: CanonicalSeverity;
    description: string;
    recommendation?: string;
  };
  terraformText: string;
};

// Input size limits, enforced before anything is sent to a model.
// terraformText is capped higher than Dockerfile's (6000) since real
// Terraform resource blocks with many attributes/nested blocks commonly
// run longer than a single Dockerfile.
export const LIMITS = {
  title: 300,
  description: 2000,
  recommendation: 1000,
  terraformText: 8000,
} as const;

function isNonEmptyString(value: unknown, max: number): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= max;
}

export function validateExplainFindingRequest(value: unknown): value is ExplainFindingRequest {
  if (!value || typeof value !== "object") return false;
  const body = value as Record<string, unknown>;

  if (!isNonEmptyString(body.terraformText, LIMITS.terraformText)) return false;
  if (!validateFindingCore(body.finding, LIMITS)) return false;

  return true;
}
