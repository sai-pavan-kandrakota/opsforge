// Request contract for the "Explain with AI" feature on the GitHub
// Actions Analyzer. The analyzer-agnostic result/error/response shapes
// and validators live in app/lib/ai/explainShared.ts; this file only
// holds what's specific to GitHub Actions: the request shape (a finding
// plus the workflow YAML text itself - there is no per-job/per-step
// split here, since analyzeGitHubActionsWorkflow's findings carry no
// job/step attribution) and its own size limits.
import { CanonicalSeverity, validateFindingCore } from "@/app/lib/ai/explainShared";

export type ExplainFindingRequest = {
  finding: {
    title: string;
    severity: CanonicalSeverity;
    description: string;
    recommendation?: string;
  };
  workflowYaml: string;
};

// Input size limits, enforced before anything is sent to a model.
// workflowYaml is capped the same as Terraform's content limit (8000),
// since a workflow with several jobs and steps can run longer than a
// single Dockerfile.
export const LIMITS = {
  title: 300,
  description: 2000,
  recommendation: 1000,
  workflowYaml: 8000,
} as const;

function isNonEmptyString(value: unknown, max: number): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= max;
}

export function validateExplainFindingRequest(value: unknown): value is ExplainFindingRequest {
  if (!value || typeof value !== "object") return false;
  const body = value as Record<string, unknown>;

  if (!isNonEmptyString(body.workflowYaml, LIMITS.workflowYaml)) return false;
  if (!validateFindingCore(body.finding, LIMITS)) return false;

  return true;
}
