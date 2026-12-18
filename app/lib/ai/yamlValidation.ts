import * as yaml from "js-yaml";

import { CorrectedYamlStatus } from "@/app/tools/kubernetes-analyzer/explainTypes";

// Syntax check only, using the project's existing js-yaml dependency (no
// new dependency added). This confirms correctedYaml parses as a single
// YAML mapping - the shape every Kubernetes manifest snippet should have.
// It does NOT confirm the snippet is a correct, complete, or safe fix: a
// syntactically valid snippet can still set privileged: true, mount the
// host filesystem, or otherwise be a bad idea. That judgment is for the
// human reviewing it, not for this check.
export function classifyCorrectedYaml(correctedYaml: string | null): CorrectedYamlStatus {
  if (!correctedYaml || correctedYaml.trim().length === 0) {
    return "none";
  }

  let parsed: unknown;
  try {
    parsed = yaml.load(correctedYaml);
  } catch {
    return "invalid";
  }

  if (parsed === null || parsed === undefined) return "invalid";
  if (Array.isArray(parsed)) return "invalid";
  if (typeof parsed !== "object") return "invalid";

  return "valid";
}
