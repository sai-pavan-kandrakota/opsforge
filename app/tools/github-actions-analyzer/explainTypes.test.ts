import { describe, expect, it } from "vitest";

import { LIMITS, validateExplainFindingRequest } from "./explainTypes";

const validRequest = {
  finding: {
    title: "Workflow permissions are overly broad",
    severity: "warning" as const,
    description: "The default GITHUB_TOKEN permissions are not restricted.",
    recommendation: "Set explicit, minimal permissions at the workflow or job level.",
  },
  workflowYaml: "name: CI\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n",
};

describe("validateExplainFindingRequest (GitHub Actions)", () => {
  it("accepts a well-formed request", () => {
    expect(validateExplainFindingRequest(validRequest)).toBe(true);
  });

  it("rejects an uppercase severity - normalization must happen client-side before this point", () => {
    expect(
      validateExplainFindingRequest({
        ...validRequest,
        finding: { ...validRequest.finding, severity: "WARNING" },
      })
    ).toBe(false);
  });

  it("rejects workflowYaml over the size limit", () => {
    expect(
      validateExplainFindingRequest({
        ...validRequest,
        workflowYaml: "a".repeat(LIMITS.workflowYaml + 1),
      })
    ).toBe(false);
  });

  it("accepts workflowYaml right at the size limit", () => {
    expect(
      validateExplainFindingRequest({
        ...validRequest,
        workflowYaml: "a".repeat(LIMITS.workflowYaml),
      })
    ).toBe(true);
  });

  it("rejects an empty workflowYaml", () => {
    expect(validateExplainFindingRequest({ ...validRequest, workflowYaml: "" })).toBe(false);
  });

  it("rejects a missing finding", () => {
    expect(validateExplainFindingRequest({ workflowYaml: validRequest.workflowYaml })).toBe(false);
  });

  it("accepts a missing optional recommendation", () => {
    const findingWithoutRecommendation = {
      title: validRequest.finding.title,
      severity: validRequest.finding.severity,
      description: validRequest.finding.description,
    };
    expect(
      validateExplainFindingRequest({
        ...validRequest,
        finding: findingWithoutRecommendation,
      })
    ).toBe(true);
  });

  it("rejects a non-object body", () => {
    expect(validateExplainFindingRequest("not an object")).toBe(false);
    expect(validateExplainFindingRequest(null)).toBe(false);
  });
});
