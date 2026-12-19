import { describe, expect, it } from "vitest";

import { LIMITS, validateExplainFindingRequest } from "./explainTypes";

const validRequest = {
  finding: {
    title: "Security group open to the internet",
    severity: "critical" as const,
    description: "Ingress allows 0.0.0.0/0 on all ports.",
    recommendation: "Restrict cidr_blocks to known ranges.",
  },
  terraformText: 'resource "aws_security_group" "web" {\n  name = "web-sg"\n}\n',
};

describe("validateExplainFindingRequest (Terraform)", () => {
  it("accepts a well-formed request", () => {
    expect(validateExplainFindingRequest(validRequest)).toBe(true);
  });

  it("rejects an uppercase severity - normalization must happen client-side before this point", () => {
    expect(
      validateExplainFindingRequest({
        ...validRequest,
        finding: { ...validRequest.finding, severity: "CRITICAL" },
      })
    ).toBe(false);
  });

  it("rejects terraformText over the size limit", () => {
    expect(
      validateExplainFindingRequest({
        ...validRequest,
        terraformText: "a".repeat(LIMITS.terraformText + 1),
      })
    ).toBe(false);
  });

  it("accepts terraformText right at the size limit", () => {
    expect(
      validateExplainFindingRequest({
        ...validRequest,
        terraformText: "a".repeat(LIMITS.terraformText),
      })
    ).toBe(true);
  });

  it("rejects an empty terraformText", () => {
    expect(validateExplainFindingRequest({ ...validRequest, terraformText: "" })).toBe(false);
  });

  it("rejects a missing finding", () => {
    expect(validateExplainFindingRequest({ terraformText: validRequest.terraformText })).toBe(
      false
    );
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
