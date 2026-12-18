import { describe, expect, it } from "vitest";

import {
  LIMITS,
  isValidExplainFindingResult,
  pickExplainFindingResult,
  validateExplainFindingRequest,
} from "./explainTypes";

const validRequest = {
  resourceKind: "Deployment",
  resourceName: "api",
  resourceNamespace: "default",
  finding: {
    title: "Privileged container",
    severity: "critical" as const,
    description: "Container runs as privileged.",
    recommendation: "Remove privileged: true.",
  },
  resourceYaml: "apiVersion: apps/v1\nkind: Deployment\n",
};

describe("validateExplainFindingRequest", () => {
  it("accepts a well-formed request", () => {
    expect(validateExplainFindingRequest(validRequest)).toBe(true);
  });

  it("rejects a missing finding", () => {
    const withoutFinding = {
      resourceKind: validRequest.resourceKind,
      resourceName: validRequest.resourceName,
      resourceNamespace: validRequest.resourceNamespace,
      resourceYaml: validRequest.resourceYaml,
    };
    expect(validateExplainFindingRequest(withoutFinding)).toBe(false);
  });

  it("rejects an invalid severity", () => {
    expect(
      validateExplainFindingRequest({
        ...validRequest,
        finding: { ...validRequest.finding, severity: "danger" },
      })
    ).toBe(false);
  });

  it("rejects resourceYaml over the size limit", () => {
    expect(
      validateExplainFindingRequest({
        ...validRequest,
        resourceYaml: "a".repeat(LIMITS.resourceYaml + 1),
      })
    ).toBe(false);
  });

  it("rejects an empty resourceYaml", () => {
    expect(validateExplainFindingRequest({ ...validRequest, resourceYaml: "" })).toBe(false);
  });

  it("rejects a non-object body", () => {
    expect(validateExplainFindingRequest("not an object")).toBe(false);
    expect(validateExplainFindingRequest(null)).toBe(false);
  });

  it("accepts a missing optional recommendation", () => {
    const findingWithoutRecommendation = {
      title: validRequest.finding.title,
      severity: validRequest.finding.severity,
      description: validRequest.finding.description,
    };
    expect(
      validateExplainFindingRequest({ ...validRequest, finding: findingWithoutRecommendation })
    ).toBe(true);
  });
});

const validResult = {
  explanation: "This finding means the container can access the host.",
  whyItMatters: "Privileged containers can escape to the host.",
  potentialImpact: "Full node compromise if the container is exploited.",
  remediation: "Remove privileged: true and use specific capabilities instead.",
  correctedYaml: "securityContext:\n  privileged: false\n",
  risks: "Verify the workload does not depend on host device access.",
  assumptions: ["Assumes this workload does not require direct host hardware access."],
};

describe("isValidExplainFindingResult", () => {
  it("accepts a well-formed result", () => {
    expect(isValidExplainFindingResult(validResult)).toBe(true);
  });

  it("accepts a null correctedYaml", () => {
    expect(isValidExplainFindingResult({ ...validResult, correctedYaml: null })).toBe(true);
  });

  it("rejects a missing required field", () => {
    const withoutRemediation = {
      explanation: validResult.explanation,
      whyItMatters: validResult.whyItMatters,
      potentialImpact: validResult.potentialImpact,
      correctedYaml: validResult.correctedYaml,
      risks: validResult.risks,
      assumptions: validResult.assumptions,
    };
    expect(isValidExplainFindingResult(withoutRemediation)).toBe(false);
  });

  it("ignores an extra severity field instead of being influenced by it", () => {
    // ExplainFindingResult has no severity field in its type at all, so even
    // if a model tried to smuggle one in, nothing downstream ever reads it.
    expect(isValidExplainFindingResult({ ...validResult, severity: "pass" })).toBe(true);
  });

  it("rejects assumptions that is not an array of strings", () => {
    expect(isValidExplainFindingResult({ ...validResult, assumptions: "none" })).toBe(false);
    expect(isValidExplainFindingResult({ ...validResult, assumptions: [1, 2] })).toBe(false);
  });

  it("accepts an empty assumptions array", () => {
    expect(isValidExplainFindingResult({ ...validResult, assumptions: [] })).toBe(true);
  });
});

describe("pickExplainFindingResult", () => {
  it("strips any field beyond the known schema, e.g. a smuggled severity", () => {
    const withExtra = { ...validResult, severity: "pass", findings: ["new critical issue"] };
    const picked = pickExplainFindingResult(withExtra as unknown as typeof validResult);

    expect(picked).toEqual(validResult);
    expect(picked).not.toHaveProperty("severity");
    expect(picked).not.toHaveProperty("findings");
  });
});
