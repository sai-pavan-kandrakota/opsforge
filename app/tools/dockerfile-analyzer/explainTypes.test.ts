import { describe, expect, it } from "vitest";

import { LIMITS, validateExplainFindingRequest } from "./explainTypes";

const validRequest = {
  finding: {
    title: "Running as root",
    severity: "critical" as const,
    description: "No USER instruction sets a non-root user.",
    recommendation: "Add USER 1000 before the final CMD/ENTRYPOINT.",
  },
  dockerfileText: "FROM node:20-alpine\nCMD [\"node\", \"server.js\"]\n",
};

describe("validateExplainFindingRequest (Dockerfile)", () => {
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

  it("rejects dockerfileText over the size limit", () => {
    expect(
      validateExplainFindingRequest({
        ...validRequest,
        dockerfileText: "a".repeat(LIMITS.dockerfileText + 1),
      })
    ).toBe(false);
  });

  it("rejects an empty dockerfileText", () => {
    expect(validateExplainFindingRequest({ ...validRequest, dockerfileText: "" })).toBe(false);
  });

  it("rejects a missing finding", () => {
    expect(validateExplainFindingRequest({ dockerfileText: validRequest.dockerfileText })).toBe(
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
