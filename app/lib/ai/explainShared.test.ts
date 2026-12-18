import { describe, expect, it } from "vitest";

import {
  isValidExplainFindingResult,
  pickExplainFindingResult,
  toCanonicalSeverity,
  validateFindingCore,
} from "./explainShared";

describe("toCanonicalSeverity", () => {
  it("maps Kubernetes-style lowercase severities to themselves", () => {
    expect(toCanonicalSeverity("pass")).toBe("pass");
    expect(toCanonicalSeverity("warning")).toBe("warning");
    expect(toCanonicalSeverity("critical")).toBe("critical");
  });

  it("maps Dockerfile/Terraform/GitHub-Actions-style uppercase severities to canonical lowercase", () => {
    expect(toCanonicalSeverity("PASS")).toBe("pass");
    expect(toCanonicalSeverity("WARNING")).toBe("warning");
    expect(toCanonicalSeverity("CRITICAL")).toBe("critical");
  });

  it("returns null for anything that isn't a recognized severity", () => {
    expect(toCanonicalSeverity("danger")).toBeNull();
    expect(toCanonicalSeverity("")).toBeNull();
    expect(toCanonicalSeverity("Pass ")).toBe("pass"); // trims whitespace, case-insensitive
  });
});

const LIMITS = { title: 50, description: 100, recommendation: 100 };

describe("validateFindingCore", () => {
  it("accepts a well-formed finding with canonical severity", () => {
    expect(
      validateFindingCore(
        { title: "t", severity: "critical", description: "d", recommendation: "r" },
        LIMITS
      )
    ).toBe(true);
  });

  it("rejects a non-canonical (uppercase) severity - normalization must happen before this point", () => {
    expect(
      validateFindingCore({ title: "t", severity: "CRITICAL", description: "d" }, LIMITS)
    ).toBe(false);
  });

  it("rejects a title or description over the given limits", () => {
    expect(
      validateFindingCore({ title: "x".repeat(51), severity: "pass", description: "d" }, LIMITS)
    ).toBe(false);
  });

  it("accepts a missing optional recommendation", () => {
    expect(validateFindingCore({ title: "t", severity: "pass", description: "d" }, LIMITS)).toBe(
      true
    );
  });
});

const validResult = {
  explanation: "explanation",
  whyItMatters: "why",
  potentialImpact: "impact",
  remediation: "remediation",
  correctedYaml: null,
  risks: "risks",
  assumptions: [] as string[],
};

describe("isValidExplainFindingResult / pickExplainFindingResult", () => {
  it("accepts a well-formed result", () => {
    expect(isValidExplainFindingResult(validResult)).toBe(true);
  });

  it("strips an extra field (e.g. a smuggled severity) that validation alone would not catch", () => {
    const withExtra = { ...validResult, severity: "pass", findings: ["new issue"] };
    expect(isValidExplainFindingResult(withExtra)).toBe(true); // shape is still valid
    const picked = pickExplainFindingResult(withExtra as unknown as typeof validResult);
    expect(picked).not.toHaveProperty("severity");
    expect(picked).not.toHaveProperty("findings");
    expect(picked).toEqual(validResult);
  });
});
