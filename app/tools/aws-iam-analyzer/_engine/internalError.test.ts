// IAM-STRUCT-099: an analyzer bug must surface as an unreviewed result,
// never as a clean one, and must not echo the policy.
import { describe, expect, it, vi } from "vitest";

vi.mock("./rules/breadth", () => ({
  breadthFindings: () => {
    throw new Error("simulated analyzer bug");
  },
}));

const { analyzeIamPolicy } = await import("./analyzeIamPolicy");

describe("internal analyzer error", () => {
  it("is reported as IAM-STRUCT-099 without the policy text", () => {
    const policy = JSON.stringify({ Version: "2012-10-17", Statement: [{ Sid: "MarkerSid123", Effect: "Allow", Action: "*", Resource: "*" }] });
    const result = analyzeIamPolicy(policy);
    expect(result.findings.map((f) => [f.ruleId, f.severity])).toEqual([["IAM-STRUCT-099", "WARNING"]]);
    expect(JSON.stringify(result)).not.toContain("MarkerSid123");
  });

  it("is not reported when analysis succeeds", async () => {
    vi.doUnmock("./rules/breadth");
    vi.resetModules();
    const fresh = await import("./analyzeIamPolicy");
    const result = fresh.analyzeIamPolicy(JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*" }] }));
    expect(result.findings.some((f) => f.ruleId === "IAM-STRUCT-099")).toBe(false);
  });
});
