import { describe, expect, it } from "vitest";

import { analyzeIamPolicy } from "./_engine/analyzeIamPolicy";
import { EXAMPLE_POLICIES } from "./examples";
import { buildExplainPayload } from "./explainContent";
import { isExplainableFinding, LIMITS } from "./explainTypes";

const EXPECTED: Record<string, string[]> = {
  identity: [
    "CRITICAL IAM-PRIVESC-003:sid:LaunchWorkers",
    "WARNING IAM-SENS-001:sid:ReadAppConfig",
    "WARNING IAM-WILD-004:sid:LaunchWorkers",
    "WARNING IAM-SENS-002:sid:DynamoFull",
    "WARNING IAM-WILD-002:sid:DynamoFull:dynamodb:*",
  ],
  resource: ["WARNING IAM-RESPOL-001:sid:AppRoleFullAccess"],
  trust: [
    "WARNING IAM-TRUST-002:sid:GitHubDeploy:arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com",
  ],
};

describe("example policies", () => {
  it.each(EXAMPLE_POLICIES)("$id is detected as its own type and produces the pinned findings", (example) => {
    const result = analyzeIamPolicy(example.text);
    expect(result.detectedPolicyType).toBe(example.type);
    expect(result.findings.filter((f) => f.severity !== "PASS").map((f) => `${f.severity} ${f.id}`)).toEqual(
      EXPECTED[example.id]
    );
  });

  it.each(EXAMPLE_POLICIES)("every WARNING or CRITICAL finding of $id can be explained", (example) => {
    expect(example.text.length).toBeLessThanOrEqual(LIMITS.policyText);
    for (const finding of analyzeIamPolicy(example.text).findings.filter(isExplainableFinding)) {
      expect(buildExplainPayload(example.text, finding.id, "auto").ok).toBe(true);
    }
  });
});
