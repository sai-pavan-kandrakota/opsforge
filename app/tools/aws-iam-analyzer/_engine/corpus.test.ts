import { describe, expect, it } from "vitest";

import { CORPUS } from "../iamCorpus.testdata";
import { analyzeIamPolicy } from "./analyzeIamPolicy";

function raised(policy: string, policyType?: Parameters<typeof analyzeIamPolicy>[1]) {
  const found: Record<string, string> = {};
  for (const f of analyzeIamPolicy(policy, policyType).findings) {
    if (f.severity !== "PASS" && found[f.ruleId] !== "CRITICAL") found[f.ruleId] = f.severity;
  }
  return found;
}

describe("IAM corpus", () => {
  for (const entry of CORPUS) {
    it(`${entry.category}: ${entry.name} reports exactly the expected rules`, () => {
      expect(raised(entry.policy, { policyType: entry.type })).toEqual(entry.expect);
    });
  }

  it("has no WARNING or CRITICAL on any legitimate policy (false-positive guard)", () => {
    const noisy = CORPUS.filter((e) => e.category === "legitimate")
      .map((e) => [e.name, raised(e.policy, { policyType: e.type })] as const)
      .filter(([, found]) => Object.keys(found).length > 0);
    expect(noisy).toEqual([]);
  });
});

// Representative known false negatives: documented here so they are visible
// and so that if one starts being detected, the test is updated on purpose.
describe("known limitations (false negatives)", () => {
  const doc = (...Statement: object[]) => JSON.stringify({ Version: "2012-10-17", Statement });

  it("cannot tell that an S3 bucket policy grants another account, because S3 ARNs carry no account ID", () => {
    const policy = doc({ Effect: "Allow", Principal: { AWS: "arn:aws:iam::444455556666:root" }, Action: "s3:GetObject", Resource: "arn:aws:s3:::example-data/*" });
    expect(raised(policy)).toEqual({});
  });

  it("regression: a same-account role given s3:* in a bucket policy is reported (it was a false negative)", () => {
    const policy = doc({ Effect: "Allow", Principal: { AWS: "arn:aws:iam::111122223333:role/app" }, Action: "s3:*", Resource: "arn:aws:s3:::example-data/*" });
    expect(raised(policy)).toEqual({ "IAM-RESPOL-001": "WARNING" });
  });

  it("still cannot tell same-account from cross-account for S3 grants, so it never rates them CRITICAL by account", () => {
    const policy = doc({ Effect: "Allow", Principal: { AWS: "arn:aws:iam::444455556666:role/partner" }, Action: "s3:*", Resource: "arn:aws:s3:::example-data/*" });
    expect(raised(policy)).toEqual({ "IAM-RESPOL-001": "WARNING" });
  });

  it("does not combine permissions across separate policies attached to the same principal", () => {
    const passRoleOnly = doc({ Effect: "Allow", Action: "iam:PassRole", Resource: "arn:aws:iam::111122223333:role/app" });
    expect(raised(passRoleOnly)).toEqual({ "IAM-PRIVESC-003": "WARNING" });
  });

  it("does not know actions missing from its catalog beyond reporting them as unclassified", () => {
    const policy = doc({ Effect: "Allow", Action: "rds:DeleteDBInstance", Resource: "*" });
    expect(raised(policy)).toEqual({ "IAM-UNCLASS-001": "WARNING" });
  });

  it("does not evaluate permissions boundaries, SCPs or session policies", () => {
    expect(raised(doc({ Effect: "Allow", Action: "*", Resource: "*" }), { policyType: "identity" })).toEqual({ "IAM-ADMIN-001": "CRITICAL" });
  });
});
