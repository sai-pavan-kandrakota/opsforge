import { describe, expect, it } from "vitest";

import { analyzeIamPolicy, PolicyType, RULE_IDS } from "./analyzeIamPolicy";

const A = "111122223333";
const B = "444455556666";
const doc = (...Statement: object[]) => JSON.stringify({ Version: "2012-10-17", Statement }, null, 2);
const allow = (Action: unknown, Resource: unknown, extra: object = {}) => doc({ Effect: "Allow", Action, Resource, ...extra });
const GH = `arn:aws:iam::${A}:oidc-provider/token.actions.githubusercontent.com`;
const ghTrust = (condition?: object) =>
  doc({ Effect: "Allow", Principal: { Federated: GH }, Action: "sts:AssumeRoleWithWebIdentity", ...(condition ? { Condition: condition } : {}) });
const GH_AUD = { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" };

function raised(policy: string, policyType?: PolicyType) {
  const found: Record<string, "WARNING" | "CRITICAL"> = {};
  for (const f of analyzeIamPolicy(policy, { policyType }).findings) {
    if (f.severity === "PASS") continue;
    if (found[f.ruleId] !== "CRITICAL") found[f.ruleId] = f.severity;
  }
  return found;
}

function findingsFor(policy: string, ruleId: string, policyType?: PolicyType) {
  return analyzeIamPolicy(policy, { policyType }).findings.filter((f) => f.ruleId === ruleId);
}

type Case = { positive: string; negative: string; type?: PolicyType };

// IAM-STRUCT-099 (internal error) is covered in internalError.test.ts.
const CASES: Record<string, Case> = {
  "IAM-STRUCT-001": { positive: "  ", negative: allow("s3:GetObject", "arn:aws:s3:::b/*") },
  "IAM-STRUCT-002": { positive: '{"Statement": [', negative: allow("s3:GetObject", "arn:aws:s3:::b/*") },
  "IAM-STRUCT-003": { positive: `{"Id": "${"x".repeat(70_000)}"}`, negative: allow("s3:GetObject", "arn:aws:s3:::b/*") },
  "IAM-STRUCT-004": { positive: '{"Version": "2012-10-17"}', negative: allow("s3:GetObject", "arn:aws:s3:::b/*") },
  "IAM-STRUCT-005": {
    positive: '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}]}',
    negative: '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}]}',
  },
  "IAM-STRUCT-006": {
    positive: JSON.stringify({ Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*" }] }),
    negative: allow("s3:GetObject", "arn:aws:s3:::b/*"),
  },
  "IAM-STRUCT-007": {
    positive: doc({ Effect: "Permit", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*" }),
    negative: allow("s3:GetObject", "arn:aws:s3:::b/*"),
  },
  "IAM-STRUCT-008": {
    positive: doc({ Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*", NotResource: "arn:aws:s3:::b/x" }),
    negative: allow("s3:GetObject", "arn:aws:s3:::b/*"),
  },
  "IAM-STRUCT-009": {
    positive: doc({ Effect: "Allow", Resource: "arn:aws:s3:::b/*" }),
    negative: allow("s3:GetObject", "arn:aws:s3:::b/*"),
  },
  "IAM-STRUCT-010": {
    positive: doc({ Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*", Actions: "s3:PutObject" }),
    negative: allow("s3:GetObject", "arn:aws:s3:::b/*"),
  },
  "IAM-STRUCT-011": {
    positive: doc({ Sid: "X", Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*" }, { Sid: "X", Effect: "Allow", Action: "s3:ListBucket", Resource: "arn:aws:s3:::b" }),
    negative: doc({ Sid: "X", Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*" }, { Sid: "Y", Effect: "Allow", Action: "s3:ListBucket", Resource: "arn:aws:s3:::b" }),
  },
  "IAM-STRUCT-012": { positive: allow("s3GetObject", "arn:aws:s3:::b/*"), negative: allow("s3:GetObject", "arn:aws:s3:::b/*") },
  "IAM-STRUCT-013": {
    positive: doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:role/r` }, Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*" }),
    negative: doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:role/r` }, Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*" }),
  },
  "IAM-STRUCT-014": {
    positive: JSON.stringify({ Version: "2012-10-17", Statement: [1, { Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*" }] }),
    negative: allow("s3:GetObject", "arn:aws:s3:::b/*"),
  },
  "IAM-ADMIN-001": { positive: allow("*", "*"), negative: allow("*", "arn:aws:s3:::b/*") },
  "IAM-ADMIN-002": {
    positive: doc({ Effect: "Allow", NotAction: "iam:*", Resource: "*" }),
    negative: doc({ Effect: "Deny", NotAction: "iam:*", Resource: "*" }),
  },
  "IAM-ADMIN-003": {
    positive: doc({ Effect: "Allow", Action: "s3:ListBucket", NotResource: "arn:aws:s3:::b" }),
    negative: doc({ Effect: "Deny", Action: "s3:ListBucket", NotResource: "arn:aws:s3:::b" }),
  },
  "IAM-WILD-001": { positive: allow("*", "arn:aws:s3:::b/*"), negative: allow("s3:GetObject", "arn:aws:s3:::b/*") },
  "IAM-WILD-002": { positive: allow("s3:*", "arn:aws:s3:::b/*"), negative: allow("s3:GetObject", "arn:aws:s3:::b/*") },
  "IAM-WILD-003": { positive: allow("s3:Put*", "arn:aws:s3:::b/*"), negative: allow("s3:Get*", "arn:aws:s3:::b/*") },
  "IAM-WILD-004": { positive: allow("s3:PutObject", "*"), negative: allow("s3:PutObject", "arn:aws:s3:::b/*") },
  "IAM-PRIVESC-001": { positive: allow("iam:PutRolePolicy", `arn:aws:iam::${A}:role/*`), negative: allow("iam:GetRolePolicy", `arn:aws:iam::${A}:role/*`) },
  "IAM-PRIVESC-002": { positive: allow("iam:CreateAccessKey", "*"), negative: allow("iam:CreateAccessKey", "arn:aws:iam::*:user/${aws:username}") },
  "IAM-PRIVESC-003": {
    positive: allow("iam:PassRole", "*"),
    negative: allow("iam:PassRole", `arn:aws:iam::${A}:role/app`, { Condition: { StringEquals: { "iam:PassedToService": "ec2.amazonaws.com" } } }),
  },
  "IAM-PRIVESC-004": { positive: allow("ssm:SendCommand", "*"), negative: allow("ssm:GetCommandInvocation", "*") },
  "IAM-PRIVESC-005": { positive: allow("sts:AssumeRole", "*"), negative: allow("sts:AssumeRole", `arn:aws:iam::${A}:role/deploy`) },
  "IAM-DANGER-001": { positive: allow("cloudtrail:StopLogging", "*"), negative: allow("cloudtrail:DescribeTrails", "*") },
  "IAM-DANGER-002": { positive: allow("s3:PutBucketPolicy", "*"), negative: allow("s3:GetBucketPolicy", "*") },
  "IAM-SENS-001": {
    positive: allow("secretsmanager:GetSecretValue", "*"),
    negative: allow("secretsmanager:GetSecretValue", `arn:aws:secretsmanager:us-east-1:${A}:secret:app-AbCdEf`),
  },
  "IAM-SENS-002": { positive: allow("s3:GetObject", "*"), negative: allow("s3:GetObject", "arn:aws:s3:::b/*") },
  "IAM-EXCESS-001": {
    positive: allow(["s3:PutObject", "dynamodb:PutItem", "sqs:SendMessage", "sns:Publish", "lambda:InvokeFunction"], "*"),
    negative: allow(["s3:PutObject", "dynamodb:PutItem", "sqs:SendMessage", "sns:Publish"], "*"),
  },
  "IAM-COND-001": {
    positive: allow("ec2:CreateTags", `arn:aws:ec2:us-east-1:${A}:instance/*`, { Condition: { "ForAllValues:StringEquals": { "aws:TagKeys": ["team"] } } }),
    negative: allow("ec2:CreateTags", `arn:aws:ec2:us-east-1:${A}:instance/*`, { Condition: { "ForAnyValue:StringEquals": { "aws:TagKeys": ["team"] } } }),
  },
  "IAM-COND-002": {
    positive: allow("s3:GetObject", "arn:aws:s3:::b/*", { Condition: { IpAddressIfExists: { "aws:SourceIp": "203.0.113.0/24" } } }),
    negative: allow("s3:GetObject", "arn:aws:s3:::b/*", { Condition: { IpAddress: { "aws:SourceIp": "203.0.113.0/24" } } }),
  },
  "IAM-COND-003": {
    positive: allow("s3:GetObject", "arn:aws:s3:::b/*", { Condition: { StringLike: { "aws:PrincipalTag/team": "*" } } }),
    negative: allow("s3:GetObject", "arn:aws:s3:::b/*", { Condition: { StringLike: { "aws:PrincipalTag/team": "team-*" } } }),
  },
  "IAM-XACCT-001": {
    positive: doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${B}:root` }, Action: "sqs:SendMessage", Resource: `arn:aws:sqs:us-east-1:${A}:jobs` }),
    negative: doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:role/producer` }, Action: "sqs:SendMessage", Resource: `arn:aws:sqs:us-east-1:${A}:jobs` }),
  },
  "IAM-XACCT-002": {
    positive: doc({ Effect: "Allow", Principal: { AWS: "arn:aws:iam::*:role/deployer" }, Action: "sts:AssumeRole" }),
    negative: doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:role/deployer` }, Action: "sts:AssumeRole" }),
  },
  "IAM-TRUST-001": {
    positive: doc({ Effect: "Allow", Principal: { AWS: "*" }, Action: "sts:AssumeRole" }),
    negative: doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:role/ci` }, Action: "sts:AssumeRole" }),
  },
  "IAM-TRUST-002": {
    positive: ghTrust({ StringEquals: GH_AUD }),
    negative: ghTrust({ StringEquals: { ...GH_AUD, "token.actions.githubusercontent.com:sub": "repo:example-org/app:ref:refs/heads/main" } }),
  },
  "IAM-TRUST-003": {
    positive: ghTrust({ StringEquals: { "token.actions.githubusercontent.com:sub": "repo:example-org/app:ref:refs/heads/main" } }),
    negative: ghTrust({ StringEquals: { ...GH_AUD, "token.actions.githubusercontent.com:sub": "repo:example-org/app:ref:refs/heads/main" } }),
  },
  "IAM-TRUST-004": {
    positive: doc({ Effect: "Allow", Principal: { AWS: B }, Action: "sts:AssumeRole" }),
    negative: doc({ Effect: "Allow", Principal: { AWS: B }, Action: "sts:AssumeRole", Condition: { StringEquals: { "sts:ExternalId": "example-id" } } }),
  },
  "IAM-TRUST-005": {
    positive: doc({ Effect: "Allow", Principal: { Federated: `arn:aws:iam::${A}:saml-provider/Idp` }, Action: "sts:AssumeRoleWithSAML" }),
    negative: doc({ Effect: "Allow", Principal: { Federated: `arn:aws:iam::${A}:saml-provider/Idp` }, Action: "sts:AssumeRoleWithSAML", Condition: { StringEquals: { "SAML:aud": "https://signin.aws.amazon.com/saml" } } }),
  },
  "IAM-TRUST-006": {
    positive: doc({ Effect: "Allow", Principal: { Service: "config.amazonaws.com" }, Action: "sts:AssumeRole" }),
    negative: doc({ Effect: "Allow", Principal: { Service: "config.amazonaws.com" }, Action: "sts:AssumeRole", Condition: { StringEquals: { "aws:SourceAccount": A } } }),
  },
  "IAM-PUBLIC-001": {
    positive: doc({ Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*" }),
    negative: doc({ Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*", Condition: { StringEquals: { "aws:PrincipalOrgID": "o-example" } } }),
  },
  "IAM-PUBLIC-002": {
    positive: doc({ Effect: "Allow", NotPrincipal: { AWS: `arn:aws:iam::${A}:root` }, Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*" }),
    negative: doc({ Effect: "Deny", NotPrincipal: { AWS: `arn:aws:iam::${A}:root` }, Action: "s3:*", Resource: "arn:aws:s3:::b/*" }),
  },
  "IAM-RESPOL-001": {
    positive: doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:role/app` }, Action: "s3:*", Resource: "arn:aws:s3:::b/*" }),
    negative: doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:role/app` }, Action: ["s3:GetObject", "s3:PutObject"], Resource: "arn:aws:s3:::b/*" }),
  },
  "IAM-UNCLASS-001": { positive: allow("example:DoThing", "arn:aws:s3:::b/*"), negative: allow("s3:GetObject", "arn:aws:s3:::b/*") },
};
// STRUCT-013's positive is an identity policy that names a Principal; its
// negative is the same statement read as the resource policy it is.
const TYPES: Record<string, { positive?: PolicyType; negative?: PolicyType }> = {
  "IAM-STRUCT-013": { positive: "identity", negative: "resource" },
};

describe("every rule has a positive and a negative case", () => {
  it("covers the whole rule registry", () => {
    const covered = new Set([...Object.keys(CASES), "IAM-STRUCT-099"]);
    expect(RULE_IDS.filter((id) => !covered.has(id))).toEqual([]);
    expect(Object.keys(CASES).filter((id) => !(RULE_IDS as readonly string[]).includes(id))).toEqual([]);
  });

  for (const [ruleId, c] of Object.entries(CASES)) {
    it(`${ruleId} fires on its positive case`, () => {
      expect(raised(c.positive, TYPES[ruleId]?.positive)).toHaveProperty(ruleId);
    });
    it(`${ruleId} stays quiet on its negative case`, () => {
      expect(raised(c.negative, TYPES[ruleId]?.negative)).not.toHaveProperty(ruleId);
    });
  }
});

describe("contextual severity", () => {
  it("rates administrator access by its conditions and Deny statements", () => {
    expect(raised(allow("*", "*"))["IAM-ADMIN-001"]).toBe("CRITICAL");
    expect(raised(allow("*", "*", { Condition: { Bool: { "aws:MultiFactorAuthPresent": "true" } } }))["IAM-ADMIN-001"]).toBe("WARNING");
    // TLS alone does not limit who can act.
    expect(raised(allow("*", "*", { Condition: { Bool: { "aws:SecureTransport": "true" } } }))["IAM-ADMIN-001"]).toBe("CRITICAL");
    const denied = findingsFor(doc({ Effect: "Allow", Action: "*", Resource: "*" }, { Sid: "Stop", Effect: "Deny", Action: "*", Resource: "*" }), "IAM-ADMIN-001");
    expect(denied.map((f) => [f.severity, f.description.includes('"Stop"')])).toEqual([["PASS", true]]);
  });

  it("does not rate harmless read-only wildcards as risky", () => {
    for (const policy of [
      allow("ec2:Describe*", "*"),
      allow(["s3:List*", "s3:GetBucketLocation"], "*"),
      allow(["iam:Get*", "iam:List*"], "*"),
      allow(["cloudwatch:Get*", "cloudwatch:List*", "cloudwatch:Describe*"], "*"),
      allow("s3:Get*", "arn:aws:s3:::b/*"),
    ]) {
      expect(raised(policy), policy).toEqual({});
    }
    // Reading every object anywhere is a warning, never critical.
    expect(raised(allow("s3:Get*", "*"))).toEqual({ "IAM-SENS-002": "WARNING" });
  });

  it.each([
    ["any role with compute", doc({ Effect: "Allow", Action: ["iam:PassRole", "lambda:CreateFunction"], Resource: "*" }), "CRITICAL", "high"],
    ["any role, compute in another statement", doc({ Effect: "Allow", Action: "iam:PassRole", Resource: `arn:aws:iam::${A}:role/*` }, { Effect: "Allow", Action: "ec2:*", Resource: "*" }), "CRITICAL", "high"],
    ["any role, no compute", allow("iam:PassRole", "*"), "WARNING", "medium"],
    ["any role with compute and PassedToService", allow(["iam:PassRole", "ec2:RunInstances"], "*", { Condition: { StringEquals: { "iam:PassedToService": "ec2.amazonaws.com" } } }), "WARNING", "medium"],
    ["role pattern with compute", doc({ Effect: "Allow", Action: "iam:PassRole", Resource: `arn:aws:iam::${A}:role/app-*` }, { Effect: "Allow", Action: "ec2:RunInstances", Resource: "*" }), "WARNING", "medium"],
    ["exact role without PassedToService", allow("iam:PassRole", `arn:aws:iam::${A}:role/app`), "WARNING", "low"],
  ])("PassRole: %s", (_label, policy, severity, confidence) => {
    const [finding] = findingsFor(policy, "IAM-PRIVESC-003");
    expect([finding?.severity, finding?.confidence]).toEqual([severity, confidence]);
  });

  it.each([
    ["every secret", allow("secretsmanager:GetSecretValue", "*"), "CRITICAL"],
    ["every secret via a resource tag", allow("secretsmanager:GetSecretValue", "*", { Condition: { StringEquals: { "aws:ResourceTag/team": "a" } } }), "WARNING"],
    ["a path of parameters", allow("ssm:GetParametersByPath", `arn:aws:ssm:us-east-1:${A}:parameter/app/*`), "WARNING"],
    ["one key", allow("kms:Decrypt", `arn:aws:kms:us-east-1:${A}:key/1234`), undefined],
  ])("secret reads: %s", (_label, policy, severity) => {
    expect(raised(policy)["IAM-SENS-001"]).toBe(severity);
  });

  it.each([
    ["read", ["s3:GetObject"], "WARNING"],
    ["write", ["s3:PutObject"], "CRITICAL"],
    ["unclassified", ["s3:FrobnicateObject"], "CRITICAL"],
    ["service wildcard", ["s3:*"], "CRITICAL"],
  ])("public access with %s actions", (_label, Action, severity) => {
    const policy = doc({ Effect: "Allow", Principal: "*", Action, Resource: "arn:aws:s3:::b/*" });
    expect(raised(policy)["IAM-PUBLIC-001"]).toBe(severity);
  });

  it.each([
    ["no sub", { StringEquals: GH_AUD }, "CRITICAL"],
    ["sub of every owner", { StringEquals: GH_AUD, StringLike: { "token.actions.githubusercontent.com:sub": "repo:*" } }, "CRITICAL"],
    ["sub of *", { StringEquals: GH_AUD, StringLike: { "token.actions.githubusercontent.com:sub": "*" } }, "CRITICAL"],
    ["sub with IfExists", { StringEquals: GH_AUD, StringLikeIfExists: { "token.actions.githubusercontent.com:sub": "repo:o/r:*" } }, "CRITICAL"],
    ["every repo of one owner", { StringEquals: GH_AUD, StringLike: { "token.actions.githubusercontent.com:sub": "repo:o/*" } }, "WARNING"],
    ["unrecognized format", { StringEquals: { ...GH_AUD, "token.actions.githubusercontent.com:sub": "repository_owner_id:123" } }, "WARNING"],
    ["one repo, any ref", { StringEquals: GH_AUD, StringLike: { "token.actions.githubusercontent.com:sub": "repo:o/r:*" } }, undefined],
  ])("GitHub OIDC trust: %s", (_label, condition, severity) => {
    expect(raised(ghTrust(condition))["IAM-TRUST-002"]).toBe(severity);
  });

  it("lowers confidence when a Deny only partly covers a grant", () => {
    const policy = doc(
      { Effect: "Allow", Action: "secretsmanager:GetSecretValue", Resource: "*" },
      { Effect: "Deny", Action: "secretsmanager:GetSecretValue", Resource: "*", Condition: { Bool: { "aws:MultiFactorAuthPresent": "false" } } }
    );
    const [finding] = findingsFor(policy, "IAM-SENS-001");
    expect([finding.severity, finding.confidence]).toEqual(["CRITICAL", "medium"]);
  });

  it("reports a grant fully cancelled by Deny as PASS with the Deny named", () => {
    const policy = doc(
      { Effect: "Allow", Action: "ssm:SendCommand", Resource: "*" },
      { Sid: "NoCommands", Effect: "Deny", Action: "ssm:*", Resource: "*" }
    );
    const [finding] = findingsFor(policy, "IAM-PRIVESC-004");
    expect(finding.severity).toBe("PASS");
    expect(finding.description).toContain('Statement "NoCommands"');
  });

  it("never treats Deny statements as grants", () => {
    expect(raised(doc({ Effect: "Deny", Action: "*", Resource: "*" }, { Effect: "Deny", Principal: "*", Action: "s3:*", Resource: "*" }, { Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*" }))).toEqual({
      "IAM-STRUCT-013": "WARNING",
    });
  });
});

describe("resource-based policy breadth (IAM-RESPOL-001)", () => {
  const queue = `arn:aws:sqs:us-east-1:${A}:jobs`;
  const grantTo = (principal: string, Action: unknown, extra: object = {}) =>
    doc({ Effect: "Allow", Principal: { AWS: principal }, Action, Resource: queue, ...extra });

  it.each([
    ["same account, full control", grantTo(`arn:aws:iam::${A}:role/r`, "sqs:*"), "WARNING", "high"],
    ["other account, full control", grantTo(`arn:aws:iam::${B}:role/r`, "sqs:*"), "CRITICAL", "high"],
    ["other account, Action *", grantTo(`arn:aws:iam::${B}:role/r`, "*"), "CRITICAL", "high"],
    ["other account, permissions action listed", grantTo(`arn:aws:iam::${B}:role/r`, "sqs:AddPermission"), "CRITICAL", "high"],
    ["other account, full control, org condition", grantTo(`arn:aws:iam::${B}:role/r`, "sqs:*", { Condition: { StringEquals: { "aws:PrincipalOrgID": "o-example" } } }), "WARNING", "medium"],
    ["same account, write wildcard", grantTo(`arn:aws:iam::${A}:role/r`, "sqs:Send*"), "WARNING", "low"],
    ["other account, write wildcard", grantTo(`arn:aws:iam::${B}:role/r`, "sqs:Send*"), "WARNING", "high"],
    ["service principal, full control", doc({ Effect: "Allow", Principal: { Service: "sns.amazonaws.com" }, Action: "sqs:*", Resource: queue }), "WARNING", "medium"],
    ["account unknown (S3), full control", doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:role/r` }, Action: "s3:*", Resource: "arn:aws:s3:::b/*" }), "WARNING", "medium"],
    ["account unknown, whole bucket by exact ARN", doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:role/r` }, Action: "s3:*", Resource: "arn:aws:s3:::b" }), "WARNING", "medium"],
    ["account unknown, one object prefix", doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:role/r` }, Action: "s3:*", Resource: "arn:aws:s3:::b/uploads/*" }), "WARNING", "low"],
  ])("%s", (_label, policy, severity, confidence) => {
    const [finding] = findingsFor(policy, "IAM-RESPOL-001");
    expect([finding?.severity, finding?.confidence]).toEqual([severity, confidence]);
  });

  it.each([
    ["explicit read and write lists", grantTo(`arn:aws:iam::${B}:role/r`, ["sqs:SendMessage", "sqs:ReceiveMessage", "sqs:DeleteMessage"])],
    ["read and list wildcards", grantTo(`arn:aws:iam::${B}:role/r`, ["sqs:Get*", "sqs:List*"])],
    ["public grants (rated by IAM-PUBLIC-001)", doc({ Effect: "Allow", Principal: "*", Action: "sqs:*", Resource: queue })],
    ["the default KMS key policy statement", doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:root` }, Action: "kms:*", Resource: "*" })],
    ["identity policies", allow("sqs:*", queue)],
    ["Deny statements", doc({ Effect: "Deny", Principal: { AWS: `arn:aws:iam::${B}:root` }, Action: "sqs:*", Resource: queue })],
    ["unclassified wildcards (IAM-UNCLASS-001 reports them)", grantTo(`arn:aws:iam::${B}:role/r`, "example:*")],
  ])("does not report %s", (_label, policy) => {
    expect(findingsFor(policy, "IAM-RESPOL-001").filter((f) => f.severity !== "PASS")).toEqual([]);
  });

  it("reports a grant fully denied as PASS, naming the Deny", () => {
    const policy = doc(
      { Effect: "Allow", Principal: { AWS: `arn:aws:iam::${B}:role/r` }, Action: "sqs:*", Resource: queue },
      { Sid: "Block", Effect: "Deny", Principal: "*", Action: "sqs:*", Resource: queue }
    );
    const [finding] = findingsFor(policy, "IAM-RESPOL-001");
    expect([finding.severity, finding.description.includes('"Block"')]).toEqual(["PASS", true]);
  });

  it("no longer double-reports Action \"*\" to named principals as IAM-WILD-001", () => {
    const policy = grantTo(`arn:aws:iam::${A}:role/r`, "*");
    expect(raised(policy)).toEqual({ "IAM-RESPOL-001": "WARNING" });
  });

  it("is deterministic", () => {
    const policy = grantTo(`arn:aws:iam::${B}:role/r`, ["sqs:*", "sqs:Send*"]);
    const first = analyzeIamPolicy(policy);
    for (let i = 0; i < 10; i += 1) expect(analyzeIamPolicy(policy)).toEqual(first);
  });
});

describe("unknown actions are never assumed safe", () => {
  it.each([
    ["unknown service", allow("example:DoThing", "*")],
    ["unknown action of a known service", allow("s3:FrobnicateObject", "arn:aws:s3:::b/*")],
    ["pattern that matches no known action", allow("s3:Frobnicate*", "arn:aws:s3:::b/*")],
    ["unknown service wildcard", allow("example:*", "*")],
  ])("%s is reported as unclassified", (_label, policy) => {
    const [finding] = findingsFor(policy, "IAM-UNCLASS-001");
    expect(finding?.severity).toBe("WARNING");
    expect(finding?.description).toContain("not assumed to be safe");
  });

  it("reports unclassified actions in resource-based policies too", () => {
    const policy = doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:role/r` }, Action: "example:DoThing", Resource: "arn:aws:s3:::b/*" });
    expect(raised(policy)).toHaveProperty("IAM-UNCLASS-001");
  });
});

describe("finding shape", () => {
  it("carries evidence, statement, actions, resources and references", () => {
    const [finding] = findingsFor(doc({ Sid: "Deploy", Effect: "Allow", Action: ["s3:GetObject", "iam:PassRole"], Resource: "*" }), "IAM-PRIVESC-003");
    expect(finding).toMatchObject({
      id: "IAM-PRIVESC-003:sid:Deploy",
      ruleId: "IAM-PRIVESC-003",
      statement: 'Statement "Deploy"',
      actions: ["iam:PassRole"],
      resources: ["*"],
    });
    expect(finding.evidence[0]).toMatchObject({ statementIndex: 0, sid: "Deploy", path: "Statement[0].Action[1]", excerpt: "iam:PassRole", line: 9 });
    expect(finding.references[0].url).toMatch(/^https:\/\/docs\.aws\.amazon\.com\//);
    expect(finding.risk.length).toBeGreaterThan(0);
    expect(finding.recommendation.length).toBeGreaterThan(0);
  });

  it("only emits registered rule IDs or family PASS IDs", () => {
    const families = new Set(RULE_IDS.map((id) => id.split("-").slice(0, 2).join("-")));
    for (const policy of Object.values(CASES).flatMap((c) => [c.positive, c.negative])) {
      for (const f of analyzeIamPolicy(policy).findings) {
        expect((RULE_IDS as readonly string[]).includes(f.ruleId) || families.has(f.ruleId), f.ruleId).toBe(true);
      }
    }
  });
});
