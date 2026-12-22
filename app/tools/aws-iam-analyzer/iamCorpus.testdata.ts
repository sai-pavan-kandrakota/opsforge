// Policies used by the IAM analyzer tests and by the legacy-versus-new
// comparison. Account IDs are AWS's documentation placeholders; no value
// here is a real credential.
import type { PolicyType } from "./_engine/policyModel";
import { examplePolicy } from "./legacyAnalyzePolicy.testdata";

export type CorpusEntry = {
  name: string;
  category: "legitimate" | "risky" | "malformed";
  policy: string;
  type?: PolicyType;
  // Highest non-PASS severity per rule ID the new engine must report:
  // exactly these rules, no others.
  expect: Record<string, "WARNING" | "CRITICAL">;
};

const doc = (...Statement: object[]) => JSON.stringify({ Version: "2012-10-17", Statement }, null, 2);
const A = "111122223333";
const B = "444455556666";

export const CORPUS: CorpusEntry[] = [
  // --- Legitimate: must produce no WARNING or CRITICAL -----------------------
  {
    name: "s3-read-one-bucket",
    category: "legitimate",
    policy: doc({ Sid: "ReadArtifacts", Effect: "Allow", Action: ["s3:GetObject", "s3:ListBucket"], Resource: ["arn:aws:s3:::example-artifacts", "arn:aws:s3:::example-artifacts/*"] }),
    expect: {},
  },
  {
    name: "ec2-describe-only",
    category: "legitimate",
    policy: doc({ Effect: "Allow", Action: ["ec2:DescribeInstances", "ec2:DescribeImages", "ec2:Describe*"], Resource: "*" }),
    expect: {},
  },
  {
    name: "metrics-and-logs",
    category: "legitimate",
    policy: doc(
      { Sid: "Metrics", Effect: "Allow", Action: ["cloudwatch:PutMetricData", "xray:PutTraceSegments", "sts:GetCallerIdentity"], Resource: "*" },
      { Sid: "Logs", Effect: "Allow", Action: ["logs:CreateLogStream", "logs:PutLogEvents"], Resource: `arn:aws:logs:us-east-1:${A}:log-group:/app/api:*` }
    ),
    expect: {},
  },
  {
    name: "self-manage-credentials",
    category: "legitimate",
    policy: doc({
      Sid: "OwnCredentials",
      Effect: "Allow",
      Action: ["iam:CreateAccessKey", "iam:DeleteAccessKey", "iam:UpdateAccessKey", "iam:ListAccessKeys", "iam:ChangePassword", "iam:GetUser"],
      Resource: "arn:aws:iam::*:user/${aws:username}",
    }),
    expect: {},
  },
  {
    name: "lambda-execution-trust",
    category: "legitimate",
    policy: doc({ Effect: "Allow", Principal: { Service: "lambda.amazonaws.com" }, Action: "sts:AssumeRole" }),
    expect: {},
  },
  {
    name: "github-oidc-one-branch",
    category: "legitimate",
    policy: doc({
      Effect: "Allow",
      Principal: { Federated: `arn:aws:iam::${A}:oidc-provider/token.actions.githubusercontent.com` },
      Action: "sts:AssumeRoleWithWebIdentity",
      Condition: {
        StringEquals: {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:example-org/app:ref:refs/heads/main",
        },
      },
    }),
    expect: {},
  },
  {
    name: "secret-one-arn",
    category: "legitimate",
    policy: doc({ Effect: "Allow", Action: ["secretsmanager:GetSecretValue", "kms:Decrypt"], Resource: [`arn:aws:secretsmanager:us-east-1:${A}:secret:prod/api-AbCdEf`, `arn:aws:kms:us-east-1:${A}:key/1234abcd-12ab-34cd-56ef-1234567890ab`] }),
    expect: {},
  },
  {
    name: "dynamodb-one-table",
    category: "legitimate",
    policy: doc({ Effect: "Allow", Action: ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:Query"], Resource: `arn:aws:dynamodb:us-east-1:${A}:table/orders` }),
    expect: {},
  },
  {
    name: "ecr-pull",
    category: "legitimate",
    policy: doc(
      { Effect: "Allow", Action: "ecr:GetAuthorizationToken", Resource: "*" },
      { Effect: "Allow", Action: ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"], Resource: `arn:aws:ecr:us-east-1:${A}:repository/app` }
    ),
    expect: {},
  },
  {
    name: "cloudfront-oac-bucket-policy",
    category: "legitimate",
    policy: doc({
      Effect: "Allow",
      Principal: { Service: "cloudfront.amazonaws.com" },
      Action: "s3:GetObject",
      Resource: "arn:aws:s3:::example-site/*",
      Condition: { StringEquals: { "AWS:SourceArn": `arn:aws:cloudfront::${A}:distribution/EDFDVBD6EXAMPLE` } },
    }),
    expect: {},
  },
  {
    name: "deny-insecure-transport",
    category: "legitimate",
    policy: doc({
      Sid: "DenyHttp",
      Effect: "Deny",
      Principal: "*",
      Action: "s3:*",
      Resource: ["arn:aws:s3:::example-data", "arn:aws:s3:::example-data/*"],
      Condition: { Bool: { "aws:SecureTransport": "false" } },
    }),
    expect: {},
  },
  {
    name: "third-party-trust-with-external-id",
    category: "legitimate",
    policy: doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${B}:root` }, Action: "sts:AssumeRole", Condition: { StringEquals: { "sts:ExternalId": "example-external-id" } } }),
    expect: {},
  },
  {
    name: "passrole-exact-with-service",
    category: "legitimate",
    policy: doc({ Effect: "Allow", Action: "iam:PassRole", Resource: `arn:aws:iam::${A}:role/app-instance-role`, Condition: { StringEquals: { "iam:PassedToService": "ec2.amazonaws.com" } } }),
    expect: {},
  },
  {
    name: "kms-key-policy-default",
    category: "legitimate",
    policy: doc({ Sid: "EnableIAM", Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:root` }, Action: "kms:*", Resource: "*" }),
    expect: {},
  },
  {
    name: "assume-specific-role",
    category: "legitimate",
    policy: doc({ Effect: "Allow", Action: "sts:AssumeRole", Resource: `arn:aws:iam::${A}:role/deploy` }),
    expect: {},
  },
  {
    name: "deny-only-guardrail",
    category: "legitimate",
    policy: doc({ Effect: "Deny", Action: ["iam:*", "organizations:*"], Resource: "*" }),
    expect: {},
  },

  // --- Risky ----------------------------------------------------------------
  {
    name: "admin-star-star",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: "*", Resource: "*" }),
    expect: { "IAM-ADMIN-001": "CRITICAL" },
  },
  {
    name: "admin-with-mfa",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: "*", Resource: "*", Condition: { Bool: { "aws:MultiFactorAuthPresent": "true" } } }),
    expect: { "IAM-ADMIN-001": "WARNING" },
  },
  {
    name: "admin-fully-denied",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: "*", Resource: "*" }, { Effect: "Deny", Action: "*", Resource: "*" }),
    expect: {},
  },
  {
    name: "notaction-everything-but-iam",
    category: "risky",
    policy: doc({ Effect: "Allow", NotAction: "iam:*", Resource: "*" }),
    expect: { "IAM-ADMIN-002": "CRITICAL" },
  },
  {
    name: "notresource-allow",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: "s3:GetObject", NotResource: "arn:aws:s3:::example-secret/*" }),
    expect: { "IAM-ADMIN-003": "WARNING", "IAM-SENS-002": "WARNING" },
  },
  {
    name: "iam-full-access",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: "iam:*", Resource: "*" }),
    expect: { "IAM-WILD-002": "CRITICAL", "IAM-PRIVESC-001": "CRITICAL", "IAM-PRIVESC-002": "CRITICAL", "IAM-PRIVESC-003": "WARNING" },
  },
  {
    name: "s3-full-access",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: "s3:*", Resource: "*" }),
    expect: { "IAM-WILD-002": "WARNING", "IAM-DANGER-001": "CRITICAL", "IAM-DANGER-002": "CRITICAL", "IAM-SENS-002": "WARNING" },
  },
  {
    name: "s3-read-wildcard-everywhere",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: ["s3:Get*", "s3:List*"], Resource: "*" }),
    expect: { "IAM-SENS-002": "WARNING" },
  },
  {
    name: "passrole-any-with-runinstances",
    category: "risky",
    policy: doc({ Sid: "Pass", Effect: "Allow", Action: "iam:PassRole", Resource: "*" }, { Sid: "Launch", Effect: "Allow", Action: "ec2:RunInstances", Resource: "*" }),
    expect: { "IAM-PRIVESC-003": "CRITICAL", "IAM-WILD-004": "WARNING" },
  },
  {
    name: "passrole-any-alone",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: "iam:PassRole", Resource: "*" }),
    expect: { "IAM-PRIVESC-003": "WARNING" },
  },
  {
    name: "attach-any-role-policy",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: ["iam:AttachRolePolicy", "iam:PutRolePolicy"], Resource: `arn:aws:iam::${A}:role/*` }),
    expect: { "IAM-PRIVESC-001": "CRITICAL" },
  },
  {
    name: "attach-policy-to-self",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: "iam:AttachUserPolicy", Resource: "arn:aws:iam::*:user/${aws:username}" }),
    expect: { "IAM-PRIVESC-001": "CRITICAL" },
  },
  {
    name: "create-keys-for-anyone",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: ["iam:CreateAccessKey", "iam:CreateLoginProfile"], Resource: "*" }),
    expect: { "IAM-PRIVESC-002": "CRITICAL" },
  },
  {
    name: "ssm-send-command-anywhere",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: ["ssm:SendCommand", "ssm:StartSession"], Resource: "*" }),
    expect: { "IAM-PRIVESC-004": "CRITICAL" },
  },
  {
    name: "lambda-update-one-function",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: "lambda:UpdateFunctionCode", Resource: `arn:aws:lambda:us-east-1:${A}:function:api` }),
    expect: { "IAM-PRIVESC-004": "WARNING" },
  },
  {
    name: "assume-any-role",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: "sts:AssumeRole", Resource: "*" }),
    expect: { "IAM-PRIVESC-005": "WARNING" },
  },
  {
    name: "stop-cloudtrail",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail"], Resource: "*" }),
    expect: { "IAM-DANGER-001": "CRITICAL" },
  },
  {
    name: "put-one-bucket-policy",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: "s3:PutBucketPolicy", Resource: "arn:aws:s3:::example-data" }),
    expect: { "IAM-DANGER-002": "WARNING" },
  },
  {
    name: "all-secrets",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: "secretsmanager:GetSecretValue", Resource: "*" }),
    expect: { "IAM-SENS-001": "CRITICAL" },
  },
  {
    name: "kms-decrypt-via-service",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: "kms:Decrypt", Resource: "*", Condition: { StringEquals: { "kms:ViaService": "secretsmanager.us-east-1.amazonaws.com" } } }),
    expect: { "IAM-SENS-001": "WARNING" },
  },
  {
    name: "many-services-write",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: ["s3:PutObject", "dynamodb:PutItem", "sqs:SendMessage", "sns:Publish", "lambda:InvokeFunction"], Resource: "*" }),
    expect: { "IAM-WILD-004": "WARNING", "IAM-EXCESS-001": "WARNING" },
  },
  {
    name: "unclassified-actions",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: ["example:DoThing", "s3:GetObjectAttributesV9"], Resource: "arn:aws:s3:::example-data/*" }),
    expect: { "IAM-UNCLASS-001": "WARNING" },
  },
  {
    name: "forallvalues-tags",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: "ec2:CreateTags", Resource: `arn:aws:ec2:us-east-1:${A}:instance/*`, Condition: { "ForAllValues:StringEquals": { "aws:TagKeys": ["team", "env"] } } }),
    expect: { "IAM-COND-001": "WARNING" },
  },
  {
    name: "ifexists-source-ip",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::example-data/*", Condition: { IpAddressIfExists: { "aws:SourceIp": "203.0.113.0/24" } } }),
    expect: { "IAM-COND-002": "WARNING" },
  },
  {
    name: "public-read-bucket",
    category: "risky",
    policy: doc({ Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "arn:aws:s3:::example-site/*" }),
    expect: { "IAM-PUBLIC-001": "WARNING" },
  },
  {
    name: "public-write-bucket",
    category: "risky",
    policy: doc({ Effect: "Allow", Principal: { AWS: "*" }, Action: ["s3:GetObject", "s3:PutObject"], Resource: "arn:aws:s3:::example-site/*" }),
    expect: { "IAM-PUBLIC-001": "CRITICAL" },
  },
  {
    name: "public-limited-to-org",
    category: "legitimate",
    policy: doc({ Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "arn:aws:s3:::example-shared/*", Condition: { StringEquals: { "aws:PrincipalOrgID": "o-exampleorgid" } } }),
    expect: {},
  },
  {
    name: "public-only-tls",
    category: "risky",
    policy: doc({ Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "arn:aws:s3:::example-site/*", Condition: { Bool: { "aws:SecureTransport": "true" } } }),
    expect: { "IAM-PUBLIC-001": "WARNING" },
  },
  {
    name: "notprincipal-allow",
    category: "risky",
    policy: doc({ Effect: "Allow", NotPrincipal: { AWS: `arn:aws:iam::${A}:user/admin` }, Action: "s3:GetObject", Resource: "arn:aws:s3:::example-data/*" }),
    expect: { "IAM-PUBLIC-002": "CRITICAL" },
  },
  {
    name: "cross-account-bucket-undetectable",
    category: "risky",
    policy: doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${B}:root` }, Action: "s3:GetObject", Resource: `arn:aws:s3:::example-data/*` }, { Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:role/reader` }, Action: "s3:ListBucket", Resource: `arn:aws:s3:::example-data` }),
    expect: {},
  },
  {
    name: "cross-account-queue",
    category: "risky",
    policy: doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${B}:root` }, Action: "sqs:SendMessage", Resource: `arn:aws:sqs:us-east-1:${A}:jobs` }),
    expect: { "IAM-XACCT-001": "WARNING" },
  },
  {
    name: "wildcard-principal-arn",
    category: "risky",
    policy: doc({ Effect: "Allow", Principal: { AWS: "arn:aws:iam::*:role/deployer" }, Action: "sts:AssumeRole" }),
    expect: { "IAM-XACCT-002": "WARNING" },
  },
  {
    name: "trust-anyone",
    category: "risky",
    policy: doc({ Effect: "Allow", Principal: { AWS: "*" }, Action: "sts:AssumeRole" }),
    expect: { "IAM-TRUST-001": "CRITICAL" },
  },
  {
    name: "github-oidc-no-sub",
    category: "risky",
    policy: doc({ Effect: "Allow", Principal: { Federated: `arn:aws:iam::${A}:oidc-provider/token.actions.githubusercontent.com` }, Action: "sts:AssumeRoleWithWebIdentity", Condition: { StringEquals: { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" } } }),
    expect: { "IAM-TRUST-002": "CRITICAL" },
  },
  {
    name: "github-oidc-whole-org",
    category: "risky",
    policy: doc({ Effect: "Allow", Principal: { Federated: `arn:aws:iam::${A}:oidc-provider/token.actions.githubusercontent.com` }, Action: "sts:AssumeRoleWithWebIdentity", Condition: { StringEquals: { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" }, StringLike: { "token.actions.githubusercontent.com:sub": "repo:example-org/*" } } }),
    expect: { "IAM-TRUST-002": "WARNING" },
  },
  {
    name: "cognito-no-aud",
    category: "risky",
    policy: doc({ Effect: "Allow", Principal: { Federated: "cognito-identity.amazonaws.com" }, Action: "sts:AssumeRoleWithWebIdentity" }),
    expect: { "IAM-TRUST-003": "CRITICAL" },
  },
  {
    name: "trust-account-root-no-condition",
    category: "risky",
    policy: doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${B}:root` }, Action: "sts:AssumeRole" }),
    expect: { "IAM-TRUST-004": "WARNING" },
  },
  {
    name: "saml-no-aud",
    category: "risky",
    policy: doc({ Effect: "Allow", Principal: { Federated: `arn:aws:iam::${A}:saml-provider/ExampleIdP` }, Action: "sts:AssumeRoleWithSAML" }),
    expect: { "IAM-TRUST-005": "WARNING" },
  },
  {
    name: "service-trust-no-source",
    category: "risky",
    policy: doc({ Effect: "Allow", Principal: { Service: "config.amazonaws.com" }, Action: "sts:AssumeRole" }),
    expect: { "IAM-TRUST-006": "WARNING" },
  },
  {
    name: "ec2-wildcard-scoped",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: "ec2:*", Resource: `arn:aws:ec2:us-east-1:${A}:instance/*` }),
    expect: { "IAM-WILD-002": "WARNING", "IAM-DANGER-002": "WARNING", "IAM-SENS-001": "WARNING" },
  },
  {
    name: "star-on-one-bucket",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: "*", Resource: "arn:aws:s3:::example-data/*" }),
    expect: { "IAM-WILD-001": "WARNING" },
  },
  {
    name: "iam-put-pattern",
    category: "risky",
    policy: doc({ Effect: "Allow", Action: "iam:Put*", Resource: `arn:aws:iam::${A}:role/app-*` }),
    expect: { "IAM-WILD-003": "WARNING", "IAM-PRIVESC-001": "WARNING" },
  },
  {
    name: "legacy-example",
    category: "risky",
    policy: examplePolicy,
    expect: { "IAM-ADMIN-001": "CRITICAL", "IAM-STRUCT-013": "WARNING", "IAM-PRIVESC-003": "WARNING" },
  },

  // --- Resource-based policy breadth (IAM-RESPOL-001) ---------------------------
  {
    // Regression: the reported false negative. S3 ARNs carry no account ID,
    // so the principal's account cannot be compared with the owner's.
    name: "bucket-full-control-to-role",
    category: "risky",
    policy: doc({ Sid: "AppFull", Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:role/app` }, Action: "s3:*", Resource: ["arn:aws:s3:::example-data", "arn:aws:s3:::example-data/*"] }),
    expect: { "IAM-RESPOL-001": "WARNING" },
  },
  {
    name: "queue-full-control-same-account",
    category: "risky",
    policy: doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:role/worker` }, Action: "sqs:*", Resource: `arn:aws:sqs:us-east-1:${A}:jobs` }),
    expect: { "IAM-RESPOL-001": "WARNING" },
  },
  {
    name: "queue-full-control-external",
    category: "risky",
    policy: doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${B}:role/partner` }, Action: "sqs:*", Resource: `arn:aws:sqs:us-east-1:${A}:jobs` }),
    expect: { "IAM-RESPOL-001": "CRITICAL", "IAM-XACCT-001": "WARNING" },
  },
  {
    name: "bucket-full-control-vpce-only",
    category: "risky",
    policy: doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:role/app` }, Action: "s3:*", Resource: "arn:aws:s3:::example-data/*", Condition: { StringEquals: { "aws:SourceVpce": "vpce-0example" } } }),
    expect: { "IAM-RESPOL-001": "WARNING" },
  },
  {
    name: "bucket-policy-change-granted",
    category: "risky",
    policy: doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:role/ops` }, Action: ["s3:GetBucketPolicy", "s3:PutBucketPolicy"], Resource: "arn:aws:s3:::example-data" }),
    expect: { "IAM-RESPOL-001": "WARNING" },
  },
  {
    name: "queue-send-wildcard-same-account",
    category: "risky",
    policy: doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:role/producer` }, Action: "sqs:Send*", Resource: `arn:aws:sqs:us-east-1:${A}:jobs` }),
    expect: { "IAM-RESPOL-001": "WARNING" },
  },
  {
    name: "bucket-explicit-read-write-to-role",
    category: "legitimate",
    policy: doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:role/app` }, Action: ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], Resource: "arn:aws:s3:::example-data/*" }),
    expect: {},
  },
  {
    name: "bucket-read-wildcards-to-role",
    category: "legitimate",
    policy: doc({ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:role/reader` }, Action: ["s3:Get*", "s3:List*"], Resource: ["arn:aws:s3:::example-data", "arn:aws:s3:::example-data/*"] }),
    expect: {},
  },
  {
    name: "bucket-full-control-denied",
    category: "risky",
    policy: doc(
      { Effect: "Allow", Principal: { AWS: `arn:aws:iam::${A}:role/app` }, Action: "s3:*", Resource: "arn:aws:s3:::example-data/*" },
      { Sid: "LockDown", Effect: "Deny", Principal: "*", Action: "s3:*", Resource: "arn:aws:s3:::example-data/*" }
    ),
    expect: {},
  },

  // --- Malformed ------------------------------------------------------------
  { name: "empty", category: "malformed", policy: "   ", expect: { "IAM-STRUCT-001": "CRITICAL" } },
  { name: "invalid-json", category: "malformed", policy: '{"Version": "2012-10-17", "Statement": [', expect: { "IAM-STRUCT-002": "CRITICAL" } },
  { name: "trailing-comma", category: "malformed", policy: '{"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",}]}', expect: { "IAM-STRUCT-002": "CRITICAL" } },
  { name: "not-an-object", category: "malformed", policy: '["Allow"]', expect: { "IAM-STRUCT-004": "CRITICAL" } },
  { name: "no-statement", category: "malformed", policy: '{"Version": "2012-10-17"}', expect: { "IAM-STRUCT-004": "CRITICAL" } },
  {
    name: "duplicate-effect-key",
    category: "malformed",
    policy: '{"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::example-data/*"}]}',
    expect: { "IAM-STRUCT-005": "WARNING" },
  },
  {
    name: "missing-version-and-effect",
    category: "malformed",
    policy: JSON.stringify({ Statement: [{ Action: "s3:GetObject", Resource: "arn:aws:s3:::example-data/*" }] }),
    expect: { "IAM-STRUCT-006": "WARNING", "IAM-STRUCT-007": "WARNING" },
  },
  {
    name: "action-and-notaction",
    category: "malformed",
    policy: doc({ Effect: "Allow", Action: "s3:GetObject", NotAction: "s3:DeleteObject", Resource: "arn:aws:s3:::example-data/*" }),
    expect: { "IAM-STRUCT-008": "WARNING", "IAM-ADMIN-002": "WARNING" },
  },
  {
    name: "missing-resource",
    category: "malformed",
    policy: doc({ Effect: "Allow", Action: "s3:ListAllMyBuckets" }),
    expect: { "IAM-STRUCT-009": "WARNING" },
  },
  {
    name: "lowercase-elements",
    category: "malformed",
    policy: JSON.stringify({ Version: "2012-10-17", Statement: [{ effect: "Allow", action: "*", resource: "*" }] }),
    expect: { "IAM-STRUCT-010": "WARNING", "IAM-ADMIN-001": "CRITICAL" },
  },
  {
    name: "duplicate-sid",
    category: "malformed",
    policy: doc({ Sid: "Read", Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::a/*" }, { Sid: "Read", Effect: "Allow", Action: "s3:ListBucket", Resource: "arn:aws:s3:::a" }),
    expect: { "IAM-STRUCT-011": "WARNING" },
  },
  {
    name: "malformed-action",
    category: "malformed",
    policy: doc({ Effect: "Allow", Action: "GetObject", Resource: "arn:aws:s3:::example-data/*" }),
    expect: { "IAM-STRUCT-012": "WARNING", "IAM-UNCLASS-001": "WARNING" },
  },
  {
    name: "non-object-statement-entry",
    category: "malformed",
    policy: JSON.stringify({ Version: "2012-10-17", Statement: ["oops", { Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::example-data/*" }] }),
    expect: { "IAM-STRUCT-014": "WARNING" },
  },
];
