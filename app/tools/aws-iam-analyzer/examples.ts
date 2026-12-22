// Example policies for the AWS IAM Policy Analyzer UI. They use AWS's
// documentation account IDs and placeholder names, and each one is built to
// show a mix of findings. examples.test.ts pins what each one produces.
import type { PolicyType } from "./_engine/analyzeIamPolicy";

export type ExamplePolicy = { id: string; label: string; type: PolicyType; text: string };

const doc = (statements: unknown[]) => JSON.stringify({ Version: "2012-10-17", Statement: statements }, null, 2);

export const EXAMPLE_POLICIES: ExamplePolicy[] = [
  {
    id: "identity",
    label: "Identity policy (application role)",
    type: "identity",
    text: doc([
      {
        Sid: "ReadAppConfig",
        Effect: "Allow",
        Action: ["ssm:GetParameter", "ssm:GetParametersByPath"],
        Resource: "arn:aws:ssm:us-east-1:111122223333:parameter/app/*",
      },
      {
        Sid: "WriteUploads",
        Effect: "Allow",
        Action: ["s3:PutObject", "s3:GetObject"],
        Resource: "arn:aws:s3:::example-app-uploads/*",
      },
      {
        Sid: "LaunchWorkers",
        Effect: "Allow",
        Action: ["ec2:RunInstances", "iam:PassRole"],
        Resource: "*",
      },
      {
        Sid: "DynamoFull",
        Effect: "Allow",
        Action: "dynamodb:*",
        Resource: "*",
      },
    ]),
  },
  {
    id: "resource",
    label: "S3 bucket policy",
    type: "resource",
    text: doc([
      {
        Sid: "PartnerRead",
        Effect: "Allow",
        Principal: { AWS: "arn:aws:iam::444455556666:root" },
        Action: ["s3:GetObject", "s3:ListBucket"],
        Resource: ["arn:aws:s3:::example-shared-bucket", "arn:aws:s3:::example-shared-bucket/*"],
      },
      {
        Sid: "AppRoleFullAccess",
        Effect: "Allow",
        Principal: { AWS: "arn:aws:iam::111122223333:role/app" },
        Action: "s3:*",
        Resource: ["arn:aws:s3:::example-shared-bucket", "arn:aws:s3:::example-shared-bucket/*"],
      },
      {
        Sid: "DenyInsecureTransport",
        Effect: "Deny",
        Principal: "*",
        Action: "s3:*",
        Resource: ["arn:aws:s3:::example-shared-bucket", "arn:aws:s3:::example-shared-bucket/*"],
        Condition: { Bool: { "aws:SecureTransport": "false" } },
      },
    ]),
  },
  {
    id: "trust",
    label: "Role trust policy (GitHub Actions OIDC)",
    type: "trust",
    text: doc([
      {
        Sid: "GitHubDeploy",
        Effect: "Allow",
        Principal: { Federated: "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" },
        Action: "sts:AssumeRoleWithWebIdentity",
        Condition: {
          StringEquals: { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" },
          StringLike: { "token.actions.githubusercontent.com:sub": "repo:example-org/*" },
        },
      },
    ]),
  },
];
