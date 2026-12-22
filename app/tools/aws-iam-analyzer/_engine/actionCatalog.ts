// A curated, deliberately incomplete catalog of AWS IAM actions.
//
// AWS publishes thousands of actions and adds more continually; this file
// holds only the ones the rules need plus common read/write actions, with
// their access level as the AWS Service Authorization Reference describes
// it. Anything NOT in this catalog is reported by the analyzer as
// "unclassified" and is never treated as harmless.
//
// No AWS call is made: this is static data shipped with the page.

export type AccessLevel = "list" | "read" | "write" | "permissions" | "tagging";

type ServiceEntry = Partial<Record<AccessLevel, string[]>> & {
  // Actions that do not support resource-level permissions, so AWS requires
  // Resource "*" for them. A "*" resource is then not a scoping failure.
  noResourceScope?: string[];
  // A name prefix whose every action shares a level and requires
  // Resource "*" (for example, all EC2 Describe* actions).
  prefixes?: { prefix: string; level: AccessLevel; noResourceScope: boolean }[];
};

const SOURCE: Record<string, ServiceEntry> = {
  s3: {
    list: ["ListAllMyBuckets", "ListBucket", "ListBucketVersions", "ListBucketMultipartUploads", "ListMultipartUploadParts"],
    read: [
      "GetObject", "GetObjectVersion", "GetBucketLocation", "GetBucketPolicy", "GetBucketAcl", "GetObjectAcl",
      "GetBucketVersioning", "GetEncryptionConfiguration", "GetBucketTagging", "GetObjectTagging",
      "GetBucketPublicAccessBlock", "GetAccountPublicAccessBlock", "GetLifecycleConfiguration", "GetBucketLogging",
      "GetBucketCORS", "GetBucketWebsite", "GetBucketNotification", "GetReplicationConfiguration",
    ],
    write: [
      "PutObject", "DeleteObject", "DeleteObjectVersion", "CreateBucket", "DeleteBucket", "AbortMultipartUpload",
      "PutBucketVersioning", "PutEncryptionConfiguration", "PutLifecycleConfiguration", "PutBucketLogging",
      "PutBucketCORS", "PutBucketWebsite", "PutBucketNotification", "PutReplicationConfiguration", "RestoreObject",
      "ReplicateObject",
    ],
    permissions: [
      "PutBucketPolicy", "DeleteBucketPolicy", "PutBucketAcl", "PutObjectAcl", "PutBucketPublicAccessBlock",
      "PutAccountPublicAccessBlock", "PutBucketOwnershipControls",
    ],
    tagging: ["PutBucketTagging", "PutObjectTagging", "DeleteObjectTagging"],
    noResourceScope: ["ListAllMyBuckets", "GetAccountPublicAccessBlock", "PutAccountPublicAccessBlock"],
  },
  ec2: {
    read: ["GetPasswordData", "GetConsoleOutput", "GetConsoleScreenshot"],
    write: [
      "RunInstances", "TerminateInstances", "StartInstances", "StopInstances", "RebootInstances",
      "CreateSecurityGroup", "DeleteSecurityGroup", "AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress",
      "RevokeSecurityGroupIngress", "RevokeSecurityGroupEgress", "ModifyInstanceAttribute", "CreateVolume",
      "DeleteVolume", "AttachVolume", "DetachVolume", "CreateSnapshot", "DeleteSnapshot", "ModifySnapshotAttribute",
      "CreateImage", "ModifyImageAttribute", "AssociateIamInstanceProfile", "ReplaceIamInstanceProfileAssociation",
      "CreateKeyPair", "ImportKeyPair", "DeleteKeyPair",
    ],
    tagging: ["CreateTags", "DeleteTags"],
    prefixes: [{ prefix: "Describe", level: "list", noResourceScope: true }],
  },
  autoscaling: { prefixes: [{ prefix: "Describe", level: "list", noResourceScope: true }] },
  elasticloadbalancing: { prefixes: [{ prefix: "Describe", level: "read", noResourceScope: true }] },
  iam: {
    list: [
      "ListUsers", "ListRoles", "ListPolicies", "ListGroups", "ListAttachedUserPolicies", "ListAttachedRolePolicies",
      "ListAttachedGroupPolicies", "ListUserPolicies", "ListRolePolicies", "ListGroupPolicies", "ListAccessKeys",
      "ListMFADevices", "ListInstanceProfiles", "ListPolicyVersions", "ListRoleTags", "ListUserTags",
      "ListAccountAliases", "ListVirtualMFADevices",
    ],
    read: [
      "GetUser", "GetRole", "GetPolicy", "GetPolicyVersion", "GetGroup", "GetRolePolicy", "GetUserPolicy",
      "GetGroupPolicy", "GetAccountPasswordPolicy", "GetAccountSummary", "GetAccountAuthorizationDetails",
      "GetAccessKeyLastUsed", "GetLoginProfile", "GetInstanceProfile", "GenerateCredentialReport",
      "GetCredentialReport", "SimulatePrincipalPolicy", "GetServiceLastAccessedDetails",
    ],
    write: [
      "CreateUser", "DeleteUser", "UpdateUser", "CreateRole", "DeleteRole", "UpdateRole", "CreateGroup",
      "DeleteGroup", "AddUserToGroup", "RemoveUserFromGroup", "CreateAccessKey", "DeleteAccessKey",
      "UpdateAccessKey", "CreateLoginProfile", "UpdateLoginProfile", "DeleteLoginProfile", "ChangePassword",
      "PassRole", "CreateInstanceProfile", "AddRoleToInstanceProfile", "RemoveRoleFromInstanceProfile",
      "CreateServiceLinkedRole", "EnableMFADevice", "DeactivateMFADevice", "CreateVirtualMFADevice",
      "ResyncMFADevice", "UploadSSHPublicKey",
    ],
    permissions: [
      "AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy", "DetachUserPolicy", "DetachRolePolicy",
      "DetachGroupPolicy", "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy", "DeleteUserPolicy",
      "DeleteRolePolicy", "DeleteGroupPolicy", "CreatePolicy", "DeletePolicy", "CreatePolicyVersion",
      "DeletePolicyVersion", "SetDefaultPolicyVersion", "UpdateAssumeRolePolicy", "PutUserPermissionsBoundary",
      "PutRolePermissionsBoundary", "DeleteUserPermissionsBoundary", "DeleteRolePermissionsBoundary",
      "UpdateAccountPasswordPolicy", "DeleteAccountPasswordPolicy",
    ],
    tagging: ["TagRole", "UntagRole", "TagUser", "UntagUser", "TagPolicy", "UntagPolicy"],
    noResourceScope: [
      "ListAccountAliases", "ListVirtualMFADevices", "GetAccountPasswordPolicy", "GetAccountSummary",
      "GetAccountAuthorizationDetails", "GenerateCredentialReport", "GetCredentialReport",
      "UpdateAccountPasswordPolicy", "DeleteAccountPasswordPolicy",
    ],
  },
  sts: {
    read: ["GetCallerIdentity", "GetSessionToken", "GetAccessKeyInfo", "DecodeAuthorizationMessage", "GetFederationToken"],
    write: ["AssumeRole", "AssumeRoleWithWebIdentity", "AssumeRoleWithSAML", "SetSourceIdentity"],
    tagging: ["TagSession"],
    noResourceScope: ["GetCallerIdentity", "GetSessionToken", "GetAccessKeyInfo", "DecodeAuthorizationMessage"],
  },
  kms: {
    list: ["ListKeys", "ListAliases", "ListGrants", "ListKeyPolicies"],
    read: ["DescribeKey", "GetKeyPolicy", "GetKeyRotationStatus", "GetPublicKey"],
    write: [
      "Encrypt", "Decrypt", "ReEncryptFrom", "ReEncryptTo", "GenerateDataKey", "GenerateDataKeyWithoutPlaintext",
      "CreateKey", "ScheduleKeyDeletion", "CancelKeyDeletion", "DisableKey", "EnableKey", "EnableKeyRotation",
      "DisableKeyRotation", "CreateAlias", "DeleteAlias", "Sign", "Verify",
    ],
    permissions: ["PutKeyPolicy", "CreateGrant", "RevokeGrant", "RetireGrant"],
    tagging: ["TagResource", "UntagResource"],
    noResourceScope: ["ListKeys", "ListAliases", "CreateKey"],
  },
  secretsmanager: {
    list: ["ListSecrets", "ListSecretVersionIds"],
    read: ["GetSecretValue", "DescribeSecret", "GetResourcePolicy", "GetRandomPassword"],
    write: ["CreateSecret", "PutSecretValue", "UpdateSecret", "DeleteSecret", "RestoreSecret", "RotateSecret"],
    permissions: ["PutResourcePolicy", "DeleteResourcePolicy"],
    tagging: ["TagResource", "UntagResource"],
    noResourceScope: ["ListSecrets", "GetRandomPassword"],
  },
  ssm: {
    list: ["DescribeParameters", "DescribeInstanceInformation", "ListCommands", "ListCommandInvocations"],
    read: ["GetParameter", "GetParameters", "GetParametersByPath", "GetParameterHistory", "GetDocument", "GetCommandInvocation"],
    write: [
      "PutParameter", "DeleteParameter", "DeleteParameters", "SendCommand", "StartSession", "TerminateSession",
      "ResumeSession", "CreateDocument", "UpdateDocument", "StartAutomationExecution",
    ],
    noResourceScope: ["DescribeParameters", "DescribeInstanceInformation"],
  },
  lambda: {
    list: ["ListFunctions", "ListVersionsByFunction", "ListAliases", "ListEventSourceMappings", "ListLayers"],
    read: ["GetFunction", "GetFunctionConfiguration", "GetPolicy", "GetAlias", "GetEventSourceMapping", "GetLayerVersion"],
    write: [
      "CreateFunction", "DeleteFunction", "UpdateFunctionCode", "UpdateFunctionConfiguration", "InvokeFunction",
      "InvokeFunctionUrl", "PublishVersion", "CreateAlias", "UpdateAlias", "CreateEventSourceMapping",
      "UpdateEventSourceMapping", "DeleteEventSourceMapping", "PublishLayerVersion", "PutFunctionConcurrency",
      "CreateFunctionUrlConfig",
    ],
    permissions: ["AddPermission", "RemovePermission"],
    tagging: ["TagResource", "UntagResource"],
    noResourceScope: ["ListFunctions", "ListEventSourceMappings", "ListLayers"],
  },
  dynamodb: {
    list: ["ListTables", "ListStreams"],
    read: ["GetItem", "BatchGetItem", "Query", "Scan", "DescribeTable", "DescribeStream", "GetRecords", "GetShardIterator", "ConditionCheckItem"],
    write: ["PutItem", "UpdateItem", "DeleteItem", "BatchWriteItem", "CreateTable", "DeleteTable", "UpdateTable"],
    noResourceScope: ["ListTables"],
  },
  sqs: {
    list: ["ListQueues"],
    read: ["GetQueueAttributes", "GetQueueUrl", "ReceiveMessage"],
    write: ["SendMessage", "DeleteMessage", "PurgeQueue", "CreateQueue", "DeleteQueue", "SetQueueAttributes", "ChangeMessageVisibility"],
    permissions: ["AddPermission", "RemovePermission"],
    noResourceScope: ["ListQueues"],
  },
  sns: {
    list: ["ListTopics", "ListSubscriptions"],
    read: ["GetTopicAttributes"],
    write: ["Publish", "CreateTopic", "DeleteTopic", "Subscribe", "Unsubscribe", "SetTopicAttributes"],
    permissions: ["AddPermission", "RemovePermission"],
    noResourceScope: ["ListTopics", "ListSubscriptions"],
  },
  cloudwatch: {
    list: ["ListMetrics"],
    read: ["GetMetricData", "GetMetricStatistics", "DescribeAlarms"],
    write: ["PutMetricData", "PutMetricAlarm", "DeleteAlarms", "SetAlarmState"],
    noResourceScope: ["ListMetrics", "GetMetricData", "GetMetricStatistics", "PutMetricData"],
  },
  logs: {
    list: ["DescribeLogGroups", "DescribeLogStreams"],
    read: ["GetLogEvents", "FilterLogEvents"],
    write: ["CreateLogGroup", "CreateLogStream", "PutLogEvents", "DeleteLogGroup", "PutRetentionPolicy", "PutSubscriptionFilter"],
  },
  ecr: {
    list: ["ListImages", "DescribeRepositories", "DescribeImages"],
    read: ["GetAuthorizationToken", "BatchGetImage", "GetDownloadUrlForLayer", "BatchCheckLayerAvailability"],
    write: ["PutImage", "InitiateLayerUpload", "UploadLayerPart", "CompleteLayerUpload", "CreateRepository", "DeleteRepository", "BatchDeleteImage"],
    permissions: ["SetRepositoryPolicy", "DeleteRepositoryPolicy"],
    noResourceScope: ["GetAuthorizationToken"],
  },
  ecs: {
    list: ["ListClusters", "ListServices", "ListTasks", "ListTaskDefinitions"],
    read: ["DescribeClusters", "DescribeServices", "DescribeTasks", "DescribeTaskDefinition"],
    write: [
      "RunTask", "StartTask", "StopTask", "RegisterTaskDefinition", "DeregisterTaskDefinition", "CreateService",
      "UpdateService", "DeleteService", "CreateCluster", "DeleteCluster", "ExecuteCommand",
    ],
    noResourceScope: ["ListClusters", "ListTaskDefinitions", "DescribeTaskDefinition", "RegisterTaskDefinition", "DeregisterTaskDefinition"],
  },
  cloudformation: {
    list: ["ListStacks"],
    read: ["DescribeStacks", "DescribeStackEvents", "DescribeStackResources", "GetTemplate", "ValidateTemplate"],
    write: ["CreateStack", "UpdateStack", "DeleteStack", "CreateChangeSet", "ExecuteChangeSet"],
    permissions: ["SetStackPolicy"],
    noResourceScope: ["ListStacks", "ValidateTemplate"],
  },
  glue: {
    read: ["GetDevEndpoint", "GetJob"],
    write: ["CreateDevEndpoint", "UpdateDevEndpoint", "CreateJob", "UpdateJob", "StartJobRun"],
  },
  codebuild: {
    list: ["ListProjects", "ListBuilds"],
    read: ["BatchGetProjects", "BatchGetBuilds"],
    write: ["CreateProject", "UpdateProject", "StartBuild", "StartBuildBatch"],
    noResourceScope: ["ListProjects", "ListBuilds"],
  },
  sagemaker: {
    list: ["ListNotebookInstances"],
    write: ["CreateNotebookInstance", "CreateTrainingJob", "CreateProcessingJob", "CreatePresignedNotebookInstanceUrl"],
    noResourceScope: ["ListNotebookInstances"],
  },
  datapipeline: { write: ["CreatePipeline", "PutPipelineDefinition", "ActivatePipeline"] },
  cloudtrail: {
    read: ["DescribeTrails", "GetTrailStatus", "LookupEvents", "GetEventSelectors"],
    write: ["CreateTrail", "DeleteTrail", "StopLogging", "StartLogging", "UpdateTrail", "PutEventSelectors"],
    noResourceScope: ["LookupEvents"],
  },
  guardduty: {
    list: ["ListDetectors"],
    read: ["GetDetector", "GetFindings"],
    write: ["CreateDetector", "DeleteDetector", "UpdateDetector", "ArchiveFindings", "DisassociateFromMasterAccount", "DeleteMembers"],
    noResourceScope: ["ListDetectors"],
  },
  config: {
    read: ["DescribeConfigurationRecorders"],
    write: ["PutConfigurationRecorder", "StopConfigurationRecorder", "DeleteConfigurationRecorder", "DeleteDeliveryChannel"],
  },
  organizations: {
    list: ["ListAccounts"],
    read: ["DescribeOrganization"],
    write: ["LeaveOrganization", "CreateAccount", "RemoveAccountFromOrganization", "InviteAccountToOrganization"],
    permissions: ["AttachPolicy", "DetachPolicy", "CreatePolicy", "DeletePolicy", "UpdatePolicy", "DisablePolicyType"],
    noResourceScope: ["ListAccounts", "DescribeOrganization", "LeaveOrganization"],
  },
  "ec2-instance-connect": { write: ["SendSSHPublicKey", "SendSerialConsoleSSHPublicKey"] },
  route53: { list: ["ListHostedZones"], write: ["ChangeResourceRecordSets"], noResourceScope: ["ListHostedZones"] },
  xray: { write: ["PutTraceSegments", "PutTelemetryRecords"], noResourceScope: ["PutTraceSegments", "PutTelemetryRecords"] },
};

export type CatalogAction = { name: string; level: AccessLevel; noResourceScope: boolean };

const ACTIONS = new Map<string, CatalogAction>();
const PREFIXES: { service: string; prefix: string; level: AccessLevel; noResourceScope: boolean }[] = [];

for (const [service, entry] of Object.entries(SOURCE)) {
  const unscoped = new Set((entry.noResourceScope ?? []).map((name) => name.toLowerCase()));
  for (const level of ["list", "read", "write", "permissions", "tagging"] as const) {
    for (const name of entry[level] ?? []) {
      const full = `${service}:${name}`;
      ACTIONS.set(full.toLowerCase(), { name: full, level, noResourceScope: unscoped.has(name.toLowerCase()) });
    }
  }
  for (const rule of entry.prefixes ?? []) {
    PREFIXES.push({ service, prefix: rule.prefix.toLowerCase(), level: rule.level, noResourceScope: rule.noResourceScope });
  }
}

export const KNOWN_SERVICES: ReadonlySet<string> = new Set(Object.keys(SOURCE));

export function catalogActions(): readonly CatalogAction[] {
  return [...ACTIONS.values()];
}

// Classifies one concrete (wildcard-free) action, or returns null when the
// catalog does not know it.
export function classifyAction(action: string): CatalogAction | null {
  const lower = action.toLowerCase();
  const known = ACTIONS.get(lower);
  if (known) return known;
  const colon = lower.indexOf(":");
  if (colon <= 0) return null;
  const service = lower.slice(0, colon);
  const name = lower.slice(colon + 1);
  const prefix = PREFIXES.find((rule) => rule.service === service && name.startsWith(rule.prefix) && name.length > rule.prefix.length);
  return prefix ? { name: action, level: prefix.level, noResourceScope: prefix.noResourceScope } : null;
}

// Classifies a wildcard pattern through a prefix rule when the pattern's
// fixed start lies entirely inside that prefix's family, for example
// "ec2:Describe*" or "ec2:DescribeInst*". Returns null otherwise.
export function classifyPatternByPrefix(pattern: string): CatalogAction | null {
  const lower = pattern.toLowerCase();
  const colon = lower.indexOf(":");
  if (colon <= 0) return null;
  const service = lower.slice(0, colon);
  let head = lower.slice(colon + 1);
  const wildcardAt = [head.indexOf("*"), head.indexOf("?")].filter((i) => i !== -1);
  if (wildcardAt.length) head = head.slice(0, Math.min(...wildcardAt));
  const rule = PREFIXES.find((r) => r.service === service && head.startsWith(r.prefix));
  return rule ? { name: pattern, level: rule.level, noResourceScope: rule.noResourceScope } : null;
}

// --- Rule sets ---------------------------------------------------------------

const set = (...names: string[]) => new Set(names.map((name) => name.toLowerCase()));

// Granting or changing permissions directly: each one alone can let a
// principal raise its own access.
export const PRIVESC_POLICY_ACTIONS = set(
  "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:AttachUserPolicy", "iam:AttachGroupPolicy",
  "iam:AttachRolePolicy", "iam:PutUserPolicy", "iam:PutGroupPolicy", "iam:PutRolePolicy", "iam:AddUserToGroup",
  "iam:UpdateAssumeRolePolicy", "iam:DeleteUserPermissionsBoundary", "iam:DeleteRolePermissionsBoundary",
  "iam:PutUserPermissionsBoundary", "iam:PutRolePermissionsBoundary"
);

// Creating credentials for an IAM user: harmless on the caller's own user,
// a takeover path on anyone else's.
export const CREDENTIAL_ACTIONS = set("iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile");

// Actions that, together with iam:PassRole, create compute that runs with
// the passed role's permissions.
export const PASSROLE_COMPUTE_ACTIONS = set(
  "ec2:RunInstances", "ec2:AssociateIamInstanceProfile", "ec2:ReplaceIamInstanceProfileAssociation",
  "lambda:CreateFunction", "lambda:UpdateFunctionConfiguration", "glue:CreateDevEndpoint", "glue:UpdateDevEndpoint",
  "glue:CreateJob", "glue:UpdateJob", "cloudformation:CreateStack", "cloudformation:UpdateStack", "ecs:RunTask",
  "ecs:StartTask", "ecs:RegisterTaskDefinition", "ecs:CreateService", "sagemaker:CreateNotebookInstance",
  "sagemaker:CreateTrainingJob", "sagemaker:CreateProcessingJob", "datapipeline:CreatePipeline",
  "codebuild:CreateProject", "codebuild:UpdateProject"
);

// Running code or commands on compute that already exists, and so with
// whatever role that compute already has.
export const CODE_EXECUTION_ACTIONS = set(
  "lambda:UpdateFunctionCode", "ssm:SendCommand", "ssm:StartSession", "ec2-instance-connect:SendSSHPublicKey",
  "ec2-instance-connect:SendSerialConsoleSSHPublicKey", "ecs:ExecuteCommand",
  "sagemaker:CreatePresignedNotebookInstanceUrl", "codebuild:StartBuild", "codebuild:StartBuildBatch"
);

// Turning off detection or logging, or destroying data protection.
export const DEFENSE_EVASION_ACTIONS = set(
  "cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail", "cloudtrail:PutEventSelectors",
  "guardduty:DeleteDetector", "guardduty:UpdateDetector", "guardduty:DisassociateFromMasterAccount",
  "guardduty:DeleteMembers", "config:StopConfigurationRecorder", "config:DeleteConfigurationRecorder",
  "config:DeleteDeliveryChannel", "organizations:LeaveOrganization", "kms:ScheduleKeyDeletion", "kms:DisableKey",
  "logs:DeleteLogGroup", "s3:DeleteBucket"
);

// Changing who else can reach a resource (resource policies, ACLs, grants,
// public sharing).
export const EXPOSURE_ACTIONS = set(
  "s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:PutBucketAcl", "s3:PutObjectAcl", "s3:PutBucketPublicAccessBlock",
  "s3:PutAccountPublicAccessBlock", "kms:PutKeyPolicy", "kms:CreateGrant", "lambda:AddPermission",
  "secretsmanager:PutResourcePolicy", "sqs:AddPermission", "sns:AddPermission", "ecr:SetRepositoryPolicy",
  "ec2:ModifySnapshotAttribute", "ec2:ModifyImageAttribute", "lambda:CreateFunctionUrlConfig"
);

// Reading secret material.
export const SECRET_READ_ACTIONS = set(
  "secretsmanager:GetSecretValue", "ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath",
  "ssm:GetParameterHistory", "kms:Decrypt", "ec2:GetPasswordData"
);

// Reading stored data in bulk.
export const DATA_READ_ACTIONS = set(
  "s3:GetObject", "s3:GetObjectVersion", "dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query",
  "dynamodb:Scan", "sqs:ReceiveMessage"
);

// A "service:*" grant on these services, on every resource, is
// administrative in effect.
export const ADMIN_EQUIVALENT_SERVICES = new Set(["iam", "sts", "organizations", "kms"]);

export const ACCESS_LEVEL_RANK: Record<AccessLevel, number> = { list: 0, read: 1, tagging: 2, write: 3, permissions: 4 };
