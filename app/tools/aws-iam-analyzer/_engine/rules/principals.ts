// Who a resource-based or trust policy lets in: anyone, other accounts,
// federated identities, and AWS services.
import { ACCESS_LEVEL_RANK } from "../actionCatalog";
import {
  ConditionClause, clausesForKey, hasRestrictiveKey, isRestrictiveClause, PRINCIPAL_RESTRICTING_KEYS,
  TRUST_RESTRICTING_KEYS,
} from "../conditions";
import { Confidence, IamFinding, makeFinding, REFERENCES, Severity } from "../findings";
import { hasWildcard } from "../wildcard";
import type { NormStatement, PrincipalEntry } from "../policyModel";
import { Grant } from "../grants";
import { listText, RuleContext } from "./common";

const principalEvidence = (s: NormStatement, entries: PrincipalEntry[]) =>
  entries.map((e) => ({ statementIndex: s.index, sid: s.sid, line: e.line, path: e.path, excerpt: e.value }));

const ACCOUNT_ID = /^\d{12}$/;

export function accountOf(principal: string): string | null {
  if (ACCOUNT_ID.test(principal)) return principal;
  const parts = principal.split(":");
  return parts.length >= 6 && parts[0] === "arn" && ACCOUNT_ID.test(parts[4]) ? parts[4] : null;
}

export const isAccountRoot = (value: string) => ACCOUNT_ID.test(value) || /^arn:aws[a-z-]*:iam::\d{12}:root$/.test(value);

// Whether a statement's actions go beyond reading.
function writesOrUnknown(grant: Grant): boolean {
  return grant.actions.some(
    (a) =>
      a.kind === "all" ||
      a.kind === "service" ||
      a.unclassified ||
      a.matches.some((m) => ACCESS_LEVEL_RANK[m.level] >= ACCESS_LEVEL_RANK.tagging)
  ) || grant.statement.notAction !== null;
}

function publicFindings(ctx: RuleContext): IamFinding[] {
  const out: IamFinding[] = [];
  for (const grant of ctx.grants) {
    const s = grant.statement;
    if (s.notPrincipal !== null) {
      out.push(makeFinding({
        ruleId: "IAM-PUBLIC-002",
        statement: s,
        title: "Allow with NotPrincipal grants everyone not listed",
        description: `${s.label} allows access to every principal except ${listText(s.notPrincipal.entries.map((e) => e.value))}, including anonymous users.`,
        severity: "CRITICAL",
        confidence: "high",
        risk: "NotPrincipal under Allow grants access to the public and to every AWS account other than those listed.",
        recommendation: "Name the principals that should have access in Principal. AWS recommends against NotPrincipal with Allow.",
        references: [REFERENCES.notPrincipal],
        evidence: principalEvidence(s, s.notPrincipal.entries),
        principals: s.notPrincipal.entries.map((e) => e.value),
        actions: (s.action ?? []).map((a) => a.value),
      }));
    }
    if (ctx.model.type !== "resource" || s.principal === null || !s.principal.any) continue;
    if (hasRestrictiveKey(s.conditions, PRINCIPAL_RESTRICTING_KEYS)) continue;
    const writes = writesOrUnknown(grant);
    const anyEntries = s.principal.entries.filter((e) => e.value === "*");
    out.push(makeFinding({
      ruleId: "IAM-PUBLIC-001",
      statement: s,
      title: writes ? "Public access including write or unclassified actions" : "Public read access",
      description: `${s.label} allows Principal "*" (anyone, including anonymous users) to ${listText((s.action ?? []).map((a) => a.value)) || "the listed actions"}, with no condition limiting the organization, account, network or source.${(s.conditions ?? []).length ? " Its existing conditions do not limit who the caller is." : ""}`,
      severity: writes ? "CRITICAL" : "WARNING",
      confidence: "high",
      risk: writes
        ? "Anyone on the internet can change or delete the resource, or perform actions whose effect was not assessed."
        : "Anyone on the internet can read the resource. That is sometimes intended (public website assets) but is a common cause of data exposure.",
      recommendation: "Name the accounts or principals that need access, or add a condition such as aws:PrincipalOrgID, aws:SourceVpce or aws:SourceArn. If public read is intended, keep the resource limited to public content.",
      references: [REFERENCES.principal, REFERENCES.s3PublicAccess],
      evidence: principalEvidence(s, anyEntries),
      principals: ["*"],
      actions: (s.action ?? []).map((a) => a.value),
      resources: (s.resource ?? []).map((r) => r.value),
    }));
  }
  return out;
}

// Accounts that own the resources this policy names, from account IDs in
// its Resource ARNs. Empty when the ARNs carry none (S3, for example).
export function ownAccounts(ctx: RuleContext): Set<string> {
  const own = new Set<string>();
  for (const s of ctx.model.statements) for (const r of s.resource ?? []) {
    const account = accountOf(r.value);
    if (account) own.add(account);
  }
  return own;
}

function crossAccountFindings(ctx: RuleContext): IamFinding[] {
  if (ctx.model.type === "identity") return [];
  const out: IamFinding[] = [];

  const own = ownAccounts(ctx);

  for (const grant of ctx.grants) {
    const s = grant.statement;
    if (s.principal === null) continue;
    const awsEntries = s.principal.entries.filter((e) => e.type === "AWS" && e.value !== "*");

    const wildcarded = awsEntries.filter((e) => hasWildcard(e.value));
    if (wildcarded.length) {
      out.push(makeFinding({
        ruleId: "IAM-XACCT-002",
        statement: s,
        title: "Wildcard inside a principal ARN",
        description: `${s.label} names ${listText(wildcarded.map((e) => e.value))}. AWS does not support partial wildcards in Principal; only "*" on its own is allowed.`,
        severity: "WARNING",
        confidence: "high",
        risk: "The intended set of principals is unclear: AWS rejects or does not match such entries, and the usual workaround of Principal \"*\" opens access to everyone unless a condition limits it.",
        recommendation: 'Name the principals explicitly, or use Principal "*" together with an aws:PrincipalArn or aws:PrincipalOrgID condition.',
        references: [REFERENCES.principal],
        evidence: principalEvidence(s, wildcarded),
        principals: wildcarded.map((e) => e.value),
      }));
    }

    if (ctx.model.type !== "resource" || own.size === 0) continue;
    if (hasRestrictiveKey(s.conditions, TRUST_RESTRICTING_KEYS)) continue;
    const external = awsEntries.filter((e) => {
      const account = accountOf(e.value);
      return account !== null && !own.has(account);
    });
    if (external.length === 0) continue;
    out.push(makeFinding({
      ruleId: "IAM-XACCT-001",
      statement: s,
      title: "Cross-account access",
      description: `${s.label} grants access to ${listText(external.map((e) => e.value))}, an account other than the one that owns the resources in this policy (${listText([...own])}), with no condition limiting it.`,
      severity: "WARNING",
      confidence: "medium",
      risk: "Anyone the other account authorizes can use this access; your account does not control who that is.",
      recommendation: "Confirm the other account is trusted, grant the narrowest actions, and add aws:PrincipalOrgID or aws:PrincipalArn conditions where possible.",
      references: [REFERENCES.principal, REFERENCES.evaluation],
      evidence: principalEvidence(s, external),
      principals: external.map((e) => e.value),
    }));
  }
  return out;
}

// --- Trust policies ------------------------------------------------------------

// Service principals that run your own compute under the role; AWS's
// confused-deputy guidance is about services acting for other accounts'
// resources, so these are not flagged for a missing source condition.
const COMPUTE_SERVICE_PRINCIPALS = new Set([
  "ec2.amazonaws.com", "lambda.amazonaws.com", "edgelambda.amazonaws.com", "ecs-tasks.amazonaws.com", "ecs.amazonaws.com",
  "eks.amazonaws.com", "eks-fargate-pods.amazonaws.com", "pods.eks.amazonaws.com", "states.amazonaws.com",
  "codebuild.amazonaws.com", "glue.amazonaws.com", "sagemaker.amazonaws.com", "batch.amazonaws.com",
  "elasticmapreduce.amazonaws.com", "build.apprunner.amazonaws.com", "tasks.apprunner.amazonaws.com",
]);

const GITHUB = "token.actions.githubusercontent.com";

function oidcHost(federated: string): string | null {
  const marker = ":oidc-provider/";
  const at = federated.indexOf(marker);
  if (at !== -1) return federated.slice(at + marker.length);
  if (federated.includes(":saml-provider/")) return null;
  return federated.includes(".") ? federated : null;
}

type SubVerdict = { severity: Severity; confidence: Confidence; why: string } | null;

function githubSubVerdict(clauses: ConditionClause[]): SubVerdict {
  const restrictive = clauses.filter(isRestrictiveClause);
  if (restrictive.length === 0) {
    return { severity: "CRITICAL", confidence: "high", why: "has no restrictive condition on the token's sub claim, so a workflow in any GitHub repository can assume the role" };
  }
  const values = restrictive.flatMap((c) => c.values);
  const worst: SubVerdict[] = values.map((value) => {
    if (!value.startsWith("repo:")) {
      return { severity: "WARNING", confidence: "low", why: `has a sub value "${value}" in a format this analyzer does not recognize` };
    }
    const rest = value.slice("repo:".length);
    const owner = rest.split("/")[0];
    if (hasWildcard(owner) || !rest.includes("/")) {
      return { severity: "CRITICAL", confidence: "high", why: `allows sub "${value}", which matches repositories of any owner` };
    }
    const repo = rest.slice(owner.length + 1).split(":")[0];
    if (hasWildcard(repo)) {
      return { severity: "WARNING", confidence: "medium", why: `allows sub "${value}", which matches every repository of ${owner}` };
    }
    return null;
  });
  return worst.reduce<SubVerdict>((acc, v) => (v && (!acc || (v.severity === "CRITICAL" && acc.severity !== "CRITICAL")) ? v : acc), null);
}

function trustFindings(ctx: RuleContext): IamFinding[] {
  if (ctx.model.type !== "trust") return [];
  const out: IamFinding[] = [];
  for (const grant of ctx.grants) {
    const s = grant.statement;
    if (s.principal === null) continue;
    const entries = s.principal.entries;

    if (s.principal.any) {
      const limited = hasRestrictiveKey(s.conditions, PRINCIPAL_RESTRICTING_KEYS);
      out.push(makeFinding({
        ruleId: "IAM-TRUST-001",
        statement: s,
        title: "Role can be assumed by any AWS principal",
        description: `${s.label} trusts Principal "*"${limited ? ", limited by a condition on the caller's organization, account or ARN" : " with no condition limiting the caller's organization, account or ARN"}.`,
        severity: limited ? "WARNING" : "CRITICAL",
        confidence: limited ? "medium" : "high",
        risk: "Any principal in any AWS account that is allowed to call sts:AssumeRole can obtain this role's permissions.",
        recommendation: "Trust specific accounts or roles, or keep \"*\" only together with aws:PrincipalOrgID or aws:PrincipalArn conditions.",
        references: [REFERENCES.principal],
        evidence: principalEvidence(s, entries.filter((e) => e.value === "*")),
        principals: ["*"],
      }));
    }

    for (const entry of entries.filter((e) => e.type === "Federated")) {
      const host = oidcHost(entry.value);
      if (entry.value.includes(":saml-provider/")) {
        if (!clausesForKey(s.conditions, "SAML:aud").some(isRestrictiveClause)) {
          out.push(makeFinding({
            ruleId: "IAM-TRUST-005", statement: s, subject: entry.value,
            title: "SAML federation without an audience condition",
            description: `${s.label} trusts ${entry.value} without a restrictive SAML:aud condition.`,
            severity: "WARNING", confidence: "medium",
            risk: "Without SAML:aud, assertions issued for another service provider by the same identity provider may be accepted.",
            recommendation: 'Add "StringEquals": {"SAML:aud": "https://signin.aws.amazon.com/saml"} (or your sign-in endpoint).',
            references: [REFERENCES.saml], evidence: principalEvidence(s, [entry]), principals: [entry.value],
          }));
        }
        continue;
      }
      if (host === null) continue;

      const sub = clausesForKey(s.conditions, `${host}:sub`);
      const aud = clausesForKey(s.conditions, `${host}:aud`);
      const isGithub = host.toLowerCase() === GITHUB;
      const isCognito = host.toLowerCase() === "cognito-identity.amazonaws.com";

      if (!isCognito) {
        const verdict: SubVerdict = isGithub
          ? githubSubVerdict(sub)
          : sub.some(isRestrictiveClause)
            ? null
            : { severity: "WARNING", confidence: "medium", why: "has no restrictive condition on the token's sub claim, so any identity the provider issues tokens for can assume the role" };
        if (verdict) {
          out.push(makeFinding({
            ruleId: "IAM-TRUST-002", statement: s, subject: entry.value,
            title: "Web identity trust does not restrict the token subject",
            description: `${s.label} trusts ${host} and ${verdict.why}.`,
            severity: verdict.severity, confidence: verdict.confidence,
            risk: "Tokens issued to other repositories, workloads or users by the same provider can assume this role.",
            recommendation: isGithub
              ? 'Restrict "token.actions.githubusercontent.com:sub" with StringEquals or StringLike to your repository and, ideally, a branch or environment, for example "repo:my-org/my-repo:ref:refs/heads/main".'
              : `Restrict "${host}:sub" to the exact subjects (service accounts, users or workloads) that should assume the role.`,
            references: [REFERENCES.oidc], evidence: principalEvidence(s, [entry]), principals: [entry.value],
          }));
        }
      }

      if (!aud.some(isRestrictiveClause)) {
        out.push(makeFinding({
          ruleId: "IAM-TRUST-003", statement: s, subject: entry.value,
          title: "Web identity trust does not restrict the token audience",
          description: `${s.label} trusts ${host} without a restrictive "${host}:aud" condition.${isCognito ? " For Amazon Cognito, aud is the identity pool ID; without it, identities from any identity pool can assume the role." : ""}`,
          severity: isCognito ? "CRITICAL" : "WARNING",
          confidence: isCognito ? "high" : isGithub ? "low" : "medium",
          risk: "Tokens the provider issued for other audiences may be accepted.",
          recommendation: isGithub
            ? 'Add "StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}.'
            : `Add a StringEquals condition on "${host}:aud" with the expected audience.`,
          references: [REFERENCES.oidc], evidence: principalEvidence(s, [entry]), principals: [entry.value],
        }));
      }
    }

    const roots = entries.filter((e) => e.type === "AWS" && isAccountRoot(e.value));
    if (roots.length && !hasRestrictiveKey(s.conditions, TRUST_RESTRICTING_KEYS)) {
      out.push(makeFinding({
        ruleId: "IAM-TRUST-004", statement: s,
        title: "Role trusts an entire account with no condition",
        description: `${s.label} trusts ${listText(roots.map((e) => e.value))} with no sts:ExternalId, MFA, organization or principal condition.`,
        severity: "WARNING", confidence: "medium",
        risk: "Every principal in that account whose own policies allow sts:AssumeRole can assume this role; for a third-party account, this also opens the confused-deputy problem.",
        recommendation: "Trust the specific role ARN that needs access, and for third parties require sts:ExternalId.",
        references: [REFERENCES.externalId, REFERENCES.confusedDeputy],
        evidence: principalEvidence(s, roots), principals: roots.map((e) => e.value),
      }));
    }

    const services = entries.filter((e) => e.type === "Service" && !COMPUTE_SERVICE_PRINCIPALS.has(e.value.toLowerCase()));
    const sourceLimited = (s.conditions ?? []).some(
      (c) => (c.keyLower === "aws:sourcearn" || c.keyLower === "aws:sourceaccount" || c.keyLower === "aws:sourceorgid") && isRestrictiveClause(c)
    );
    if (services.length && !sourceLimited) {
      out.push(makeFinding({
        ruleId: "IAM-TRUST-006", statement: s,
        title: "Service trust without a source condition",
        description: `${s.label} trusts ${listText(services.map((e) => e.value))} without an aws:SourceArn or aws:SourceAccount condition.`,
        severity: "WARNING", confidence: "low",
        risk: "If the service can act for other customers' resources, another account could cause the service to use this role (the confused-deputy problem).",
        recommendation: "Add aws:SourceAccount and, where the service supports it, aws:SourceArn conditions naming your account and resource.",
        references: [REFERENCES.confusedDeputy],
        evidence: principalEvidence(s, services), principals: services.map((e) => e.value),
      }));
    }
  }
  return out;
}

export function principalFindings(ctx: RuleContext): IamFinding[] {
  return [...publicFindings(ctx), ...crossAccountFindings(ctx), ...trustFindings(ctx)];
}
