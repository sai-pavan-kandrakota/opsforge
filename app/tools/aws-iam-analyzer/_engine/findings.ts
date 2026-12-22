import type { NormStatement } from "./policyModel";

// Same three levels every OpsForge analyzer uses. How sure the rule is
// travels separately, in `confidence`.
export type Severity = "PASS" | "WARNING" | "CRITICAL";
export type Confidence = "high" | "medium" | "low";

export type Evidence = {
  statementIndex: number | null;
  sid: string | null;
  line: number | null;
  path: string;
  excerpt: string;
};

export type Reference = { label: string; url: string };

export type IamFinding = {
  // Built only from the rule, the statement's Sid (or position when it has
  // none or shares it) and the rule's subject: never from wording, so
  // editing a message never changes an ID.
  id: string;
  ruleId: string;
  title: string;
  description: string;
  severity: Severity;
  confidence: Confidence;
  evidence: Evidence[];
  statement: string | null;
  risk: string;
  recommendation: string;
  actions: string[];
  resources: string[];
  principals: string[];
  references: Reference[];
};

export type RuleFamily =
  | "IAM-STRUCT"
  | "IAM-ADMIN"
  | "IAM-WILD"
  | "IAM-PRIVESC"
  | "IAM-DANGER"
  | "IAM-SENS"
  | "IAM-EXCESS"
  | "IAM-COND"
  | "IAM-XACCT"
  | "IAM-TRUST"
  | "IAM-PUBLIC"
  | "IAM-RESPOL"
  | "IAM-UNCLASS";

const MAX_EXCERPT = 300;

export function excerpt(text: string): string {
  return text.length > MAX_EXCERPT ? `${text.slice(0, MAX_EXCERPT)}…` : text;
}

const DOCS = "https://docs.aws.amazon.com/IAM/latest/UserGuide";
export const REFERENCES = {
  grammar: { label: "IAM JSON policy grammar", url: `${DOCS}/reference_policies_grammar.html` },
  elements: { label: "IAM JSON policy elements reference", url: `${DOCS}/reference_policies_elements.html` },
  version: { label: "IAM JSON policy elements: Version", url: `${DOCS}/reference_policies_elements_version.html` },
  bestPractices: { label: "Security best practices in IAM", url: `${DOCS}/best-practices.html` },
  evaluation: { label: "Policy evaluation logic", url: `${DOCS}/reference_policies_evaluation-logic.html` },
  notAction: { label: "IAM JSON policy elements: NotAction", url: `${DOCS}/reference_policies_elements_notaction.html` },
  notResource: { label: "IAM JSON policy elements: NotResource", url: `${DOCS}/reference_policies_elements_notresource.html` },
  principal: { label: "IAM JSON policy elements: Principal", url: `${DOCS}/reference_policies_elements_principal.html` },
  notPrincipal: { label: "IAM JSON policy elements: NotPrincipal", url: `${DOCS}/reference_policies_elements_notprincipal.html` },
  passRole: { label: "Granting a user permissions to pass a role to an AWS service", url: `${DOCS}/id_roles_use_passrole.html` },
  conditionOperators: { label: "IAM JSON policy elements: Condition operators", url: `${DOCS}/reference_policies_elements_condition_operators.html` },
  multivalued: { label: "Single-valued vs. multivalued context keys", url: `${DOCS}/reference_policies_condition-single-vs-multi-valued-context-keys.html` },
  confusedDeputy: { label: "The confused deputy problem", url: `${DOCS}/confused-deputy.html` },
  externalId: { label: "Access to AWS accounts owned by third parties (external ID)", url: `${DOCS}/id_roles_create_for-user_externalid.html` },
  oidc: { label: "Create a role for OpenID Connect federation", url: `${DOCS}/id_roles_create_for-idp_oidc.html` },
  saml: { label: "Create a role for SAML 2.0 federation", url: `${DOCS}/id_roles_create_for-idp_saml.html` },
  serviceAuthorization: { label: "Service Authorization Reference (actions, resources, and condition keys)", url: "https://docs.aws.amazon.com/service-authorization/latest/reference/reference.html" },
  s3PublicAccess: { label: "Blocking public access to your Amazon S3 storage", url: "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html" },
} satisfies Record<string, Reference>;

export type FindingInput = Omit<IamFinding, "id" | "evidence" | "statement" | "actions" | "resources" | "principals"> & {
  statement?: NormStatement | null;
  subject?: string;
  evidence?: Evidence[];
  actions?: string[];
  resources?: string[];
  principals?: string[];
};

export function makeFinding(input: FindingInput): IamFinding {
  const { statement = null, subject = "", ...rest } = input;
  const scope = statement ? statement.key : "policy";
  const id = [input.ruleId, scope, subject.toLowerCase()].filter(Boolean).join(":");
  return {
    ...rest,
    id,
    statement: statement ? statement.label : null,
    evidence: input.evidence ?? [],
    actions: input.actions ?? [],
    resources: input.resources ?? [],
    principals: input.principals ?? [],
  };
}

export function statementEvidence(statement: NormStatement, located: { value: string; line: number; path: string }[]): Evidence[] {
  return located.map((item) => ({
    statementIndex: statement.index,
    sid: statement.sid,
    line: item.line,
    path: item.path,
    excerpt: excerpt(item.value),
  }));
}

export function passFinding(family: RuleFamily, title: string, description: string): IamFinding {
  return {
    id: `${family}:pass`,
    ruleId: family,
    title,
    description,
    severity: "PASS",
    confidence: "high",
    evidence: [],
    statement: null,
    risk: "",
    recommendation: "",
    actions: [],
    resources: [],
    principals: [],
    references: [],
  };
}

const SEVERITY_RANK: Record<Severity, number> = { CRITICAL: 0, WARNING: 1, PASS: 2 };
const CONFIDENCE_RANK: Record<Confidence, number> = { high: 0, medium: 1, low: 2 };

export function strongerSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_RANK[a] <= SEVERITY_RANK[b] ? a : b;
}

function firstStatementIndex(finding: IamFinding): number {
  const indexes = finding.evidence.map((e) => e.statementIndex).filter((i): i is number => i !== null);
  return indexes.length ? Math.min(...indexes) : -1;
}

const compareText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

// Merges findings that share an ID (the same rule firing twice on the same
// statement and subject) and returns them in one fixed order.
export function finalizeFindings(findings: IamFinding[]): IamFinding[] {
  const byId = new Map<string, IamFinding>();
  for (const finding of findings) {
    const existing = byId.get(finding.id);
    if (!existing) {
      byId.set(finding.id, { ...finding });
      continue;
    }
    const keepNew = SEVERITY_RANK[finding.severity] < SEVERITY_RANK[existing.severity];
    const base = keepNew ? finding : existing;
    byId.set(finding.id, {
      ...base,
      confidence: CONFIDENCE_RANK[finding.confidence] < CONFIDENCE_RANK[existing.confidence] ? finding.confidence : existing.confidence,
      evidence: [...existing.evidence, ...finding.evidence],
      actions: [...new Set([...existing.actions, ...finding.actions])],
      resources: [...new Set([...existing.resources, ...finding.resources])],
      principals: [...new Set([...existing.principals, ...finding.principals])],
    });
  }
  return [...byId.values()].sort(
    (a, b) =>
      SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
      firstStatementIndex(a) - firstStatementIndex(b) ||
      compareText(a.ruleId, b.ruleId) ||
      compareText(a.id, b.id)
  );
}
