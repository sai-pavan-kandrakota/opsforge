import { IamFinding, makeFinding, REFERENCES } from "../findings";
import type { IssueCode, PolicyModel, StructuralIssue } from "../policyModel";

type StructureRule = { ruleId: string; title: string; confidence: "high" | "medium" | "low"; risk: string; recommendation: string };

const RULES: Record<IssueCode, StructureRule> = {
  duplicate_key: {
    ruleId: "IAM-STRUCT-005", title: "Duplicate JSON key", confidence: "high",
    risk: "Different tools resolve duplicate keys differently, so the policy a reviewer approves may not be the policy AWS applies.",
    recommendation: "Keep each key once per object; merge the values into one element.",
  },
  version_missing: {
    ruleId: "IAM-STRUCT-006", title: "Policy Version", confidence: "high",
    risk: "Policy variables are only evaluated under Version 2012-10-17; under the older language they are literal text, which can leave a statement broader or narrower than intended.",
    recommendation: 'Set "Version": "2012-10-17".',
  },
  version_old: {
    ruleId: "IAM-STRUCT-006", title: "Policy Version", confidence: "high",
    risk: "Policy variables are only evaluated under Version 2012-10-17.",
    recommendation: 'Set "Version": "2012-10-17".',
  },
  version_invalid: {
    ruleId: "IAM-STRUCT-006", title: "Policy Version", confidence: "high",
    risk: "AWS rejects a policy with an unknown Version value.",
    recommendation: 'Set "Version": "2012-10-17".',
  },
  effect_missing: {
    ruleId: "IAM-STRUCT-007", title: "Statement Effect", confidence: "high",
    risk: "Without a valid Effect the statement's intent is unclear and AWS rejects the policy.",
    recommendation: 'Give every statement "Effect": "Allow" or "Effect": "Deny".',
  },
  effect_invalid: {
    ruleId: "IAM-STRUCT-007", title: "Statement Effect", confidence: "high",
    risk: "Without a valid Effect the statement's intent is unclear and AWS rejects the policy.",
    recommendation: 'Give every statement "Effect": "Allow" or "Effect": "Deny".',
  },
  effect_case: {
    ruleId: "IAM-STRUCT-007", title: "Statement Effect", confidence: "low",
    risk: "Tools that compare Effect exactly may treat the statement differently from AWS.",
    recommendation: 'Write the value exactly as "Allow" or "Deny".',
  },
  conflicting_elements: {
    ruleId: "IAM-STRUCT-008", title: "Conflicting policy elements", confidence: "high",
    risk: "AWS rejects a statement that combines an element with its Not form; the intended scope cannot be determined.",
    recommendation: "Use either Action or NotAction, Resource or NotResource, Principal or NotPrincipal, never both.",
  },
  missing_element: {
    ruleId: "IAM-STRUCT-009", title: "Missing required element", confidence: "high",
    risk: "AWS rejects statements without their required elements.",
    recommendation: "Add the missing Action and Resource (or their Not forms) to every statement.",
  },
  unknown_element: {
    ruleId: "IAM-STRUCT-010", title: "Unrecognized element or value type", confidence: "high",
    risk: "AWS rejects unknown elements and wrongly typed values; anything skipped here was not analyzed.",
    recommendation: "Use only documented IAM policy elements with string or string-array values.",
  },
  element_case: {
    ruleId: "IAM-STRUCT-010", title: "Unrecognized element or value type", confidence: "low",
    risk: "Element names are documented with exact casing; other tools may skip a mis-cased element.",
    recommendation: "Write element names exactly as documented, for example Action and Resource.",
  },
  wrong_type: {
    ruleId: "IAM-STRUCT-010", title: "Unrecognized element or value type", confidence: "high",
    risk: "AWS rejects unknown elements and wrongly typed values; anything skipped here was not analyzed.",
    recommendation: "Use only documented IAM policy elements with string or string-array values.",
  },
  duplicate_sid: {
    ruleId: "IAM-STRUCT-011", title: "Duplicate Sid", confidence: "high",
    risk: "Sids identify statements in reviews, logs and tooling; duplicates make them ambiguous, and some policy types reject them.",
    recommendation: "Give every statement a unique Sid.",
  },
  malformed_action: {
    ruleId: "IAM-STRUCT-012", title: "Malformed action", confidence: "high",
    risk: "A malformed action matches nothing, so the statement does not do what it appears to do.",
    recommendation: 'Write actions as "service:ActionName", for example "s3:GetObject".',
  },
  principal_placement: {
    ruleId: "IAM-STRUCT-013", title: "Principal or Resource not valid for this policy type", confidence: "medium",
    risk: "AWS rejects identity policies that name a Principal, resource and trust policies that do not, and trust policies with a Resource.",
    recommendation: "Remove Principal from identity-based policies; give every resource-based or trust policy statement a Principal; remove Resource from trust policies.",
  },
  malformed_entry: {
    ruleId: "IAM-STRUCT-014", title: "Malformed statement entry", confidence: "high",
    risk: "Entries that are not statement objects were not analyzed.",
    recommendation: "Make every Statement entry a JSON object.",
  },
};

export const STRUCTURE_RULE_IDS = [...new Set(Object.values(RULES).map((rule) => rule.ruleId))];

export function structureFindings(model: PolicyModel): IamFinding[] {
  return model.issues.map((issue: StructuralIssue) => {
    const rule = RULES[issue.code];
    const statement = issue.statementIndex === null ? null : model.statements.find((s) => s.index === issue.statementIndex) ?? null;
    return makeFinding({
      ruleId: rule.ruleId,
      statement,
      subject: `${issue.code}@${issue.path}`,
      title: rule.title,
      description: issue.message,
      severity: "WARNING",
      confidence: rule.confidence,
      risk: rule.risk,
      recommendation: rule.recommendation,
      references: [issue.code.startsWith("version") ? REFERENCES.version : REFERENCES.grammar],
      evidence: [{ statementIndex: issue.statementIndex, sid: statement?.sid ?? null, line: issue.line, path: issue.path, excerpt: "" }],
    });
  });
}

// Problems that stop analysis: there is no policy to evaluate.
export function fatalFinding(
  ruleId: "IAM-STRUCT-001" | "IAM-STRUCT-002" | "IAM-STRUCT-003" | "IAM-STRUCT-004",
  description: string,
  line: number | null
): IamFinding {
  const titles = {
    "IAM-STRUCT-001": "Empty input",
    "IAM-STRUCT-002": "Invalid JSON",
    "IAM-STRUCT-003": "Input limits exceeded",
    "IAM-STRUCT-004": "No analyzable Statement",
  };
  return makeFinding({
    ruleId,
    title: titles[ruleId],
    description,
    severity: "CRITICAL",
    confidence: "high",
    risk: "The policy could not be analyzed, so none of its permissions were reviewed.",
    recommendation:
      ruleId === "IAM-STRUCT-001"
        ? "Paste an IAM policy JSON document."
        : ruleId === "IAM-STRUCT-003"
          ? "Analyze a smaller document; AWS policies are far below these limits."
          : "Fix the document so it is valid JSON with a Statement object or array, then analyze it again.",
    references: [REFERENCES.grammar],
    evidence: line === null ? [] : [{ statementIndex: null, sid: null, line, path: "", excerpt: "" }],
  });
}
