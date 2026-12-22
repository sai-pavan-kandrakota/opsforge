// AWS IAM policy analyzer: a pure, deterministic function of the policy
// text. It makes no network calls, reads no AWS credentials, keeps no
// state between calls, and never throws.
import { finalizeFindings, IamFinding, makeFinding, passFinding, REFERENCES, RuleFamily } from "./findings";
import { allowGrants } from "./grants";
import { parsePolicyJson } from "./parsePolicy";
import { buildPolicyModel, PolicyType } from "./policyModel";
import { breadthFindings } from "./rules/breadth";
import { RuleContext } from "./rules/common";
import { conditionFindings } from "./rules/conditionRules";
import { dangerousFindings } from "./rules/dangerous";
import { principalFindings } from "./rules/principals";
import { privescFindings } from "./rules/privesc";
import { resourcePolicyFindings } from "./rules/resourcePolicy";
import { fatalFinding, structureFindings } from "./rules/structure";

export type { IamFinding } from "./findings";
export type { PolicyType } from "./policyModel";

// Shown with every result. The analyzer judges one document as written.
export const ANALYSIS_SCOPE_NOTE =
  "This analyzer reviews a single policy document as written. It does not determine effective AWS permissions: " +
  "those also depend on every other identity and resource policy that applies, service control policies, resource " +
  "control policies, permissions boundaries, session policies, ACLs, and AWS's policy evaluation logic, none of " +
  "which are modeled here. Its action catalog is curated and incomplete; actions it does not know are reported as " +
  "unclassified, not assumed safe. Findings are heuristics to support a review, not a guarantee that a policy is " +
  "safe or unsafe.";

// Every rule ID the analyzer can emit (family PASS entries use the bare
// family name, for example "IAM-ADMIN").
export const RULE_IDS = [
  "IAM-STRUCT-001", "IAM-STRUCT-002", "IAM-STRUCT-003", "IAM-STRUCT-004", "IAM-STRUCT-005", "IAM-STRUCT-006",
  "IAM-STRUCT-007", "IAM-STRUCT-008", "IAM-STRUCT-009", "IAM-STRUCT-010", "IAM-STRUCT-011", "IAM-STRUCT-012",
  "IAM-STRUCT-013", "IAM-STRUCT-014", "IAM-STRUCT-099",
  "IAM-ADMIN-001", "IAM-ADMIN-002", "IAM-ADMIN-003",
  "IAM-WILD-001", "IAM-WILD-002", "IAM-WILD-003", "IAM-WILD-004",
  "IAM-PRIVESC-001", "IAM-PRIVESC-002", "IAM-PRIVESC-003", "IAM-PRIVESC-004", "IAM-PRIVESC-005",
  "IAM-DANGER-001", "IAM-DANGER-002",
  "IAM-SENS-001", "IAM-SENS-002",
  "IAM-EXCESS-001",
  "IAM-COND-001", "IAM-COND-002", "IAM-COND-003",
  "IAM-XACCT-001", "IAM-XACCT-002",
  "IAM-TRUST-001", "IAM-TRUST-002", "IAM-TRUST-003", "IAM-TRUST-004", "IAM-TRUST-005", "IAM-TRUST-006",
  "IAM-PUBLIC-001", "IAM-PUBLIC-002",
  "IAM-RESPOL-001",
  "IAM-UNCLASS-001",
] as const;

export type AnalysisResult = {
  findings: IamFinding[];
  policyType: PolicyType | null;
  detectedPolicyType: PolicyType | null;
  statementCount: number;
};

export type AnalyzeOptions = { policyType?: PolicyType | "auto" };

const FAMILY_PASS: Record<Exclude<RuleFamily, "IAM-STRUCT">, [string, string]> = {
  "IAM-ADMIN": ["Administrator-equivalent access", "No Allow statement grants all actions on all resources, or uses NotAction or NotResource."],
  "IAM-WILD": ["Wildcard actions and resources", "No service-wide wildcards, wildcard write patterns, or scopable write actions on Resource \"*\" were found."],
  "IAM-PRIVESC": ["Privilege escalation", "No known privilege-escalation action or combination was found among the catalogued actions."],
  "IAM-DANGER": ["Dangerous actions", "No catalogued action that disables logging or detection, or changes who can access resources, was found."],
  "IAM-SENS": ["Sensitive data access", "No broad reads of secrets, parameters, keys, or stored data were found."],
  "IAM-EXCESS": ["Excessive permissions", "Write access on Resource \"*\" does not span many services."],
  "IAM-COND": ["Condition logic", "No ForAllValues, IfExists or match-everything condition pitfalls were found in Allow statements."],
  "IAM-XACCT": ["Cross-account access", "No principal from an account other than the resources' own, and no wildcard principal ARN, was found."],
  "IAM-TRUST": ["Trust policy", "No risky trust relationship was found (or this is not a trust policy)."],
  "IAM-PUBLIC": ["Public access", "No Allow statement is open to Principal \"*\" without a limiting condition, and none uses NotPrincipal."],
  "IAM-RESPOL": ["Resource-policy breadth", "No resource-based policy statement grants named principals broad write access or permissions management."],
  "IAM-UNCLASS": ["Action classification", "Every allowed action is in this analyzer's catalog."],
};

function familyOf(ruleId: string): RuleFamily {
  return ruleId.split("-").slice(0, 2).join("-") as RuleFamily;
}

function run(text: string, options: AnalyzeOptions): AnalysisResult {
  const parsed = parsePolicyJson(text);
  if (!parsed.ok) {
    const ruleId =
      parsed.reason === "empty" ? "IAM-STRUCT-001" : parsed.reason === "syntax" ? "IAM-STRUCT-002" : "IAM-STRUCT-003";
    const where = parsed.position ? ` (line ${parsed.position.line}, column ${parsed.position.column})` : "";
    return {
      findings: [fatalFinding(ruleId, `${parsed.message}${where}`, parsed.position?.line ?? null)],
      policyType: null,
      detectedPolicyType: null,
      statementCount: 0,
    };
  }

  const override = options.policyType && options.policyType !== "auto" ? options.policyType : null;
  const model = buildPolicyModel(parsed.root, parsed.duplicateKeys, override);
  if ("fatal" in model) {
    return { findings: [fatalFinding("IAM-STRUCT-004", model.message, model.line)], policyType: null, detectedPolicyType: null, statementCount: 0 };
  }

  const ctx: RuleContext = { model, grants: allowGrants(model) };
  const ruleFindings = [
    ...breadthFindings(ctx),
    ...privescFindings(ctx),
    ...dangerousFindings(ctx),
    ...conditionFindings(ctx),
    ...principalFindings(ctx),
    ...resourcePolicyFindings(ctx),
  ];
  const structural = structureFindings(model);

  const raised = new Set(ruleFindings.filter((f) => f.severity !== "PASS").map((f) => familyOf(f.ruleId)));
  const passes = (Object.keys(FAMILY_PASS) as (keyof typeof FAMILY_PASS)[])
    .filter((family) => !raised.has(family))
    .map((family) => passFinding(family, FAMILY_PASS[family][0], FAMILY_PASS[family][1]));
  if (structural.length === 0) {
    passes.push(passFinding("IAM-STRUCT", "Policy structure", "The document is valid JSON with a recognized IAM policy structure."));
  }

  return {
    findings: finalizeFindings([...structural, ...ruleFindings, ...passes]),
    policyType: model.type,
    detectedPolicyType: model.detectedType,
    statementCount: model.statements.length,
  };
}

export function analyzeIamPolicy(text: string, options: AnalyzeOptions = {}): AnalysisResult {
  try {
    return run(typeof text === "string" ? text : "", options);
  } catch {
    // Not expected (the robustness tests exercise this path's absence), but
    // an analyzer bug must never be presented as a clean result, and must
    // never echo the input.
    return {
      findings: [makeFinding({
        ruleId: "IAM-STRUCT-099",
        title: "Analysis could not be completed",
        description: "The analyzer hit an internal error, so findings may be missing. Treat the policy as unreviewed.",
        severity: "WARNING",
        confidence: "high",
        risk: "Risky permissions may be present but unreported.",
        recommendation: "Review the policy manually.",
        references: [REFERENCES.bestPractices],
      })],
      policyType: null,
      detectedPolicyType: null,
      statementCount: 0,
    };
  }
}
