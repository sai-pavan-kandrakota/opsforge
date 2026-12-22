// Condition blocks that look restrictive but are not.
import { ConditionClause, SECURITY_KEYS } from "../conditions";
import { IamFinding, makeFinding, REFERENCES } from "../findings";
import type { NormStatement } from "../policyModel";
import { RuleContext } from "./common";

const NEGATED = (op: string) => op.includes("not");

function evidence(s: NormStatement, clause: ConditionClause) {
  return [{ statementIndex: s.index, sid: s.sid, line: clause.line, path: `${s.path}.Condition.${clause.operator}.${clause.key}`, excerpt: `${clause.operator} ${clause.key}` }];
}

export function conditionFindings(ctx: RuleContext): IamFinding[] {
  const out: IamFinding[] = [];
  for (const s of ctx.model.statements) {
    if (s.effect !== "allow") continue;
    for (const clause of s.conditions ?? []) {
      const subject = `${clause.operator}/${clause.key}`;

      if (clause.setOperator === "forallvalues" && !NEGATED(clause.baseOperator) && clause.baseOperator !== "null") {
        out.push(makeFinding({
          ruleId: "IAM-COND-001",
          statement: s,
          subject,
          title: "ForAllValues condition passes when the key is missing",
          description: `${s.label} uses ${clause.operator} on ${clause.key} in an Allow statement. ForAllValues is true when the request carries no values for the key, so requests without it are allowed.`,
          severity: "WARNING",
          confidence: "medium",
          risk: "The Allow applies to requests the condition was meant to exclude.",
          recommendation: `Add a Null condition requiring ${clause.key} to be present ("Null": {"${clause.key}": "false"}), or use ForAnyValue if any one match should be enough.`,
          references: [REFERENCES.multivalued],
          evidence: evidence(s, clause),
        }));
      }

      if (clause.ifExists && SECURITY_KEYS.has(clause.keyLower) && !NEGATED(clause.baseOperator)) {
        out.push(makeFinding({
          ruleId: "IAM-COND-002",
          statement: s,
          subject,
          title: "IfExists on a security condition",
          description: `${s.label} uses ${clause.operator} on ${clause.key} in an Allow statement. The check is skipped for requests that do not include ${clause.key}, so they are allowed.`,
          severity: "WARNING",
          confidence: "medium",
          risk: "Requests from contexts that do not set the key (other services, other networks, other authentication paths) bypass the restriction.",
          recommendation: `Use the operator without IfExists so a missing ${clause.key} fails the condition.`,
          references: [REFERENCES.conditionOperators],
          evidence: evidence(s, clause),
        }));
      }

      const patternOperator = clause.baseOperator === "stringlike" || clause.baseOperator === "arnlike";
      if (patternOperator && clause.values.length > 0 && clause.values.some((v) => v.trim() === "*")) {
        out.push(makeFinding({
          ruleId: "IAM-COND-003",
          statement: s,
          subject,
          title: 'Condition value "*" matches everything',
          description: `${s.label} compares ${clause.key} with "*" using ${clause.operator}, which matches any value, so this condition does not restrict the Allow beyond requiring the key to exist.`,
          severity: "WARNING",
          confidence: "low",
          risk: "A condition that appears restrictive in review does not limit access.",
          recommendation: `Replace "*" with the specific values ${clause.key} should have.`,
          references: [REFERENCES.conditionOperators],
          evidence: evidence(s, clause),
        }));
      }
    }
  }
  return out;
}
