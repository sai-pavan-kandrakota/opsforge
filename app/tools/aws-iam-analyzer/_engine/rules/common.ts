import { hasAnyRestriction } from "../conditions";
import { Confidence, IamFinding, makeFinding, Reference, Severity, statementEvidence } from "../findings";
import { denyOutcome, describeDenies, Grant, grantedFrom, ResourceScope } from "../grants";
import type { Located, PolicyModel } from "../policyModel";

export type RuleContext = { model: PolicyModel; grants: Grant[] };

export type Rating = { severity: Severity; confidence: Confidence } | null;

export const lowerConfidence = (confidence: Confidence): Confidence => (confidence === "high" ? "medium" : "low");

// A restrictive condition narrows a grant without removing it: CRITICAL
// becomes WARNING and confidence drops. WARNING stays WARNING.
export function softened(rating: Rating): Rating {
  if (rating === null) return null;
  return { severity: rating.severity === "CRITICAL" ? "WARNING" : rating.severity, confidence: lowerConfidence(rating.confidence) };
}

export const SCOPE_WORDS: Record<ResourceScope, string> = {
  any: 'every resource (Resource "*" or NotResource)',
  typewide: "every resource of that type",
  partial: "a wildcard resource pattern",
  exact: "specific resources",
  none: "no resource element",
};

export function listText(values: string[], max = 8): string {
  const unique = [...new Set(values)];
  return unique.length > max ? `${unique.slice(0, max).join(", ")} and ${unique.length - max} more` : unique.join(", ");
}

export function resourceValues(grant: Grant): string[] {
  return grant.resources.map((r) => r.value);
}

type ActionSetRule = {
  ruleId: string;
  actions: ReadonlySet<string>;
  title: string;
  rate: (grant: Grant, names: string[]) => Rating;
  describe: (grant: Grant, names: string[]) => string;
  risk: string;
  recommendation: string;
  references: Reference[];
  // Whether a restrictive Condition on the statement softens the rating.
  conditionsSoften?: boolean;
};

// Shared shape of the rules that look for specific dangerous actions in
// identity-policy Allow statements, with explicit-Deny handling.
export function runActionSetRule(ctx: RuleContext, rule: ActionSetRule): IamFinding[] {
  if (ctx.model.type !== "identity") return [];
  const findings: IamFinding[] = [];
  for (const grant of ctx.grants) {
    const granted = grantedFrom(grant, rule.actions);
    if (granted.length === 0) continue;

    const open: { name: string; via: Located }[] = [];
    const blockedBy = new Set<ReturnType<typeof denyOutcome>["by"][number]>();
    let partiallyDenied = false;
    for (const item of granted) {
      const outcome = denyOutcome(ctx.model, grant, item.name);
      if (outcome.kind === "full") outcome.by.forEach((s) => blockedBy.add(s));
      else {
        if (outcome.kind === "partial") partiallyDenied = true;
        open.push(item);
      }
    }
    const evidenceFor = (items: { via: Located }[]) =>
      statementEvidence(grant.statement, [...new Map(items.map((i) => [i.via.path, i.via])).values()]);

    if (open.length === 0) {
      findings.push(
        makeFinding({
          ruleId: rule.ruleId,
          statement: grant.statement,
          title: `${rule.title}: blocked by an explicit Deny`,
          description: `${grant.statement.label} allows ${listText(granted.map((g) => g.name))}, but every one of them is denied unconditionally by ${describeDenies([...blockedBy])}.`,
          severity: "PASS",
          confidence: "high",
          risk: "",
          recommendation: "",
          references: rule.references,
          evidence: evidenceFor(granted),
          actions: granted.map((g) => g.name),
          resources: resourceValues(grant),
        })
      );
      continue;
    }

    const names = open.map((g) => g.name);
    let rating = rule.rate(grant, names);
    if (rating && rule.conditionsSoften !== false && hasAnyRestriction(grant.statement.conditions)) rating = softened(rating);
    if (rating === null || rating.severity === "PASS") continue;
    const confidence = partiallyDenied ? lowerConfidence(rating.confidence) : rating.confidence;
    const notes = [
      hasAnyRestriction(grant.statement.conditions) ? "The statement has a Condition that narrows when this applies; the rating was lowered for it." : "",
      partiallyDenied ? "A Deny statement covers some of this, but only conditionally or for part of the resources." : "",
    ].filter(Boolean);

    findings.push(
      makeFinding({
        ruleId: rule.ruleId,
        statement: grant.statement,
        title: rule.title,
        description: [rule.describe(grant, names), ...notes].join(" "),
        severity: rating.severity,
        confidence,
        risk: rule.risk,
        recommendation: rule.recommendation,
        references: rule.references,
        evidence: evidenceFor(open),
        actions: names,
        resources: resourceValues(grant),
      })
    );
  }
  return findings;
}

export function byScope(scope: ResourceScope, table: Partial<Record<ResourceScope, Rating>>): Rating {
  return table[scope] ?? null;
}
