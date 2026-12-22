// Actions that weaken detection or change who can reach a resource, and
// actions that read secret material or bulk data.
import {
  classifyAction, DATA_READ_ACTIONS, DEFENSE_EVASION_ACTIONS, EXPOSURE_ACTIONS, SECRET_READ_ACTIONS,
} from "../actionCatalog";
import { hasResourceRestriction } from "../conditions";
import { IamFinding, REFERENCES } from "../findings";
import { Grant } from "../grants";
import { byScope, listText, Rating, RuleContext, runActionSetRule, SCOPE_WORDS } from "./common";

// Actions AWS only allows on Resource "*": a "*" there is not a scoping
// choice, so the rating rests on the action itself.
const onlyUnscopable = (names: string[]) => names.every((name) => classifyAction(name)?.noResourceScope === true);

function broadRating(grant: Grant, names: string[]): Rating {
  if ((grant.scope === "any" || grant.scope === "typewide") && !onlyUnscopable(names)) {
    return { severity: "CRITICAL", confidence: "high" };
  }
  return { severity: "WARNING", confidence: grant.scope === "exact" ? "medium" : "high" };
}

export function dangerousFindings(ctx: RuleContext): IamFinding[] {
  const defense = runActionSetRule(ctx, {
    ruleId: "IAM-DANGER-001",
    actions: DEFENSE_EVASION_ACTIONS,
    title: "Can disable logging, detection or data protection",
    rate: broadRating,
    describe: (grant, names) => `${grant.statement.label} allows ${listText(names)} on ${SCOPE_WORDS[grant.scope]}.`,
    risk: "These actions stop audit logging or threat detection, leave an organization, or destroy keys and data, which hides or amplifies an attack.",
    recommendation: "Remove these actions from workload policies, scope any that are required to exact ARNs, and protect them with an organization-level guardrail such as an SCP.",
    references: [REFERENCES.bestPractices],
  });

  const exposure = runActionSetRule(ctx, {
    ruleId: "IAM-DANGER-002",
    actions: EXPOSURE_ACTIONS,
    title: "Can change who else can access resources",
    rate: broadRating,
    describe: (grant, names) => `${grant.statement.label} allows ${listText(names)} on ${SCOPE_WORDS[grant.scope]}.`,
    risk: "Changing resource policies, ACLs, grants or sharing attributes can expose data or keys to other accounts or to the public.",
    recommendation: "Restrict these actions to the specific resources and administrators that need them, and keep S3 Block Public Access enabled at the account level.",
    references: [REFERENCES.s3PublicAccess, REFERENCES.bestPractices],
  });

  const secrets = runActionSetRule(ctx, {
    ruleId: "IAM-SENS-001",
    actions: SECRET_READ_ACTIONS,
    title: "Reads secret material broadly",
    rate: (grant): Rating => {
      const narrowed = hasResourceRestriction(grant.statement.conditions);
      return byScope(grant.scope, {
        any: narrowed ? { severity: "WARNING", confidence: "medium" } : { severity: "CRITICAL", confidence: "high" },
        typewide: narrowed ? { severity: "WARNING", confidence: "medium" } : { severity: "CRITICAL", confidence: "high" },
        partial: { severity: "WARNING", confidence: "low" },
      });
    },
    describe: (grant, names) =>
      `${grant.statement.label} allows ${listText(names)} on ${SCOPE_WORDS[grant.scope]}${hasResourceRestriction(grant.statement.conditions) ? ", narrowed by a resource Condition" : ""}.`,
    risk: "Reading every secret, parameter or key in reach exposes credentials for other systems, so one compromised principal leads to many.",
    recommendation: "Scope Resource to the exact secrets, parameters or keys the workload uses (for example a path prefix you own), or restrict with kms:ViaService or resource-tag conditions.",
    references: [REFERENCES.bestPractices],
  });

  const data = runActionSetRule(ctx, {
    ruleId: "IAM-SENS-002",
    actions: DATA_READ_ACTIONS,
    title: "Reads stored data on every resource",
    rate: (grant): Rating =>
      byScope(grant.scope, { any: { severity: "WARNING", confidence: "medium" }, typewide: { severity: "WARNING", confidence: "medium" } }),
    describe: (grant, names) => `${grant.statement.label} allows ${listText(names)} on ${SCOPE_WORDS[grant.scope]}.`,
    risk: "Reading objects, items or messages in every bucket, table or queue in reach exposes data the workload never needed.",
    recommendation: "Scope Resource to the buckets, tables or queues the workload reads.",
    references: [REFERENCES.bestPractices],
  });

  return [...defense, ...exposure, ...secrets, ...data];
}
