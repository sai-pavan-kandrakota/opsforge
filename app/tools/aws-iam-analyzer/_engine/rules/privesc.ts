// Ways an identity policy can let its holder gain more access than it was
// given: changing policies, minting credentials for others, passing roles to
// new compute, running code on existing compute, assuming any role.
import {
  CODE_EXECUTION_ACTIONS, CREDENTIAL_ACTIONS, PASSROLE_COMPUTE_ACTIONS, PRIVESC_POLICY_ACTIONS,
} from "../actionCatalog";
import { clausesForKey, hasAnyRestriction, isRestrictiveClause } from "../conditions";
import { IamFinding, makeFinding, REFERENCES, statementEvidence } from "../findings";
import { denyOutcome, Grant, grantedFrom } from "../grants";
import { byScope, listText, lowerConfidence, Rating, resourceValues, RuleContext, runActionSetRule, SCOPE_WORDS } from "./common";

const SELF = "${aws:username}";
const USER_TARGETED = new Set([
  "iam:attachuserpolicy", "iam:putuserpolicy", "iam:addusertogroup", "iam:deleteuserpermissionsboundary",
  "iam:putuserpermissionsboundary",
]);

const isSelfScoped = (grant: Grant) =>
  grant.resources.length > 0 && grant.statement.notResource === null && grant.resources.every((r) => r.value.includes(SELF));

function policyChangeRule(ctx: RuleContext): IamFinding[] {
  return runActionSetRule(ctx, {
    ruleId: "IAM-PRIVESC-001",
    actions: PRIVESC_POLICY_ACTIONS,
    title: "Privilege escalation: permission-changing actions",
    rate: (grant, names): Rating => {
      if (isSelfScoped(grant) && names.some((n) => USER_TARGETED.has(n.toLowerCase()))) {
        return { severity: "CRITICAL", confidence: "high" };
      }
      return byScope(grant.scope, {
        any: { severity: "CRITICAL", confidence: "high" },
        typewide: { severity: "CRITICAL", confidence: "high" },
        partial: { severity: "WARNING", confidence: "medium" },
        exact: { severity: "WARNING", confidence: "low" },
      });
    },
    describe: (grant, names) =>
      `${grant.statement.label} allows ${listText(names)} on ${isSelfScoped(grant) ? "the caller's own IAM user" : SCOPE_WORDS[grant.scope]}. Each of these can attach, write or activate a policy, or remove a permissions boundary.`,
    risk: "A principal that can change policies on itself, or on a role it can use, can grant itself administrator access.",
    recommendation: "Remove these actions from workload policies. Where they are needed (for example in an IAM automation role), scope Resource to exact ARNs and restrict which policies can be attached with the iam:PolicyARN condition key, or use permissions boundaries.",
    references: [REFERENCES.bestPractices, REFERENCES.serviceAuthorization],
  });
}

function credentialRule(ctx: RuleContext): IamFinding[] {
  return runActionSetRule(ctx, {
    ruleId: "IAM-PRIVESC-002",
    actions: CREDENTIAL_ACTIONS,
    title: "Privilege escalation: creating credentials for other users",
    rate: (grant): Rating =>
      isSelfScoped(grant)
        ? null
        : byScope(grant.scope, {
            any: { severity: "CRITICAL", confidence: "high" },
            typewide: { severity: "CRITICAL", confidence: "high" },
            partial: { severity: "WARNING", confidence: "medium" },
            exact: { severity: "WARNING", confidence: "low" },
          }),
    describe: (grant, names) => `${grant.statement.label} allows ${listText(names)} on ${SCOPE_WORDS[grant.scope]}, not only on the caller's own user.`,
    risk: "Creating an access key or console password for another IAM user lets the caller sign in as that user, with all of that user's permissions.",
    recommendation: `Scope credential self-service to the caller's own user, for example "arn:aws:iam::*:user/${SELF}", and keep credential administration for other users in a separate, tightly held role.`,
    references: [REFERENCES.bestPractices],
  });
}

function passRoleRule(ctx: RuleContext): IamFinding[] {
  if (ctx.model.type !== "identity") return [];
  const passRole = new Set(["iam:passrole"]);

  // Compute-creating actions granted anywhere in this document.
  const compute = ctx.grants.flatMap((grant) =>
    grantedFrom(grant, PASSROLE_COMPUTE_ACTIONS)
      .filter((item) => denyOutcome(ctx.model, grant, item.name).kind !== "full")
      .map((item) => ({ ...item, statement: grant.statement }))
  );

  const findings: IamFinding[] = [];
  for (const grant of ctx.grants) {
    const granted = grantedFrom(grant, passRole);
    if (granted.length === 0) continue;
    const deny = denyOutcome(ctx.model, grant, "iam:PassRole");
    const s = grant.statement;
    const passedToService = clausesForKey(s.conditions, "iam:PassedToService").some(isRestrictiveClause);
    const conditioned = hasAnyRestriction(s.conditions);
    const evidence = statementEvidence(s, [granted[0].via, ...grant.resources]);

    if (deny.kind === "full") {
      findings.push(makeFinding({
        ruleId: "IAM-PRIVESC-003", statement: s, title: "iam:PassRole: blocked by an explicit Deny", severity: "PASS", confidence: "high",
        description: `${s.label} allows iam:PassRole, but it is denied unconditionally elsewhere in the policy.`, risk: "", recommendation: "",
        references: [REFERENCES.passRole], evidence, actions: ["iam:PassRole"], resources: resourceValues(grant),
      }));
      continue;
    }

    const broad = grant.scope === "any" || grant.scope === "typewide";
    let rating: Rating;
    if (broad) rating = compute.length > 0 ? { severity: "CRITICAL", confidence: "high" } : { severity: "WARNING", confidence: "medium" };
    else if (grant.scope === "partial") rating = { severity: "WARNING", confidence: compute.length > 0 ? "medium" : "low" };
    else rating = passedToService ? null : { severity: "WARNING", confidence: "low" };

    if (rating && conditioned && rating.severity === "CRITICAL") rating = { severity: "WARNING", confidence: "medium" };
    if (rating === null) continue;
    if (deny.kind === "partial") rating = { ...rating, confidence: lowerConfidence(rating.confidence) };

    const computeText = compute.length
      ? ` The policy also allows ${listText(compute.map((c) => c.name), 5)} (in ${listText(compute.map((c) => c.statement.label), 3)}), which create or reconfigure compute that runs as the passed role.`
      : " No compute-creating action was found in this policy, but other policies attached to the same principal may supply one.";
    findings.push(makeFinding({
      ruleId: "IAM-PRIVESC-003",
      statement: s,
      title: "iam:PassRole can hand roles to new compute",
      description: `${s.label} allows iam:PassRole on ${SCOPE_WORDS[grant.scope]}${passedToService ? " with an iam:PassedToService condition" : " without an iam:PassedToService condition"}.${computeText}`,
      severity: rating.severity,
      confidence: rating.confidence,
      risk: "Passing a more privileged role to an EC2 instance, Lambda function or similar service, and then running code there, gives the caller that role's permissions.",
      recommendation: "Limit iam:PassRole to the exact role ARNs the workload deploys with, and add an iam:PassedToService condition naming the service that receives them.",
      references: [REFERENCES.passRole],
      evidence,
      actions: ["iam:PassRole", ...compute.map((c) => c.name)],
      resources: resourceValues(grant),
    }));
  }
  return findings;
}

function codeExecutionRule(ctx: RuleContext): IamFinding[] {
  return runActionSetRule(ctx, {
    ruleId: "IAM-PRIVESC-004",
    actions: CODE_EXECUTION_ACTIONS,
    title: "Code execution on existing compute",
    rate: (grant): Rating =>
      byScope(grant.scope, {
        any: { severity: "CRITICAL", confidence: "high" },
        typewide: { severity: "CRITICAL", confidence: "high" },
        partial: { severity: "WARNING", confidence: "medium" },
        exact: { severity: "WARNING", confidence: "low" },
      }),
    describe: (grant, names) => `${grant.statement.label} allows ${listText(names)} on ${SCOPE_WORDS[grant.scope]}.`,
    risk: "Running commands or replacing code on existing instances, functions, containers or builds lets the caller act with the role that compute already has.",
    recommendation: "Scope these actions to the specific instances, functions or projects the principal manages, and restrict them with resource tags (for example aws:ResourceTag conditions).",
    references: [REFERENCES.bestPractices],
  });
}

function assumeAnyRoleRule(ctx: RuleContext): IamFinding[] {
  return runActionSetRule(ctx, {
    ruleId: "IAM-PRIVESC-005",
    actions: new Set(["sts:assumerole"]),
    title: "sts:AssumeRole on any role",
    rate: (grant): Rating =>
      byScope(grant.scope, { any: { severity: "WARNING", confidence: "medium" }, typewide: { severity: "WARNING", confidence: "medium" } }),
    describe: (grant) => `${grant.statement.label} allows sts:AssumeRole on ${SCOPE_WORDS[grant.scope]}.`,
    risk: "The principal can assume any role whose trust policy trusts it or its account, including roles created later.",
    recommendation: "List the exact role ARNs this principal needs to assume.",
    references: [REFERENCES.bestPractices],
  });
}

export function privescFindings(ctx: RuleContext): IamFinding[] {
  return [...policyChangeRule(ctx), ...credentialRule(ctx), ...passRoleRule(ctx), ...codeExecutionRule(ctx), ...assumeAnyRoleRule(ctx)];
}
