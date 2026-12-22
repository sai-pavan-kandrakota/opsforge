// How broad each Allow statement is: administrator-equivalent grants,
// wildcard actions and resources, many-service write access, and actions
// the catalog cannot classify.
import {
  ACCESS_LEVEL_RANK, ADMIN_EQUIVALENT_SERVICES, CODE_EXECUTION_ACTIONS, CREDENTIAL_ACTIONS, DATA_READ_ACTIONS,
  DEFENSE_EVASION_ACTIONS, EXPOSURE_ACTIONS, PRIVESC_POLICY_ACTIONS, SECRET_READ_ACTIONS,
} from "../actionCatalog";
import { hasAnyRestriction } from "../conditions";
import { IamFinding, makeFinding, REFERENCES, statementEvidence } from "../findings";
import { denyOutcome, describeDenies, Grant } from "../grants";
import { listText, resourceValues, RuleContext, SCOPE_WORDS } from "./common";

const ELEVATED = new Set(["write", "permissions", "tagging"]);

// Actions other rules already report on their own terms when the resource
// is "*"; listing them again as generic write access would only repeat.
const REPORTED_ELSEWHERE = new Set([
  ...PRIVESC_POLICY_ACTIONS, ...CREDENTIAL_ACTIONS, ...CODE_EXECUTION_ACTIONS, ...DEFENSE_EVASION_ACTIONS,
  ...EXPOSURE_ACTIONS, ...SECRET_READ_ACTIONS, ...DATA_READ_ACTIONS, "iam:passrole", "sts:assumerole",
]);

function adminFindings(ctx: RuleContext, grant: Grant): IamFinding[] {
  const s = grant.statement;
  const out: IamFinding[] = [];
  const conditioned = hasAnyRestriction(s.conditions);

  const all = grant.actions.find((a) => a.kind === "all");
  if (all && ctx.model.type === "identity" && grant.scope === "any") {
    const deny = denyOutcome(ctx.model, grant, "*");
    const base = {
      ruleId: "IAM-ADMIN-001",
      statement: s,
      title: "Administrator access: all actions on all resources",
      evidence: statementEvidence(s, [all.located, ...grant.resources]),
      actions: ["*"],
      resources: resourceValues(grant),
      references: [REFERENCES.bestPractices, REFERENCES.evaluation],
    };
    if (deny.kind === "full") {
      out.push(makeFinding({ ...base, title: `${base.title}: blocked by an explicit Deny`, severity: "PASS", confidence: "high", risk: "", recommendation: "",
        description: `${s.label} allows every action on every resource, but ${describeDenies(deny.by)} denies the same unconditionally.` }));
    } else {
      out.push(makeFinding({
        ...base,
        severity: conditioned ? "WARNING" : "CRITICAL",
        confidence: conditioned || deny.kind === "partial" ? "medium" : "high",
        description: `${s.label} allows Action "*" on ${SCOPE_WORDS.any}, which is equivalent to AdministratorAccess.${conditioned ? " A Condition narrows when it applies, so it is rated WARNING rather than CRITICAL." : ""}${deny.kind === "partial" ? ` ${describeDenies(deny.by)} restricts part of it.` : ""}`,
        risk: "Any principal with this policy can do anything in the account, including creating new administrators, reading all data, and disabling logging.",
        recommendation: "Replace the statement with the specific actions and resources the workload needs. If full administration is genuinely required, keep it on a small number of break-glass roles protected by MFA conditions.",
      }));
    }
  } else if (all && !(ctx.model.type === "resource" && s.principal !== null)) {
    // In a resource-based policy, a grant to named principals is rated by
    // IAM-RESPOL-001, which weighs who receives it.
    out.push(makeFinding({
      ruleId: "IAM-WILD-001",
      statement: s,
      title: 'Wildcard Action "*"',
      description: `${s.label} allows every AWS action on ${SCOPE_WORDS[grant.scope]}${ctx.model.type === "identity" ? "" : " (in a resource-based or trust policy, on the resource the policy is attached to)"}.`,
      severity: "WARNING",
      confidence: "high",
      risk: "Every current and future action on these resources is granted, including deleting them and changing who else can reach them.",
      recommendation: "List the specific actions needed instead of \"*\".",
      references: [REFERENCES.bestPractices],
      evidence: statementEvidence(s, [all.located]),
      actions: ["*"],
      resources: resourceValues(grant),
    }));
  }

  if (s.effect === "allow" && s.notAction !== null && s.notAction.length > 0) {
    const critical = ctx.model.type === "identity" && grant.scope === "any" && !conditioned;
    out.push(makeFinding({
      ruleId: "IAM-ADMIN-002",
      statement: s,
      title: "Allow with NotAction grants everything not listed",
      description: `${s.label} uses NotAction, so it allows every action except ${listText(s.notAction.map((a) => a.value))}, on ${SCOPE_WORDS[grant.scope]}.`,
      severity: critical ? "CRITICAL" : "WARNING",
      confidence: critical ? "high" : "medium",
      risk: "NotAction under Allow grants every action AWS has or will add, other than those listed. Combined with broad resources it is close to administrator access.",
      recommendation: "Use an explicit Action allow-list. Keep NotAction for Deny statements.",
      references: [REFERENCES.notAction],
      evidence: statementEvidence(s, s.notAction),
      actions: s.notAction.map((a) => a.value),
      resources: resourceValues(grant),
    }));
  }

  if (s.effect === "allow" && s.notResource !== null && s.notResource.length > 0) {
    const sweeping = grant.actions.some((a) => a.kind === "all" || (a.kind === "service" && ADMIN_EQUIVALENT_SERVICES.has(a.service ?? "")));
    const critical = ctx.model.type === "identity" && sweeping && !conditioned;
    out.push(makeFinding({
      ruleId: "IAM-ADMIN-003",
      statement: s,
      title: "Allow with NotResource grants every resource not listed",
      description: `${s.label} uses NotResource, so it applies to every resource except ${listText(s.notResource.map((r) => r.value))}.`,
      severity: critical ? "CRITICAL" : "WARNING",
      confidence: critical ? "high" : "medium",
      risk: "NotResource under Allow covers every resource AWS has or will create other than those listed.",
      recommendation: "Use an explicit Resource list. Keep NotResource for Deny statements.",
      references: [REFERENCES.notResource],
      evidence: statementEvidence(s, s.notResource),
      actions: (s.action ?? []).map((a) => a.value),
      resources: s.notResource.map((r) => r.value),
    }));
  }
  return out;
}

function wildcardFindings(ctx: RuleContext, grant: Grant): IamFinding[] {
  if (ctx.model.type !== "identity") return [];
  const s = grant.statement;
  const out: IamFinding[] = [];
  const conditioned = hasAnyRestriction(s.conditions);

  for (const action of grant.actions) {
    if (action.kind === "service") {
      const service = action.service ?? "";
      const deny = denyOutcome(ctx.model, grant, action.located.value);
      if (deny.kind === "full") continue;
      const adminLike = ADMIN_EQUIVALENT_SERVICES.has(service) && (grant.scope === "any" || grant.scope === "typewide");
      const critical = adminLike && !conditioned;
      out.push(makeFinding({
        ruleId: "IAM-WILD-002",
        statement: s,
        subject: action.located.value,
        title: `Service-wide wildcard "${action.located.value}"`,
        description: `${s.label} allows every ${service} action on ${SCOPE_WORDS[grant.scope]}.${adminLike ? ` For ${service}, that controls identities, credentials or encryption across the account.` : ""}${adminLike && conditioned ? " A Condition narrows when it applies." : ""}`,
        severity: critical ? "CRITICAL" : "WARNING",
        confidence: deny.kind === "partial" ? "medium" : "high",
        risk: adminLike
          ? `Full ${service} access on broad resources lets a principal grant itself or others more access.`
          : `Every current and future ${service} action is granted, including deletion and configuration changes.`,
        recommendation: `List the specific ${service} actions the workload calls, and scope Resource to the ARNs it uses.`,
        references: [REFERENCES.bestPractices, REFERENCES.serviceAuthorization],
        evidence: statementEvidence(s, [action.located]),
        actions: [action.located.value],
        resources: resourceValues(grant),
      }));
    }

    if (action.kind === "pattern") {
      const elevated = action.matches.filter((m) => ELEVATED.has(m.level));
      const open = elevated.filter((m) => denyOutcome(ctx.model, grant, m.name).kind !== "full");
      if (open.length === 0) continue;
      out.push(makeFinding({
        ruleId: "IAM-WILD-003",
        statement: s,
        subject: action.located.value,
        title: `Wildcard action pattern "${action.located.value}" includes write or permission actions`,
        description: `"${action.located.value}" in ${s.label} matches ${open.length} catalogued write, tagging or permissions-management action(s), such as ${listText(open.map((m) => m.name), 5)}. The catalog is not exhaustive, so the pattern may match more.`,
        severity: "WARNING",
        confidence: "medium",
        risk: "A wildcard pattern grants every matching action, including ones AWS adds later.",
        recommendation: "List the exact actions needed instead of a wildcard pattern.",
        references: [REFERENCES.serviceAuthorization],
        evidence: statementEvidence(s, [action.located]),
        actions: [action.located.value],
        resources: resourceValues(grant),
      }));
    }
  }

  if (grant.scope === "any" && !grant.actions.some((a) => a.kind === "all")) {
    const writes = new Map<string, string>();
    for (const action of grant.actions) {
      if (action.kind !== "concrete" && action.kind !== "pattern") continue;
      for (const match of action.matches) {
        const lower = match.name.toLowerCase();
        if (!ELEVATED.has(match.level) || match.noResourceScope || REPORTED_ELSEWHERE.has(lower)) continue;
        if (denyOutcome(ctx.model, grant, match.name).kind === "full") continue;
        writes.set(lower, match.name);
      }
    }
    if (writes.size > 0) {
      out.push(makeFinding({
        ruleId: "IAM-WILD-004",
        statement: s,
        title: 'Write access on Resource "*"',
        description: `${s.label} allows ${listText([...writes.values()])} on ${SCOPE_WORDS.any}. These actions support resource-level permissions, so they can be scoped to specific ARNs.${conditioned ? " A Condition narrows when this applies." : ""}`,
        severity: "WARNING",
        confidence: conditioned ? "low" : "medium",
        risk: "Write access to every resource of these types widens the impact of a compromised principal or a mistaken call.",
        recommendation: "Scope Resource to the ARNs the workload changes.",
        references: [REFERENCES.bestPractices, REFERENCES.serviceAuthorization],
        evidence: statementEvidence(s, grant.resources),
        actions: [...writes.values()],
        resources: resourceValues(grant),
      }));
    }
  }
  return out;
}

function excessiveFinding(ctx: RuleContext): IamFinding[] {
  if (ctx.model.type !== "identity") return [];
  const services = new Map<string, string[]>();
  for (const grant of ctx.grants) {
    if (grant.scope !== "any" || grant.actions.some((a) => a.kind === "all")) continue;
    for (const action of grant.actions) {
      for (const match of action.matches) {
        if (ACCESS_LEVEL_RANK[match.level] < ACCESS_LEVEL_RANK.write || match.noResourceScope) continue;
        const service = match.name.slice(0, match.name.indexOf(":"));
        services.set(service, [...(services.get(service) ?? []), grant.statement.label]);
      }
    }
  }
  if (services.size < 5) return [];
  return [makeFinding({
    ruleId: "IAM-EXCESS-001",
    title: "Write access across many services on every resource",
    description: `The policy allows write or permissions-management actions on Resource "*" in ${services.size} services: ${listText([...services.keys()].sort(), 12)}.`,
    severity: "WARNING",
    confidence: "low",
    risk: "A single principal with broad write access across many services is hard to review and has a large blast radius if compromised.",
    recommendation: "Split the policy by workload or role, and scope each to the services and resources it uses.",
    references: [REFERENCES.bestPractices],
    actions: [...services.keys()].sort(),
  })];
}

function unclassifiedFindings(ctx: RuleContext, grant: Grant): IamFinding[] {
  const unknown = grant.actions.filter((a) => a.unclassified);
  if (unknown.length === 0) return [];
  const s = grant.statement;
  return [makeFinding({
    ruleId: "IAM-UNCLASS-001",
    statement: s,
    title: "Unclassified actions",
    description: `${s.label} allows ${listText(unknown.map((a) => a.located.value))}, which this analyzer's action catalog does not cover. Their access level and risk were not assessed; they are not assumed to be safe.`,
    severity: "WARNING",
    confidence: "low",
    risk: "Unreviewed actions may include write, permissions-management or data-access calls. A misspelled action also matches nothing, silently changing what the policy does.",
    recommendation: "Check each action against the AWS Service Authorization Reference, confirm the spelling, and confirm the access it grants is intended.",
    references: [REFERENCES.serviceAuthorization],
    evidence: statementEvidence(s, unknown.map((a) => a.located)),
    actions: unknown.map((a) => a.located.value),
    resources: resourceValues(grant),
  })];
}

export function breadthFindings(ctx: RuleContext): IamFinding[] {
  return [
    ...ctx.grants.flatMap((grant) => adminFindings(ctx, grant)),
    ...ctx.grants.flatMap((grant) => wildcardFindings(ctx, grant)),
    ...excessiveFinding(ctx),
    ...ctx.grants.flatMap((grant) => unclassifiedFindings(ctx, grant)),
  ];
}
