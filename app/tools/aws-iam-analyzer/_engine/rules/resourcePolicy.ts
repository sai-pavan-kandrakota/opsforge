// Breadth of what a resource-based policy grants to the principals it names
// (Principal "*" is rated by IAM-PUBLIC-001 instead).
//
// Explicit lists of read or write actions are the normal way to share a
// resource and are not reported here. What is reported is broad access: a
// wildcard that reaches write actions, or any grant that reaches
// permissions management (changing the resource's own policy, ACLs or
// grants), which lets the holder hand the resource to anyone.
import { ACCESS_LEVEL_RANK, AccessLevel } from "../actionCatalog";
import { hasAnyRestriction } from "../conditions";
import { Confidence, IamFinding, makeFinding, REFERENCES, Severity } from "../findings";
import { ActionGrant, denyOutcome, describeDenies } from "../grants";
import { hasWildcard } from "../wildcard";
import type { NormStatement, PrincipalEntry } from "../policyModel";
import { listText, lowerConfidence, resourceValues, RuleContext, SCOPE_WORDS, softened } from "./common";
import { accountOf, isAccountRoot, ownAccounts } from "./principals";

type Level = AccessLevel | "full";
const RANK: Record<Level, number> = { ...ACCESS_LEVEL_RANK, full: 5 };
type Relation = "external" | "unknown" | "service" | "same";
const RELATION_RANK: Record<Relation, number> = { same: 0, service: 1, unknown: 2, external: 3 };

const RELATION_WORDS: Record<Relation, string> = {
  external: "a principal in another AWS account",
  unknown: "a principal whose account could not be compared with the resource owner's (this policy's Resource ARNs carry no account ID)",
  service: "an AWS service",
  same: "a principal in the resource owner's account",
};

const LEVEL_WORDS: Record<Level, string> = {
  full: "every action on the resource",
  permissions: "permissions management (changing who else can access the resource)",
  write: "write access",
  tagging: "tagging access",
  read: "read access",
  list: "list access",
};

// The AWS default KMS key policy statement: the owning account's root with
// kms:* on the key ("Resource": "*" means this key). It delegates access to
// the account's own IAM policies and is not a broad grant in itself.
function isDefaultKeyPolicyStatement(s: NormStatement): boolean {
  const entries = s.principal?.entries ?? [];
  return (
    entries.length > 0 &&
    entries.every((e) => e.type === "AWS" && isAccountRoot(e.value)) &&
    (s.action ?? []).length === 1 &&
    s.action![0].value.toLowerCase() === "kms:*" &&
    (s.resource ?? []).length > 0 &&
    s.resource!.every((r) => r.value === "*")
  );
}

function isSubPath(resource: string): boolean {
  const parts = resource.split(":");
  if (parts.length < 6 || parts[0] !== "arn") return false;
  const name = parts.slice(5).join(":");
  const slash = name.indexOf("/");
  return slash > 0 && !hasWildcard(name.slice(0, slash)) && name.slice(slash + 1) !== "*" && name.slice(slash + 1) !== "";
}

function levelOf(action: ActionGrant): Level | null {
  if (action.kind === "all") return "full";
  let top: Level | null = null;
  for (const match of action.matches) if (top === null || RANK[match.level] > RANK[top]) top = match.level;
  return top;
}

function relationOf(entry: PrincipalEntry, own: Set<string>): Relation {
  if (entry.type === "Service") return "service";
  if (entry.type !== "AWS") return "unknown";
  if (hasWildcard(entry.value)) return "external";
  const account = accountOf(entry.value);
  if (account === null || own.size === 0) return "unknown";
  return own.has(account) ? "same" : "external";
}

function rate(level: Level, relation: Relation): { severity: Severity; confidence: Confidence } {
  if (RANK[level] >= RANK.permissions) {
    if (relation === "external") return { severity: "CRITICAL", confidence: "high" };
    return { severity: "WARNING", confidence: relation === "same" ? "high" : "medium" };
  }
  if (relation === "external") return { severity: "WARNING", confidence: "high" };
  return { severity: "WARNING", confidence: relation === "same" ? "low" : "medium" };
}

export function resourcePolicyFindings(ctx: RuleContext): IamFinding[] {
  if (ctx.model.type !== "resource") return [];
  const own = ownAccounts(ctx);
  const out: IamFinding[] = [];

  for (const grant of ctx.grants) {
    const s = grant.statement;
    if (s.principal === null || s.principal.any || s.notAction !== null || isDefaultKeyPolicyStatement(s)) continue;

    // The grants this rule is about: wildcards reaching beyond reading, and
    // anything reaching permissions management.
    const relevant = grant.actions
      .map((action) => ({ action, level: levelOf(action) }))
      .filter(({ action, level }) => {
        if (level === null) return false; // unclassified: IAM-UNCLASS-001 reports it
        const wildcard = action.kind !== "concrete";
        return (wildcard && RANK[level] >= RANK.tagging) || RANK[level] >= RANK.permissions;
      });
    if (relevant.length === 0) continue;

    const blockedBy = new Set<NormStatement>();
    let partiallyDenied = false;
    const open = relevant.filter(({ action }) => {
      const outcome = denyOutcome(ctx.model, grant, action.located.value);
      if (outcome.kind === "full") {
        outcome.by.forEach((d) => blockedBy.add(d));
        return false;
      }
      if (outcome.kind === "partial") partiallyDenied = true;
      return true;
    });

    const principals = s.principal.entries;
    const evidence = [...open, ...(open.length ? [] : relevant)].map(({ action }) => ({
      statementIndex: s.index, sid: s.sid, line: action.located.line, path: action.located.path, excerpt: action.located.value,
    }));
    const base = {
      ruleId: "IAM-RESPOL-001",
      statement: s,
      references: [REFERENCES.principal, REFERENCES.evaluation],
      evidence,
      actions: (open.length ? open : relevant).map(({ action }) => action.located.value),
      resources: resourceValues(grant),
      principals: principals.map((e) => e.value),
    };

    if (open.length === 0) {
      out.push(makeFinding({
        ...base,
        title: "Broad resource-policy grant: blocked by an explicit Deny",
        description: `${s.label} grants ${listText(base.actions)} to ${listText(base.principals)}, but ${describeDenies([...blockedBy])} denies it unconditionally.`,
        severity: "PASS", confidence: "high", risk: "", recommendation: "",
      }));
      continue;
    }

    const level = open.reduce<Level>((top, { level: l }) => (RANK[l!] > RANK[top] ? l! : top), "list");
    const relation = principals
      .map((e) => relationOf(e, own))
      .reduce<Relation>((worst, r) => (RELATION_RANK[r] > RELATION_RANK[worst] ? r : worst), "same");
    let rating: ReturnType<typeof rate> | null = rate(level, relation);

    // A resource-based policy is attached to one resource, so an exact ARN is
    // usually that whole resource. Only a sub-path (for example an S3
    // object prefix such as bucket/uploads/*) is narrower than the resource.
    const narrow = grant.resources.length > 0 && s.notResource === null && grant.resources.every((r) => isSubPath(r.value));
    if (narrow) rating = { ...rating, confidence: lowerConfidence(rating.confidence) };
    const conditioned = hasAnyRestriction(s.conditions);
    if (conditioned) rating = softened(rating);
    if (partiallyDenied && rating) rating = { ...rating, confidence: lowerConfidence(rating.confidence) };
    if (rating === null) continue;

    const examples = open
      .flatMap(({ action }) => (action.kind === "all" ? [] : action.matches))
      .filter((m) => RANK[m.level] >= RANK.permissions)
      .map((m) => m.name);
    const notes = [
      examples.length ? `This includes permissions-management actions such as ${listText(examples, 4)}.` : "",
      narrow ? "It is limited to part of the resource (a path prefix or object), which lowers the confidence of this rating." : "",
      conditioned ? "A Condition narrows when it applies, so the rating was lowered." : "",
      partiallyDenied ? "A Deny statement covers part of it, conditionally or for some resources." : "",
    ].filter(Boolean);

    out.push(makeFinding({
      ...base,
      title:
        level === "full" ? "Resource policy grants full control"
          : level === "permissions" ? "Resource policy grants permissions management"
            : "Resource policy grants broad write access",
      description: `${s.label} grants ${LEVEL_WORDS[level]} through ${listText(base.actions)} on ${SCOPE_WORDS[grant.scope]} to ${listText(base.principals)}, ${RELATION_WORDS[relation]}. ${notes.join(" ")}`.trim(),
      severity: rating.severity,
      confidence: rating.confidence,
      risk:
        RANK[level] >= RANK.permissions
          ? "A principal that can change the resource's policy, ACLs or grants can give the resource to anyone, including the public, and can delete it."
          : "Broad write access lets the principal change or delete everything in the resource, including actions AWS adds later that match the wildcard.",
      recommendation:
        "Grant the principal only the actions it calls, listed explicitly. Keep permissions-management actions (for example s3:PutBucketPolicy or kms:PutKeyPolicy) with the resource owner's administrators, and add conditions such as aws:PrincipalOrgID or aws:SourceVpce where possible.",
    }));
  }
  return out;
}
