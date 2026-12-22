// What each Allow statement grants, expressed against the action catalog,
// and whether an explicit Deny in the same document takes it back.
import { CatalogAction, catalogActions, classifyAction, classifyPatternByPrefix, KNOWN_SERVICES } from "./actionCatalog";
import { globCovers, globMatches, hasWildcard } from "./wildcard";
import type { Located, NormStatement, PolicyModel } from "./policyModel";

export type ActionGrant = {
  located: Located;
  kind: "all" | "service" | "pattern" | "concrete";
  service: string | null;
  matches: CatalogAction[];
  unclassified: boolean;
};

// "any": Resource "*", a NotResource exclusion list, or no resource element
//        at all in an identity or resource policy.
// "typewide": every resource of one type, e.g. arn:aws:iam::123456789012:role/*.
// "partial": some other wildcard, e.g. arn:aws:s3:::logs-*.
// "exact": no wildcard.
// "none": trust policies, which have no Resource.
export type ResourceScope = "any" | "typewide" | "partial" | "exact" | "none";

export type Grant = {
  statement: NormStatement;
  actions: ActionGrant[];
  scope: ResourceScope;
  resources: Located[];
};

const ALL_CATALOG = catalogActions();

// Policy variables such as ${aws:username} are not wildcards.
function withoutVariables(value: string): string {
  let result = "";
  let i = 0;
  while (i < value.length) {
    if (value[i] === "$" && value[i + 1] === "{") {
      const end = value.indexOf("}", i + 2);
      if (end !== -1) {
        result += "v";
        i = end + 1;
        continue;
      }
    }
    result += value[i];
    i += 1;
  }
  return result;
}

// Resource types whose ARN ends in "<type>/<name>" or "<type>:<name>", so
// "<type>/*" means every resource of that type in the account. Other
// services put a container name there instead (s3:::bucket/*), which is
// narrower, so they are only "typewide" when the whole name is "*".
const TYPED_RESOURCES: Record<string, string[]> = {
  iam: ["user", "role", "group", "policy", "instance-profile"],
  secretsmanager: ["secret"],
  ssm: ["parameter"],
  kms: ["key", "alias"],
  lambda: ["function"],
  dynamodb: ["table"],
};

export function resourceBreadth(resource: string): Exclude<ResourceScope, "any" | "none"> | "any" {
  if (resource.trim() === "*") return "any";
  const plain = withoutVariables(resource);
  const parts = plain.split(":");
  if (parts.length >= 6 && parts[0] === "arn") {
    // Only the resource-name part decides breadth. A wildcard region or
    // account does not widen which resource is named, and an identity
    // policy cannot by itself reach another account's resources.
    const name = parts.slice(5).join(":");
    if (!hasWildcard(name)) return "exact";
    if (name === "*") return "typewide";
    // arn:aws:s3:::*/... reaches objects in every bucket.
    if (parts[2].toLowerCase() === "s3" && name.startsWith("*")) return "typewide";
    const types = TYPED_RESOURCES[parts[2].toLowerCase()] ?? [];
    if (types.some((type) => name === `${type}/*` || name === `${type}:*`)) return "typewide";
    return "partial";
  }
  return hasWildcard(plain) ? "partial" : "exact";
}

const SCOPE_RANK: Record<ResourceScope, number> = { none: 0, exact: 1, partial: 2, typewide: 3, any: 4 };

export function broadestScope(statement: NormStatement): ResourceScope {
  if (statement.notResource !== null) return "any";
  if (statement.resource === null) return statement.principal !== null || statement.notPrincipal !== null ? "none" : "any";
  let scope: ResourceScope = "exact";
  for (const located of statement.resource) {
    const breadth = resourceBreadth(located.value);
    if (SCOPE_RANK[breadth] > SCOPE_RANK[scope]) scope = breadth;
  }
  return statement.resource.length === 0 ? "any" : scope;
}

function expandAction(located: Located): ActionGrant {
  const value = located.value.trim();
  if (value === "*") return { located, kind: "all", service: null, matches: [], unclassified: false };
  const colon = value.indexOf(":");
  const service = colon > 0 ? value.slice(0, colon).toLowerCase() : null;
  const name = colon > 0 ? value.slice(colon + 1) : value;
  if (service !== null && name === "*") {
    const matches = ALL_CATALOG.filter((action) => action.name.toLowerCase().startsWith(`${service}:`));
    return { located, kind: "service", service, matches, unclassified: !KNOWN_SERVICES.has(service) };
  }
  if (hasWildcard(value)) {
    const matches = ALL_CATALOG.filter((action) => globMatches(value, action.name));
    const prefixed = classifyPatternByPrefix(value);
    if (prefixed) matches.push(prefixed);
    return { located, kind: "pattern", service, matches, unclassified: matches.length === 0 };
  }
  const known = classifyAction(value);
  return { located, kind: "concrete", service, matches: known ? [known] : [], unclassified: known === null };
}

export function allowGrants(model: PolicyModel): Grant[] {
  return model.statements
    .filter((statement) => statement.effect === "allow" && (statement.action !== null || statement.notAction !== null))
    .map((statement) => ({
      statement,
      actions: (statement.action ?? []).map(expandAction),
      scope: broadestScope(statement),
      resources: statement.resource ?? statement.notResource ?? [],
    }));
}

export function hasAllActions(grant: Grant): boolean {
  return grant.actions.some((action) => action.kind === "all");
}

// Which members of `wanted` (lower-case catalog names) the grant allows,
// through a concrete action, a pattern, or a service wildcard. Action "*"
// is deliberately not expanded: the administrator rules report it.
export function grantedFrom(grant: Grant, wanted: ReadonlySet<string>): { name: string; via: Located }[] {
  const found = new Map<string, { name: string; via: Located }>();
  for (const action of grant.actions) {
    if (action.kind === "all") continue;
    for (const match of action.matches) {
      const lower = match.name.toLowerCase();
      if (wanted.has(lower) && !found.has(lower)) found.set(lower, { name: match.name, via: action.located });
    }
  }
  return [...found.values()];
}

// --- Explicit Deny -------------------------------------------------------------

export type DenyOutcome = { kind: "full" | "partial" | "none"; by: NormStatement[] };

function denyCoversPrincipal(deny: NormStatement): boolean {
  if (deny.notPrincipal !== null) return false;
  return deny.principal === null || deny.principal.any;
}

function denyCoversResources(deny: NormStatement, grant: Grant): boolean {
  if (deny.notResource !== null) return false;
  if (grant.scope === "none") return deny.resource === null;
  const denyResources = (deny.resource ?? []).map((r) => r.value);
  if (denyResources.includes("*")) return true;
  if (grant.statement.notResource !== null || grant.resources.length === 0) return false;
  return grant.resources.every((resource) => denyResources.some((pattern) => globCovers(pattern, resource.value, false)));
}

// Whether the document's Deny statements take back `actionPattern` (a
// concrete action or a pattern as written) for this grant. "full" needs an
// unconditional Deny whose actions, resources and principals all cover the
// grant; a Deny that covers the action but not the rest is "partial".
export function denyOutcome(model: PolicyModel, grant: Grant, actionPattern: string): DenyOutcome {
  const full: NormStatement[] = [];
  const partial: NormStatement[] = [];
  for (const deny of model.statements) {
    if (deny.effect !== "deny" || deny.action === null || deny.notAction !== null) continue;
    if (!deny.action.some((a) => globCovers(a.value, actionPattern))) continue;
    if ((deny.conditions ?? []).length === 0 && denyCoversResources(deny, grant) && denyCoversPrincipal(deny)) full.push(deny);
    else partial.push(deny);
  }
  if (full.length) return { kind: "full", by: full };
  if (partial.length) return { kind: "partial", by: partial };
  return { kind: "none", by: [] };
}

export function describeDenies(statements: NormStatement[]): string {
  return statements.map((s) => s.label).join(", ");
}
