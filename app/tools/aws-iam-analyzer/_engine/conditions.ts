// What a statement's Condition block does and does not restrict.
//
// Only positive, exact-or-pattern operators on an Allow statement narrow a
// grant. Negated operators ("StringNotEquals") widen it, "...IfExists"
// passes when the key is absent, "ForAllValues:" passes when the key is
// absent or empty, "Null" only tests for presence, and a value of "*"
// matches everything. None of those count as a restriction here.

export type ConditionClause = {
  operator: string; // as written, e.g. "ForAnyValue:StringLike"
  baseOperator: string; // lower case, without set prefix and IfExists, e.g. "stringlike"
  setOperator: "forallvalues" | "foranyvalue" | null;
  ifExists: boolean;
  key: string; // as written
  keyLower: string;
  values: string[];
  line: number;
};

const POSITIVE_OPERATORS = new Set([
  "stringequals", "stringequalsignorecase", "stringlike", "arnequals", "arnlike", "ipaddress", "bool",
  "numericequals", "numericlessthan", "numericlessthanequals", "dateequals", "datelessthan", "datelessthanequals",
  "dategreaterthan", "dategreaterthanequals", "numericgreaterthan", "numericgreaterthanequals", "binaryequals",
]);

export function parseOperator(operator: string): Pick<ConditionClause, "baseOperator" | "setOperator" | "ifExists"> {
  let rest = operator.trim().toLowerCase();
  let setOperator: ConditionClause["setOperator"] = null;
  const colon = rest.indexOf(":");
  if (colon !== -1) {
    const prefix = rest.slice(0, colon);
    if (prefix === "forallvalues" || prefix === "foranyvalue") setOperator = prefix;
    rest = rest.slice(colon + 1);
  }
  const ifExists = rest.endsWith("ifexists");
  if (ifExists) rest = rest.slice(0, -"ifexists".length);
  return { baseOperator: rest, setOperator, ifExists };
}

// Whether this clause, on an Allow statement, reliably narrows the grant.
export function isRestrictiveClause(clause: ConditionClause): boolean {
  if (!POSITIVE_OPERATORS.has(clause.baseOperator)) return false;
  if (clause.ifExists || clause.setOperator === "forallvalues") return false;
  if (clause.values.length === 0) return false;
  if (clause.values.every((value) => value.trim() === "*")) return false;
  if (clause.baseOperator === "bool") return clause.values.every((value) => value.toLowerCase() === "true");
  return true;
}

const lower = (keys: string[]) => new Set(keys.map((key) => key.toLowerCase()));

// Keys that limit WHO can use a grant to a known organization, account,
// network path, or calling resource.
export const PRINCIPAL_RESTRICTING_KEYS = lower([
  "aws:PrincipalOrgID", "aws:PrincipalOrgPaths", "aws:PrincipalAccount", "aws:PrincipalArn", "aws:SourceVpce",
  "aws:SourceVpc", "aws:SourceArn", "aws:SourceAccount", "aws:SourceOrgID", "aws:SourceOrgPaths", "aws:SourceIp",
  "aws:VpcSourceIp", "aws:userid", "aws:username",
]);

// Additional keys that make a cross-account role trust acceptable.
export const TRUST_RESTRICTING_KEYS = new Set([
  ...PRINCIPAL_RESTRICTING_KEYS,
  ...lower(["sts:ExternalId", "aws:MultiFactorAuthPresent"]),
]);

// Keys that narrow which secret or key a read applies to.
export const RESOURCE_RESTRICTING_KEYS = lower([
  "kms:ViaService", "kms:CallerAccount", "aws:ResourceAccount", "aws:ResourceOrgID", "aws:ResourceOrgPaths",
  "secretsmanager:SecretId", "secretsmanager:Name",
]);
const RESOURCE_RESTRICTING_PREFIXES = ["aws:resourcetag/", "secretsmanager:resourcetag/", "ssm:resourcetag/", "kms:encryptioncontext:"];

// Keys whose "...IfExists" form is a likely mistake: the check silently
// passes for requests that do not carry the key.
export const SECURITY_KEYS = new Set([...TRUST_RESTRICTING_KEYS, ...lower(["iam:PassedToService"])]);

export function hasRestrictiveKey(clauses: ConditionClause[] | null, keys: ReadonlySet<string>): boolean {
  return (clauses ?? []).some((clause) => keys.has(clause.keyLower) && isRestrictiveClause(clause));
}

export function hasResourceRestriction(clauses: ConditionClause[] | null): boolean {
  return (clauses ?? []).some(
    (clause) =>
      isRestrictiveClause(clause) &&
      (RESOURCE_RESTRICTING_KEYS.has(clause.keyLower) ||
        RESOURCE_RESTRICTING_PREFIXES.some((prefix) => clause.keyLower.startsWith(prefix)))
  );
}

// Requiring TLS says how a request travels, not who may make it.
const TRANSPORT_ONLY_KEYS = lower(["aws:SecureTransport"]);

export function hasAnyRestriction(clauses: ConditionClause[] | null): boolean {
  return (clauses ?? []).some((clause) => !TRANSPORT_ONLY_KEYS.has(clause.keyLower) && isRestrictiveClause(clause));
}

export function clausesForKey(clauses: ConditionClause[] | null, key: string): ConditionClause[] {
  const wanted = key.toLowerCase();
  return (clauses ?? []).filter((clause) => clause.keyLower === wanted);
}
