// Turns parsed JSON nodes into a normalized IAM policy model and records
// every structural problem found on the way. Nothing here judges risk.
import { ConditionClause, parseOperator } from "./conditions";
import { DuplicateKey, JsonEntry, JsonNode } from "./parsePolicy";

export const MAX_STATEMENTS = 500;

export type PolicyType = "identity" | "resource" | "trust";

export type Located = { value: string; line: number; path: string };

export type PrincipalEntry = { type: string; value: string; line: number; path: string };
export type Principals = { any: boolean; entries: PrincipalEntry[]; line: number };

export type NormStatement = {
  index: number;
  sid: string | null;
  key: string; // stable reference used in finding IDs
  label: string; // human-readable reference
  path: string;
  line: number;
  effect: "allow" | "deny" | null;
  action: Located[] | null;
  notAction: Located[] | null;
  resource: Located[] | null;
  notResource: Located[] | null;
  principal: Principals | null;
  notPrincipal: Principals | null;
  conditions: ConditionClause[] | null;
};

export type IssueCode =
  | "duplicate_key"
  | "version_missing"
  | "version_old"
  | "version_invalid"
  | "effect_missing"
  | "effect_invalid"
  | "effect_case"
  | "conflicting_elements"
  | "missing_element"
  | "unknown_element"
  | "element_case"
  | "wrong_type"
  | "duplicate_sid"
  | "malformed_action"
  | "principal_placement"
  | "malformed_entry";

export type StructuralIssue = {
  code: IssueCode;
  message: string;
  line: number | null;
  statementIndex: number | null;
  path: string;
};

export type PolicyModel = {
  version: string | null;
  statements: NormStatement[];
  issues: StructuralIssue[];
  type: PolicyType;
  detectedType: PolicyType;
};

export type ModelFailure = { fatal: true; message: string; line: number | null };

const TOP_ELEMENTS = ["Version", "Id", "Statement"];
const STATEMENT_ELEMENTS = [
  "Sid", "Effect", "Principal", "NotPrincipal", "Action", "NotAction", "Resource", "NotResource", "Condition",
];
const PRINCIPAL_TYPES = ["AWS", "Service", "Federated", "CanonicalUser"];
const TRUST_ACTIONS = new Set([
  "sts:assumerole", "sts:assumerolewithwebidentity", "sts:assumerolewithsaml", "sts:tagsession", "sts:setsourceidentity",
]);
const ACTION_SHAPE = /^[a-z0-9-]+:[a-z0-9*?_-]+$/i;

function canonicalName(key: string, known: string[]): string | null {
  const lower = key.toLowerCase();
  return known.find((name) => name.toLowerCase() === lower) ?? null;
}

// Element lookup that accepts any casing (so a mis-cased element is still
// analyzed rather than silently skipped) but reports the casing.
function readElements(
  entries: JsonEntry[],
  known: string[],
  path: string,
  statementIndex: number | null,
  issues: StructuralIssue[]
): Map<string, JsonEntry> {
  const found = new Map<string, JsonEntry>();
  for (const entry of entries) {
    const name = canonicalName(entry.key, known);
    const at = `${path}.${entry.key}`;
    if (name === null) {
      issues.push({
        code: "unknown_element",
        message: `"${entry.key.slice(0, 80)}" is not an IAM policy element here and was not analyzed.`,
        line: entry.keyLine,
        statementIndex,
        path: at,
      });
      continue;
    }
    if (name !== entry.key) {
      issues.push({
        code: "element_case",
        message: `"${entry.key}" is written with different casing from the documented element "${name}". It was analyzed as "${name}".`,
        line: entry.keyLine,
        statementIndex,
        path: at,
      });
    }
    if (found.has(name) && found.get(name)!.key !== entry.key) {
      issues.push({
        code: "duplicate_key",
        message: `"${name}" appears more than once with different casing; the last one was analyzed.`,
        line: entry.keyLine,
        statementIndex,
        path: at,
      });
    }
    found.set(name, entry);
  }
  return found;
}

function scalarText(node: JsonNode): string | null {
  if (node.kind === "string") return node.value;
  if (node.kind === "number") return node.raw;
  if (node.kind === "boolean") return String(node.value);
  return null;
}

function readStringList(
  entry: JsonEntry,
  path: string,
  statementIndex: number,
  issues: StructuralIssue[]
): Located[] {
  const node = entry.value;
  const wrong = (line: number, at: string) =>
    issues.push({
      code: "wrong_type",
      message: `${at} must be a string or an array of strings; this value was ignored.`,
      line,
      statementIndex,
      path: at,
    });
  if (node.kind === "string") return [{ value: node.value, line: node.line, path }];
  if (node.kind === "array") {
    const values: Located[] = [];
    node.items.forEach((item, i) => {
      if (item.kind === "string") values.push({ value: item.value, line: item.line, path: `${path}[${i}]` });
      else wrong(item.line, `${path}[${i}]`);
    });
    return values;
  }
  wrong(node.line, path);
  return [];
}

function readPrincipals(entry: JsonEntry, path: string, statementIndex: number, issues: StructuralIssue[]): Principals {
  const node = entry.value;
  const result: Principals = { any: false, entries: [], line: node.line };
  if (node.kind === "string") {
    if (node.value === "*") {
      result.any = true;
      result.entries.push({ type: "*", value: "*", line: node.line, path });
    } else {
      issues.push({
        code: "wrong_type",
        message: `${path} as a plain string may only be "*"; principals must be given as {"AWS": ...}, {"Service": ...} and so on. It was analyzed as an AWS principal.`,
        line: node.line,
        statementIndex,
        path,
      });
      result.entries.push({ type: "AWS", value: node.value, line: node.line, path });
    }
    return result;
  }
  if (node.kind !== "object") {
    issues.push({ code: "wrong_type", message: `${path} must be "*" or an object.`, line: node.line, statementIndex, path });
    return result;
  }
  const types = readElements(node.entries, PRINCIPAL_TYPES, path, statementIndex, issues);
  for (const [type, typeEntry] of types) {
    for (const located of readStringList(typeEntry, `${path}.${typeEntry.key}`, statementIndex, issues)) {
      result.entries.push({ type, ...located });
      if (type === "AWS" && located.value === "*") result.any = true;
    }
  }
  return result;
}

function readConditions(entry: JsonEntry, path: string, statementIndex: number, issues: StructuralIssue[]): ConditionClause[] {
  const node = entry.value;
  const clauses: ConditionClause[] = [];
  const wrong = (line: number, at: string, what: string) =>
    issues.push({ code: "wrong_type", message: `${at} ${what}`, line, statementIndex, path: at });
  if (node.kind !== "object") {
    wrong(node.line, path, "must be an object of condition operators.");
    return clauses;
  }
  for (const operatorEntry of node.entries) {
    const operatorPath = `${path}.${operatorEntry.key}`;
    if (operatorEntry.value.kind !== "object") {
      wrong(operatorEntry.value.line, operatorPath, "must be an object of condition keys.");
      continue;
    }
    for (const keyEntry of operatorEntry.value.entries) {
      const keyPath = `${operatorPath}.${keyEntry.key}`;
      const raw = keyEntry.value.kind === "array" ? keyEntry.value.items : [keyEntry.value];
      const values: string[] = [];
      for (const item of raw) {
        const text = scalarText(item);
        if (text === null) wrong(item.line, keyPath, "values must be strings, numbers or booleans.");
        else values.push(text);
      }
      clauses.push({
        operator: operatorEntry.key,
        ...parseOperator(operatorEntry.key),
        key: keyEntry.key,
        keyLower: keyEntry.key.toLowerCase(),
        values,
        line: keyEntry.keyLine,
      });
    }
  }
  return clauses;
}

function readStatement(
  node: JsonNode,
  index: number,
  path: string,
  issues: StructuralIssue[]
): NormStatement | null {
  if (node.kind !== "object") {
    issues.push({
      code: "malformed_entry",
      message: `${path} is not a statement object and was not analyzed.`,
      line: node.line,
      statementIndex: index,
      path,
    });
    return null;
  }
  const elements = readElements(node.entries, STATEMENT_ELEMENTS, path, index, issues);
  const at = (name: string) => `${path}.${elements.get(name)!.key}`;

  let sid: string | null = null;
  if (elements.has("Sid")) {
    const value = elements.get("Sid")!.value;
    if (value.kind === "string") sid = value.value;
    else issues.push({ code: "wrong_type", message: `${at("Sid")} must be a string.`, line: value.line, statementIndex: index, path: at("Sid") });
  }

  let effect: NormStatement["effect"] = null;
  const effectEntry = elements.get("Effect");
  if (!effectEntry) {
    issues.push({ code: "effect_missing", message: `${path} has no Effect; AWS requires "Allow" or "Deny".`, line: node.line, statementIndex: index, path });
  } else if (effectEntry.value.kind !== "string") {
    issues.push({ code: "effect_invalid", message: `${at("Effect")} must be "Allow" or "Deny".`, line: effectEntry.value.line, statementIndex: index, path: at("Effect") });
  } else {
    const value = effectEntry.value.value;
    const lower = value.toLowerCase();
    if (lower === "allow" || lower === "deny") {
      effect = lower;
      if (value !== "Allow" && value !== "Deny") {
        issues.push({
          code: "effect_case",
          message: `${at("Effect")} is "${value}"; AWS documents the values "Allow" and "Deny". It was analyzed as ${lower === "allow" ? "Allow" : "Deny"}.`,
          line: effectEntry.value.line,
          statementIndex: index,
          path: at("Effect"),
        });
      }
    } else {
      issues.push({
        code: "effect_invalid",
        message: `${at("Effect")} is "${value.slice(0, 40)}", which is neither "Allow" nor "Deny". The statement was not analyzed as a grant or a guardrail.`,
        line: effectEntry.value.line,
        statementIndex: index,
        path: at("Effect"),
      });
    }
  }

  const list = (name: string) => (elements.has(name) ? readStringList(elements.get(name)!, at(name), index, issues) : null);
  const action = list("Action");
  const notAction = list("NotAction");
  const resource = list("Resource");
  const notResource = list("NotResource");
  const principal = elements.has("Principal") ? readPrincipals(elements.get("Principal")!, at("Principal"), index, issues) : null;
  const notPrincipal = elements.has("NotPrincipal")
    ? readPrincipals(elements.get("NotPrincipal")!, at("NotPrincipal"), index, issues)
    : null;
  const conditions = elements.has("Condition") ? readConditions(elements.get("Condition")!, at("Condition"), index, issues) : null;

  for (const [a, b] of [["Action", "NotAction"], ["Resource", "NotResource"], ["Principal", "NotPrincipal"]]) {
    if (elements.has(a) && elements.has(b)) {
      issues.push({
        code: "conflicting_elements",
        message: `${path} has both ${a} and ${b}, which AWS does not allow in one statement. Both were analyzed.`,
        line: node.line,
        statementIndex: index,
        path,
      });
    }
  }
  if (!elements.has("Action") && !elements.has("NotAction")) {
    issues.push({ code: "missing_element", message: `${path} has neither Action nor NotAction.`, line: node.line, statementIndex: index, path });
  } else if ((action ?? []).length === 0 && (notAction ?? []).length === 0) {
    issues.push({ code: "missing_element", message: `${path} lists no actions.`, line: node.line, statementIndex: index, path });
  }

  for (const located of [...(action ?? []), ...(notAction ?? [])]) {
    if (located.value !== "*" && !ACTION_SHAPE.test(located.value)) {
      issues.push({
        code: "malformed_action",
        message: `${located.path} is "${located.value.slice(0, 80)}", which is not in the form "service:ActionName".`,
        line: located.line,
        statementIndex: index,
        path: located.path,
      });
    }
  }

  const label = sid ? `Statement "${sid}"` : `Statement #${index + 1}`;
  return {
    index,
    sid,
    key: `#${index + 1}`,
    label,
    path,
    line: node.line,
    effect,
    action,
    notAction,
    resource,
    notResource,
    principal,
    notPrincipal,
    conditions,
  };
}

function detectType(statements: NormStatement[]): PolicyType {
  const withPrincipal = statements.filter((s) => s.principal !== null || s.notPrincipal !== null);
  // A mixed document is judged by its majority; a tie is treated as an
  // identity policy, whose rule set is the broader one. Either way the
  // statements that do not fit are reported as misplaced (IAM-STRUCT-013).
  if (withPrincipal.length * 2 <= statements.length) return "identity";
  const allows = withPrincipal.filter((s) => s.effect === "allow");
  const isTrust =
    allows.length > 0 &&
    allows.every(
      (s) =>
        s.resource === null &&
        s.notResource === null &&
        (s.action ?? []).length > 0 &&
        (s.action ?? []).every((a) => TRUST_ACTIONS.has(a.value.toLowerCase()))
    );
  return isTrust ? "trust" : "resource";
}

export function buildPolicyModel(
  root: JsonNode,
  duplicateKeys: DuplicateKey[],
  typeOverride: PolicyType | null
): PolicyModel | ModelFailure {
  if (root.kind !== "object") {
    return { fatal: true, message: "The document must be a JSON object with a Statement element.", line: root.line };
  }

  const issues: StructuralIssue[] = duplicateKeys.map((duplicate) => ({
    code: "duplicate_key" as const,
    message: `"${duplicate.key.slice(0, 80)}" appears more than once in ${duplicate.path}. Standard JSON readers keep only the last value, so what a reviewer reads may not be what AWS applies; the last value was analyzed.`,
    line: duplicate.line,
    statementIndex: null,
    path: duplicate.path,
  }));
  const top = readElements(root.entries, TOP_ELEMENTS, "", null, issues);
  for (const issue of issues) issue.path = issue.path.replace(/^\./, "");

  let version: string | null = null;
  const versionEntry = top.get("Version");
  if (!versionEntry) {
    issues.push({ code: "version_missing", message: 'The policy has no Version element. Without "2012-10-17", AWS uses the 2008-10-17 language, which does not support policy variables.', line: null, statementIndex: null, path: "Version" });
  } else if (versionEntry.value.kind !== "string") {
    issues.push({ code: "version_invalid", message: 'Version must be the string "2012-10-17".', line: versionEntry.value.line, statementIndex: null, path: "Version" });
  } else {
    version = versionEntry.value.value;
    if (version === "2008-10-17") {
      issues.push({ code: "version_old", message: 'Version is "2008-10-17", which does not support policy variables such as ${aws:username}; they are read as literal text.', line: versionEntry.value.line, statementIndex: null, path: "Version" });
    } else if (version !== "2012-10-17") {
      issues.push({ code: "version_invalid", message: `Version is "${version.slice(0, 40)}"; the valid values are "2012-10-17" and "2008-10-17".`, line: versionEntry.value.line, statementIndex: null, path: "Version" });
    }
  }

  const statementEntry = top.get("Statement");
  if (!statementEntry) return { fatal: true, message: "The policy has no Statement element.", line: root.line };

  const statementNode = statementEntry.value;
  const nodes: { node: JsonNode; path: string }[] =
    statementNode.kind === "array"
      ? statementNode.items.map((node, i) => ({ node, path: `Statement[${i}]` }))
      : statementNode.kind === "object"
        ? [{ node: statementNode, path: "Statement" }]
        : [];
  if (nodes.length === 0) {
    return { fatal: true, message: "Statement must be a statement object or a non-empty array of them.", line: statementNode.line };
  }
  if (nodes.length > MAX_STATEMENTS) {
    return { fatal: true, message: `The policy has ${nodes.length} statements; the limit is ${MAX_STATEMENTS}.`, line: statementNode.line };
  }

  const statements: NormStatement[] = [];
  nodes.forEach(({ node, path }, index) => {
    const statement = readStatement(node, index, path, issues);
    if (statement) statements.push(statement);
  });
  if (statements.length === 0) {
    return { fatal: true, message: "No entry in Statement is a statement object.", line: statementNode.line };
  }

  const sidCounts = new Map<string, number>();
  for (const s of statements) if (s.sid) sidCounts.set(s.sid, (sidCounts.get(s.sid) ?? 0) + 1);
  for (const s of statements) {
    if (s.sid && (sidCounts.get(s.sid) ?? 0) === 1) s.key = `sid:${s.sid}`;
  }
  for (const [sid, count] of sidCounts) {
    if (count > 1) {
      issues.push({ code: "duplicate_sid", message: `The Sid "${sid.slice(0, 80)}" is used by ${count} statements; Sids must be unique within a policy.`, line: null, statementIndex: null, path: "Statement" });
    }
  }

  const detectedType = detectType(statements);
  const type = typeOverride ?? detectedType;

  for (const s of statements) {
    const hasPrincipal = s.principal !== null || s.notPrincipal !== null;
    if (type === "identity" && hasPrincipal) {
      issues.push({ code: "principal_placement", message: `${s.label} has a Principal, which identity-based policies may not contain.`, line: s.line, statementIndex: s.index, path: s.path });
    }
    if (type !== "identity" && !hasPrincipal) {
      issues.push({ code: "principal_placement", message: `${s.label} has no Principal, which ${type === "trust" ? "trust" : "resource-based"} policies require.`, line: s.line, statementIndex: s.index, path: s.path });
    }
    if (type === "trust" && (s.resource !== null || s.notResource !== null)) {
      issues.push({ code: "principal_placement", message: `${s.label} has a Resource element, which role trust policies may not contain.`, line: s.line, statementIndex: s.index, path: s.path });
    }
    if (type !== "trust" && s.resource === null && s.notResource === null) {
      issues.push({ code: "missing_element", message: `${s.label} has neither Resource nor NotResource.`, line: s.line, statementIndex: s.index, path: s.path });
    }
  }

  return { version, statements, issues, type, detectedType };
}
