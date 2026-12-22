import { describe, expect, it } from "vitest";

import {
  catalogActions, classifyAction, classifyPatternByPrefix, CODE_EXECUTION_ACTIONS, CREDENTIAL_ACTIONS,
  DATA_READ_ACTIONS, DEFENSE_EVASION_ACTIONS, EXPOSURE_ACTIONS, PASSROLE_COMPUTE_ACTIONS, PRIVESC_POLICY_ACTIONS,
  SECRET_READ_ACTIONS,
} from "./actionCatalog";
import { isRestrictiveClause, parseOperator } from "./conditions";
import { resourceBreadth } from "./grants";
import { PARSE_LIMITS, parsePolicyJson } from "./parsePolicy";
import { buildPolicyModel, MAX_STATEMENTS, PolicyModel } from "./policyModel";
import { globCovers, globMatches } from "./wildcard";

function model(text: string): PolicyModel {
  const parsed = parsePolicyJson(text);
  if (!parsed.ok) throw new Error(parsed.message);
  const built = buildPolicyModel(parsed.root, parsed.duplicateKeys, null);
  if ("fatal" in built) throw new Error(built.message);
  return built;
}

describe("parsePolicyJson", () => {
  it("reads valid JSON with line numbers", () => {
    const result = parsePolicyJson('{\n  "a": [1, true, null, "x\\u0041"],\n  "b": {"c": -1.5e3}\n}');
    expect(result.ok).toBe(true);
    if (!result.ok || result.root.kind !== "object") return;
    expect(result.root.entries.map((e) => [e.key, e.keyLine])).toEqual([["a", 2], ["b", 3]]);
    const a = result.root.entries[0].value;
    expect(a.kind === "array" && a.items[3]).toMatchObject({ kind: "string", value: "xA" });
  });

  it.each([
    ["empty", "  \n ", "empty"],
    ["truncated", '{"a": [1, 2', "syntax"],
    ["trailing comma in object", '{"a": 1,}', "syntax"],
    ["trailing comma in array", "[1,]", "syntax"],
    ["single quotes", "{'a': 1}", "syntax"],
    ["comment", '{"a": 1 // note\n}', "syntax"],
    ["NaN", '{"a": NaN}', "syntax"],
    ["leading zero", '{"a": 01}', "syntax"],
    ["raw line break in string", '{"a": "x\ny"}', "syntax"],
    ["bad escape", '{"a": "\\q"}', "syntax"],
    ["byte-order mark", '\uFEFF{"a": 1}', "syntax"],
    ["two documents", '{"a": 1} {"b": 2}', "syntax"],
  ])("rejects %s without throwing", (_label, text, reason) => {
    const result = parsePolicyJson(text);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.reason).toBe(reason);
  });

  it("reports where the error is", () => {
    const result = parsePolicyJson('{\n  "a": 1,\n  "b": ]\n}');
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.position).toEqual({ line: 3, column: 8 });
  });

  it("enforces the size, depth and value-count limits", () => {
    const big = parsePolicyJson(`"${"a".repeat(PARSE_LIMITS.maxChars)}"`);
    expect(!big.ok && big.reason).toBe("too_large");
    const deep = parsePolicyJson("[".repeat(PARSE_LIMITS.maxDepth + 2) + "]".repeat(PARSE_LIMITS.maxDepth + 2));
    expect(!deep.ok && deep.reason).toBe("too_deep");
    const many = parsePolicyJson(`[${Array(PARSE_LIMITS.maxNodes + 1).fill("1").join(",")}]`);
    expect(!many.ok && many.reason).toBe("too_many_nodes");
  });

  it("keeps duplicate keys visible instead of silently dropping one", () => {
    const result = parsePolicyJson('{"Effect": "Deny", "Effect": "Allow"}');
    expect(result.ok && result.duplicateKeys).toEqual([{ key: "Effect", line: 1, path: "(document)" }]);
  });

  it("treats __proto__ as an ordinary key", () => {
    const result = parsePolicyJson('{"__proto__": {"polluted": true}}');
    expect(result.ok).toBe(true);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });
});

describe("wildcards", () => {
  it.each([
    ["s3:Get*", "s3:GetObject", true],
    ["S3:GET*", "s3:getobject", true],
    ["s3:Get?bject", "s3:GetObject", true],
    ["s3:Get*", "s3:PutObject", false],
    ["*", "anything", true],
    ["iam:*Policy", "iam:AttachRolePolicy", true],
    ["iam:*Policy", "iam:AttachRolePolicyX", false],
    ["a*b*c", "abxbyc", true],
  ])("globMatches(%s, %s) is %s", (pattern, text, expected) => {
    expect(globMatches(pattern, text)).toBe(expected);
  });

  it.each([
    ["iam:*", "iam:Pass*", true],
    ["*", "s3:Get*", true],
    ["iam:Pass*", "iam:*", false],
    ["a?", "a*", false],
    ["s3:GetObject", "s3:GetObject", true],
    ["arn:aws:s3:::bucket/*", "arn:aws:s3:::bucket/logs/*", true],
    ["arn:aws:s3:::bucket/*", "arn:aws:s3:::other/*", false],
  ])("globCovers(%s, %s) is %s", (outer, inner, expected) => {
    expect(globCovers(outer, inner)).toBe(expected);
  });

  it("stays fast on adversarial patterns", () => {
    const started = performance.now();
    expect(globMatches(`${"*a".repeat(200)}b`, "a".repeat(5000))).toBe(false);
    expect(globCovers("*a".repeat(200), "a".repeat(400))).toBe(true);
    expect(performance.now() - started).toBeLessThan(2000);
  });
});

describe("resourceBreadth", () => {
  it.each([
    ["*", "any"],
    ["arn:aws:iam::111122223333:role/*", "typewide"],
    ["arn:aws:secretsmanager:us-east-1:111122223333:secret:*", "typewide"],
    ["arn:aws:s3:::*", "typewide"],
    ["arn:aws:s3:::*/*", "typewide"],
    ["arn:aws:s3:::example-bucket/*", "partial"],
    ["arn:aws:iam::111122223333:role/app-*", "partial"],
    ["arn:aws:iam::*:user/${aws:username}", "exact"],
    ["arn:aws:s3:::example-bucket", "exact"],
    ["arn:aws:ssm:*:*:parameter/app/db-host", "exact"],
    ["not-an-arn*", "partial"],
  ])("%s is %s", (resource, expected) => {
    expect(resourceBreadth(resource)).toBe(expected);
  });
});

describe("action catalog", () => {
  it("has no action listed under two access levels", () => {
    const names = catalogActions().map((a) => a.name.toLowerCase());
    expect(new Set(names).size).toBe(names.length);
  });

  it("knows every action the rules look for", () => {
    for (const set of [PRIVESC_POLICY_ACTIONS, CREDENTIAL_ACTIONS, PASSROLE_COMPUTE_ACTIONS, CODE_EXECUTION_ACTIONS, DEFENSE_EVASION_ACTIONS, EXPOSURE_ACTIONS, SECRET_READ_ACTIONS, DATA_READ_ACTIONS]) {
      for (const action of set) expect(classifyAction(action), action).not.toBeNull();
    }
  });

  it("classifies case-insensitively and leaves unknown actions unclassified", () => {
    expect(classifyAction("S3:getobject")?.level).toBe("read");
    expect(classifyAction("ec2:DescribeVpcs")).toMatchObject({ level: "list", noResourceScope: true });
    expect(classifyAction("s3:GetObjectAttributesV9")).toBeNull();
    expect(classifyAction("example:DoThing")).toBeNull();
    expect(classifyAction("ec2:Describe")).toBeNull();
  });

  it("classifies prefix patterns only inside the prefix family", () => {
    expect(classifyPatternByPrefix("ec2:Describe*")?.level).toBe("list");
    expect(classifyPatternByPrefix("ec2:Desc*")).toBeNull();
    expect(classifyPatternByPrefix("ec2:*")).toBeNull();
  });
});

describe("conditions", () => {
  const clause = (operator: string, values: string[], key = "aws:SourceIp") => ({
    operator, ...parseOperator(operator), key, keyLower: key.toLowerCase(), values, line: 1,
  });

  it.each([
    ["StringEquals", ["a"], true],
    ["StringNotEquals", ["a"], false],
    ["StringEqualsIfExists", ["a"], false],
    ["ForAllValues:StringEquals", ["a"], false],
    ["ForAnyValue:StringEquals", ["a"], true],
    ["StringLike", ["*"], false],
    ["Null", ["false"], false],
    ["Bool", ["true"], true],
    ["Bool", ["false"], false],
  ])("%s %j restrictive: %s", (operator, values, expected) => {
    expect(isRestrictiveClause(clause(operator, values))).toBe(expected);
  });
});

describe("buildPolicyModel", () => {
  it("normalizes a single statement object and string values", () => {
    const m = model('{"Version":"2012-10-17","Statement":{"Sid":"A","Effect":"Allow","Action":"s3:GetObject","Resource":"*"}}');
    expect(m.statements).toHaveLength(1);
    expect(m.statements[0]).toMatchObject({ sid: "A", key: "sid:A", effect: "allow", path: "Statement" });
    expect(m.statements[0].action?.[0]).toMatchObject({ value: "s3:GetObject", path: "Statement.Action" });
  });

  it("detects identity, resource and trust policies", () => {
    expect(model('{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}').type).toBe("identity");
    expect(model('{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*"}]}').type).toBe("resource");
    expect(model('{"Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}').type).toBe("trust");
  });

  it("honors an explicit policy type", () => {
    const parsed = parsePolicyJson('{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}');
    if (!parsed.ok) throw new Error();
    const built = buildPolicyModel(parsed.root, [], "resource");
    expect("fatal" in built ? null : built.type).toBe("resource");
  });

  it("rejects too many statements", () => {
    const statements = Array(MAX_STATEMENTS + 1).fill({ Effect: "Allow", Action: "s3:GetObject", Resource: "*" });
    const parsed = parsePolicyJson(JSON.stringify({ Statement: statements }));
    if (!parsed.ok) throw new Error();
    expect(buildPolicyModel(parsed.root, [], null)).toMatchObject({ fatal: true });
  });

  it("parses principals and conditions", () => {
    const m = model(JSON.stringify({
      Statement: [{
        Effect: "Allow",
        Principal: { AWS: ["arn:aws:iam::111122223333:root", "*"], Service: "ec2.amazonaws.com" },
        Action: "sts:AssumeRole",
        Condition: { "ForAnyValue:StringLikeIfExists": { "aws:PrincipalTag/team": ["a", 1, true] } },
      }],
    }));
    const s = m.statements[0];
    expect(s.principal?.any).toBe(true);
    expect(s.principal?.entries.map((e) => `${e.type}:${e.value}`)).toEqual(["AWS:arn:aws:iam::111122223333:root", "AWS:*", "Service:ec2.amazonaws.com"]);
    expect(s.conditions?.[0]).toMatchObject({ baseOperator: "stringlike", setOperator: "foranyvalue", ifExists: true, values: ["a", "1", "true"] });
  });
});
