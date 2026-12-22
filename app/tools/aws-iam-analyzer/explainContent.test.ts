import { describe, expect, it } from "vitest";

import { analyzeIamPolicy } from "./_engine/analyzeIamPolicy";
import {
  buildExplainPayload,
  classifyCorrectedPolicy,
  ExplainPayload,
  externalIdPattern,
  MAX_SENT_CHARS,
} from "./explainContent";
import type { IamPolicyTypeChoice } from "./explainTypes";

const policy = (statements: unknown) => JSON.stringify({ Version: "2012-10-17", Statement: statements }, null, 2);

function build(text: string, pick: (id: string) => boolean = () => true, type: IamPolicyTypeChoice = "auto"): ExplainPayload {
  const finding = analyzeIamPolicy(text, { policyType: type }).findings.find((f) => f.severity !== "PASS" && pick(f.id));
  if (!finding) throw new Error("no finding");
  const outcome = buildExplainPayload(text, finding.id, type);
  if (!outcome.ok) throw new Error(outcome.reason);
  return outcome.payload;
}

describe("buildExplainPayload", () => {
  it("labels account IDs consistently, in order of first appearance", () => {
    const p = build(
      policy([
        {
          Sid: "Wide",
          Effect: "Allow",
          Action: "iam:*",
          Resource: ["arn:aws:iam::222233334444:role/a", "arn:aws:iam::111122223333:role/b", "arn:aws:iam::222233334444:user/c"],
        },
      ])
    );
    expect(p.content).toContain("arn:aws:iam::ACCOUNT_ID_1:role/a");
    expect(p.content).toContain("arn:aws:iam::ACCOUNT_ID_2:role/b");
    expect(p.content).toContain("arn:aws:iam::ACCOUNT_ID_1:user/c");
    expect(p.content).not.toMatch(/[0-9]{12}/);
    expect([p.core.title, p.core.description, p.core.recommendation, ...p.contextLines].join("\n")).not.toMatch(/[0-9]{12}/);
    // The unmasked copy, used only for screening, keeps the original text.
    expect(p.unmaskedContent).toContain("222233334444");
  });

  it("masks an account ID written as a JSON number", () => {
    const text = `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": 111122223333}, "Action": "s3:*", "Resource": "arn:aws:s3:::b/*"}]}`;
    const p = build(text, () => true, "resource");
    expect(p.content).toContain('"AWS": "ACCOUNT_ID_1"');
    expect(p.content).not.toContain("111122223333");
  });

  it("does not mask digit runs longer or shorter than 12", () => {
    const p = build(policy([{ Sid: "Wide", Effect: "Allow", Action: "s3:*", Resource: ["arn:aws:s3:::b-1234567890123/*", "arn:aws:s3:::b-12345678901/*"] }]));
    expect(p.content).toContain("b-1234567890123/*");
    expect(p.content).toContain("b-12345678901/*");
  });

  it("labels every sts:ExternalId value, and longer ones wherever else they appear", () => {
    const text = policy([
      {
        Sid: "partnerext9921",
        Effect: "Allow",
        Principal: { AWS: "*" },
        Action: "sts:AssumeRole",
        Condition: { StringEquals: { "STS:EXTERNALID": ["partnerext9921", "7"] } },
      },
    ]);
    const p = build(text, () => true, "trust");
    expect(p.content).not.toContain("partnerext9921");
    expect(p.content).toContain('"Sid": "EXTERNAL_ID_1"');
    expect(p.content).toContain('"STS:EXTERNALID": [\n            "EXTERNAL_ID_1",\n            "EXTERNAL_ID_2"\n          ]');
    expect([p.core.title, p.core.description, ...p.contextLines].join("\n")).not.toContain("partnerext9921");
  });

  it("sends all statements for a policy-level finding", () => {
    const text = policy([
      { Sid: "Same", Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/k" },
      { Sid: "Same", Effect: "Allow", Action: "s3:PutObject", Resource: "arn:aws:s3:::b/k" },
    ]);
    const p = build(text, (id) => id.startsWith("IAM-STRUCT"));
    expect(p.content).toContain("s3:GetObject");
    expect(p.content).toContain("s3:PutObject");
    expect(p.contextLines).toContain("Statements included: all 2 statement(s)");
  });

  it("keeps a single-object Statement as an object", () => {
    const text = JSON.stringify({ Version: "2012-10-17", Statement: { Effect: "Allow", Action: "*", Resource: "*" } });
    const p = build(text);
    expect(p.content).toMatch(/"Statement": \{/);
    expect(JSON.parse(p.content)).toEqual({ Version: "2012-10-17", Statement: { Effect: "Allow", Action: "*", Resource: "*" } });
  });

  it("re-serializes to valid JSON and treats __proto__ keys as plain text", () => {
    const text = `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*", "__proto__": {"polluted": true}}]}`;
    const p = build(text);
    expect(p.content).toContain('"__proto__": {');
    expect(() => JSON.parse(p.content)).not.toThrow();
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it("keeps duplicate keys as written, so the model sees what a reader sees", () => {
    const text = `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Action": "*", "Resource": "*"}]}`;
    const p = build(text, (id) => id.startsWith("IAM-ADMIN"));
    expect(p.content).toContain('"Action": "s3:GetObject"');
    expect(p.content).toContain('"Action": "*"');
  });

  it("is deterministic", () => {
    const text = policy([{ Sid: "Wide", Effect: "Allow", Action: "iam:*", Resource: "arn:aws:iam::111122223333:role/*" }]);
    expect(build(text)).toEqual(build(text));
  });

  it("refuses findings that cannot be explained", () => {
    const ok = policy([{ Effect: "Allow", Action: "*", Resource: "*" }]);
    const passId = analyzeIamPolicy(ok).findings.find((f) => f.severity === "PASS")!.id;
    expect(buildExplainPayload(ok, passId, "auto")).toEqual({ ok: false, reason: "finding_not_explainable" });
    expect(buildExplainPayload(ok, "IAM-NOPE-001:policy", "auto")).toEqual({ ok: false, reason: "finding_not_found" });
    expect(buildExplainPayload("{", "IAM-STRUCT-002:policy", "auto")).toEqual({ ok: false, reason: "unanalyzable" });
    expect(buildExplainPayload("", "IAM-STRUCT-001:policy", "auto")).toEqual({ ok: false, reason: "unanalyzable" });
    expect(buildExplainPayload('{"Version": "2012-10-17"}', "IAM-STRUCT-004:policy", "auto")).toEqual({
      ok: false,
      reason: "finding_not_explainable",
    });
  });

  it("refuses to send more than the size limit rather than truncating", () => {
    const resources = Array.from({ length: 600 }, (_, i) => `arn:aws:s3:::bucket-number-${i}/*`);
    const text = policy([{ Effect: "Allow", Action: "s3:*", Resource: resources }]);
    expect(text.length).toBeGreaterThan(MAX_SENT_CHARS);
    const id = analyzeIamPolicy(text).findings.find((f) => f.severity !== "PASS")!.id;
    expect(buildExplainPayload(text, id, "auto")).toEqual({ ok: false, reason: "content_too_large" });
  });
});

describe("classifyCorrectedPolicy", () => {
  it("classifies snippets", () => {
    expect(classifyCorrectedPolicy(null)).toBe("none");
    expect(classifyCorrectedPolicy("   ")).toBe("none");
    expect(classifyCorrectedPolicy('{"Version": "2012-10-17", "Statement": []}')).toBe("valid");
    expect(classifyCorrectedPolicy('{"Effect": "Allow"}')).toBe("valid");
    expect(classifyCorrectedPolicy('["not", "an object"]')).toBe("invalid");
    expect(classifyCorrectedPolicy('{"Effect": ')).toBe("invalid");
  });
});

// Everything built for the provider: statements, finding text, context.
const sentText = (p: ExplainPayload) =>
  [p.content, p.core.title, p.core.description, p.core.recommendation ?? "", ...p.contextLines].join("\n");

// The same matching rule the masker uses: a value of 4+ characters anywhere,
// a shorter one as a whole token; case-insensitive.
const containsValue = (text: string, value: string) => new RegExp(externalIdPattern(value), "i").test(text);

describe("ExternalId masking regressions", () => {
  const trust = (statements: unknown[]) => policy(statements);
  const partner = (sid: string, ids: string | string[], extra: Record<string, unknown> = {}) => ({
    Sid: sid,
    Effect: "Allow",
    Principal: { AWS: "*" },
    Action: "sts:AssumeRole",
    Condition: { StringEquals: { "sts:ExternalId": ids } },
    ...extra,
  });

  it.each(["7", "Zq", "x9Z"])("masks the short value %j everywhere it stands as a token", (value) => {
    const text = trust([
      // The value also appears as its own Sid and as a path segment.
      partner(value, value, { Resource: undefined }),
      { Sid: "Wide", Effect: "Allow", Principal: { AWS: "*" }, Action: "sts:*", Condition: { StringEquals: { "aws:PrincipalTag/team": value } } },
    ]);
    const p = build(text, (id) => id.includes("#1") || id.includes(`sid:${value}`), "trust");
    expect(containsValue(sentText(p), value)).toBe(false);
    expect(p.content).toContain('"sts:ExternalId": "EXTERNAL_ID_1"');
    // The unmasked copy (screening only) still has it.
    expect(containsValue(p.unmaskedContent, value)).toBe(true);
  });

  it("does not rewrite a short value inside longer words or numbers", () => {
    const text = trust([partner("Partner", "10", { Principal: { AWS: ["*", "arn:aws:iam::111122223333:role/r10x"] } })]);
    const p = build(text, () => true, "trust");
    expect(p.content).toContain("role/r10x");
    // "10" as a token in the Version date is over-masked, the safe direction.
    expect(p.content).toContain('"Version": "2012-EXTERNAL_ID_1-17"');
    expect(containsValue(sentText(p), "10")).toBe(false);
  });

  it("gives a repeated value the same label every time, ignoring case", () => {
    const text = trust([
      partner("First", ["shared-ext-42", "SHARED-EXT-42"]),
      partner("Second", "other-ext-77", { Condition: { StringEquals: { "sts:ExternalId": "other-ext-77", "aws:PrincipalTag/x": "shared-ext-42" } } }),
    ]);
    const p = build(text, (id) => id.startsWith("IAM-TRUST-001") && id.includes("First"), "trust");
    expect(p.content.match(/EXTERNAL_ID_1/g)!.length).toBe(2);
    // Labels depend on the whole document, not on which statements are sent.
    const second = build(text, (id) => id.startsWith("IAM-TRUST-001") && id.includes("Second"), "trust");
    expect(second.content).toContain('"sts:ExternalId": "EXTERNAL_ID_2"');
    expect(second.content).toContain('"aws:PrincipalTag/x": "EXTERNAL_ID_1"');
    for (const payload of [p, second]) {
      for (const value of ["shared-ext-42", "other-ext-77"]) expect(containsValue(sentText(payload), value)).toBe(false);
    }
  });

  it("masks values in every cited statement of a policy-level finding", () => {
    const text = trust([partner("Dup", "ab"), partner("Dup", ["cd", "long-ext-value"])]);
    // Duplicate Sids: a policy-level finding, so every statement is cited.
    const finding = analyzeIamPolicy(text, { policyType: "trust" }).findings.find((f) => f.ruleId === "IAM-STRUCT-011");
    expect(finding?.severity).toBe("WARNING");
    const outcome = buildExplainPayload(text, finding!.id, "trust");
    if (!outcome.ok) throw new Error(outcome.reason);
    const sent = sentText(outcome.payload);
    expect(outcome.payload.contextLines).toContain("Statements included: all 2 statement(s)");
    for (const value of ["ab", "cd", "long-ext-value"]) expect(containsValue(sent, value)).toBe(false);
    expect(outcome.payload.content).toContain('"sts:ExternalId": "EXTERNAL_ID_1"');
    expect(outcome.payload.content).toContain('"EXTERNAL_ID_2",\n            "EXTERNAL_ID_3"');
  });

  it("keeps account-ID masking unchanged alongside ExternalId labels", () => {
    const text = trust([partner("Partner", "123456789012", { Principal: { AWS: ["*", "arn:aws:iam::444455556666:root"] } })]);
    const p = build(text, () => true, "trust");
    // A 12-digit ExternalId is an ExternalId first.
    expect(p.content).toContain('"sts:ExternalId": "EXTERNAL_ID_1"');
    expect(p.content).toContain("arn:aws:iam::ACCOUNT_ID_1:root");
    expect(sentText(p)).not.toMatch(/[0-9]{12}/);
  });
});
