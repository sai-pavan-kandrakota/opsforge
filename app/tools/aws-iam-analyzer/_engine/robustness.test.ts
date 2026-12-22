// Hostile or broken input must produce findings, never an exception, and in
// bounded time.
import { describe, expect, it } from "vitest";

import { CORPUS } from "../iamCorpus.testdata";
import { analyzeIamPolicy, RULE_IDS } from "./analyzeIamPolicy";
import { PARSE_LIMITS } from "./parsePolicy";

// Deterministic PRNG (mulberry32) so a failure is reproducible.
function random(seed: number) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const PIECES = ['"', "{", "}", "[", "]", ",", ":", "*", "?", "\\", "null", '"Allow"', '"Deny"', '"*"', '"Principal"', '"NotAction"', '"Condition"', "\n", "\u0000", "\uFEFF", "${aws:username}", "-1e999"];

function mutate(text: string, next: () => number): string {
  let out = text;
  const edits = 1 + Math.floor(next() * 4);
  for (let i = 0; i < edits; i += 1) {
    const at = Math.floor(next() * (out.length + 1));
    const choice = next();
    if (choice < 0.4) out = out.slice(0, at) + out.slice(at + 1 + Math.floor(next() * 8));
    else if (choice < 0.8) out = out.slice(0, at) + PIECES[Math.floor(next() * PIECES.length)] + out.slice(at);
    else out = out.slice(0, at) + out.slice(at, at + 20).split("").reverse().join("") + out.slice(at + 20);
  }
  return out;
}

const known = new Set<string>([...RULE_IDS, ...RULE_IDS.map((id) => id.split("-").slice(0, 2).join("-"))]);

describe("robustness", () => {
  it("never throws on randomly corrupted policies", () => {
    const next = random(20261221);
    const seeds = CORPUS.map((e) => e.policy).filter((p) => p.trim().length > 0);
    const started = performance.now();
    for (let i = 0; i < 3000; i += 1) {
      const input = mutate(seeds[i % seeds.length], next);
      const result = analyzeIamPolicy(input);
      expect(result.findings.length, input).toBeGreaterThan(0);
      for (const f of result.findings) expect(known.has(f.ruleId), f.ruleId).toBe(true);
      expect(result.findings.some((f) => f.ruleId === "IAM-STRUCT-099"), input).toBe(false);
    }
    expect(performance.now() - started).toBeLessThan(20_000);
  }, 30_000);

  it("rejects oversized input quickly", () => {
    const started = performance.now();
    const result = analyzeIamPolicy(" ".repeat(1_000_000) + "{}");
    expect(result.findings.map((f) => f.ruleId)).toEqual(["IAM-STRUCT-003"]);
    expect(performance.now() - started).toBeLessThan(1000);
  });

  it("handles deep nesting and wide documents within the limits", () => {
    const deep = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*","Condition":${"{\"a\":".repeat(40)}1${"}".repeat(40)}}]}`;
    expect(analyzeIamPolicy(deep).findings[0].ruleId).toBe("IAM-STRUCT-003");

    const statements = Array.from({ length: 400 }, (_, i) => ({ Sid: `S${i}`, Effect: "Allow", Action: ["s3:Get*", "iam:Pass*", "ec2:*"], Resource: [`arn:aws:s3:::b${i}/*`, "*"] }));
    const wide = JSON.stringify({ Version: "2012-10-17", Statement: statements });
    expect(wide.length).toBeLessThan(PARSE_LIMITS.maxChars);
    const started = performance.now();
    const result = analyzeIamPolicy(wide);
    expect(result.statementCount).toBe(400);
    expect(performance.now() - started).toBeLessThan(10_000);
  }, 30_000);

  it("survives adversarial strings in actions, resources and principals", () => {
    const long = "*a".repeat(200);
    const policy = JSON.stringify({
      Version: "2012-10-17",
      Statement: [
        { Effect: "Allow", Action: [`s3:${long}`, long], Resource: [`arn:aws:s3:::${long}`], Condition: { StringLike: { [long]: long } } },
        { Effect: "Deny", Action: [long], Resource: [long] },
        { Effect: "Allow", Principal: { AWS: [long], Federated: long, Service: long }, Action: "sts:AssumeRole" },
      ],
    });
    const started = performance.now();
    expect(() => analyzeIamPolicy(policy)).not.toThrow();
    expect(performance.now() - started).toBeLessThan(5000);
  });

  it("accepts non-string input defensively", () => {
    expect(analyzeIamPolicy(undefined as unknown as string).findings[0].ruleId).toBe("IAM-STRUCT-001");
  });
});
