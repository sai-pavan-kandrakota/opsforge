import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

import { CORPUS } from "../iamCorpus.testdata";
import { analyzeIamPolicy } from "./analyzeIamPolicy";

describe("determinism and stable IDs", () => {
  it("returns identical results on every run", () => {
    for (const entry of CORPUS) {
      const first = analyzeIamPolicy(entry.policy);
      for (let i = 0; i < 20; i += 1) expect(analyzeIamPolicy(entry.policy)).toEqual(first);
    }
    // CPU-bound (81 policies x 20 runs): an explicit limit, so a loaded
    // machine does not fail it on vitest's 5 s default.
  }, 30_000);

  it("gives unique finding IDs within a result", () => {
    for (const entry of CORPUS) {
      const ids = analyzeIamPolicy(entry.policy).findings.map((f) => f.id);
      expect(new Set(ids).size, entry.name).toBe(ids.length);
    }
  });

  it("keeps IDs and severities when keys are reordered", () => {
    const a = JSON.stringify({ Version: "2012-10-17", Statement: [{ Sid: "S", Effect: "Allow", Action: ["iam:PassRole", "ec2:RunInstances"], Resource: "*" }] });
    const b = JSON.stringify({ Statement: [{ Resource: "*", Action: ["iam:PassRole", "ec2:RunInstances"], Effect: "Allow", Sid: "S" }], Version: "2012-10-17" });
    const summary = (text: string) => analyzeIamPolicy(text).findings.map((f) => `${f.id}=${f.severity}`).sort();
    expect(summary(b)).toEqual(summary(a));
  });

  it("keeps IDs of statements with a Sid when statements are reordered", () => {
    const one = { Sid: "Secrets", Effect: "Allow", Action: "secretsmanager:GetSecretValue", Resource: "*" };
    const two = { Sid: "Commands", Effect: "Allow", Action: "ssm:SendCommand", Resource: "*" };
    const ids = (statements: object[]) =>
      analyzeIamPolicy(JSON.stringify({ Version: "2012-10-17", Statement: statements })).findings.map((f) => f.id).sort();
    expect(ids([two, one])).toEqual(ids([one, two]));
  });

  it("does not change IDs when only wording would change", () => {
    const [finding] = analyzeIamPolicy(JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] })).findings;
    expect(finding.id).toBe("IAM-ADMIN-001:#1");
  });

  it("orders findings CRITICAL, WARNING, PASS", () => {
    const rank = { CRITICAL: 0, WARNING: 1, PASS: 2 };
    for (const entry of CORPUS) {
      const ranks = analyzeIamPolicy(entry.policy).findings.map((f) => rank[f.severity]);
      expect(ranks).toEqual([...ranks].sort((x, y) => x - y));
    }
  });
});

describe("no network, no AWS, no credentials", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("never calls fetch while analyzing", () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);
    for (const entry of CORPUS) analyzeIamPolicy(entry.policy);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("imports nothing but its own modules", () => {
    const dir = path.resolve(__dirname);
    const sources = [...readdirSync(dir), ...readdirSync(path.join(dir, "rules")).map((f) => `rules/${f}`)]
      .filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"));
    expect(sources.length).toBeGreaterThan(5);
    for (const file of sources) {
      const text = readFileSync(path.join(dir, file), "utf8");
      const imports = [...text.matchAll(/from\s+"([^"]+)"/g)].map((m) => m[1]);
      expect(imports.filter((spec) => !spec.startsWith(".")), file).toEqual([]);
      expect(text, file).not.toMatch(/\bfetch\(|XMLHttpRequest|process\.env|console\./);
    }
  });
});
