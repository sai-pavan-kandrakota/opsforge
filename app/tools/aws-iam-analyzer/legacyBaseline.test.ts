// Freezes the behavior of the analyzer currently shipped on the page
// (ClientComponent's analyzePolicy) before its engine is replaced, so every
// difference between the two is visible and reviewed rather than silent.
// legacyBaseline.fixture.json was generated from the unmodified engine.
import { describe, expect, it } from "vitest";

import { analyzePolicy, examplePolicy } from "./legacyAnalyzePolicy.testdata";
import { CORPUS } from "./iamCorpus.testdata";
import baseline from "./legacyBaseline.fixture.json";

const frozen = baseline as Record<string, unknown>;

describe("legacy IAM analyzer baseline", () => {
  it("covers every corpus policy", () => {
    expect(Object.keys(frozen).sort()).toEqual(CORPUS.map((entry) => entry.name).sort());
  });

  for (const entry of CORPUS) {
    it(`is unchanged for ${entry.name}`, () => {
      expect(analyzePolicy(entry.policy)).toEqual(frozen[entry.name]);
    });
  }

  it("still reports the example policy's admin statement as CRITICAL", () => {
    const findings = analyzePolicy(examplePolicy);
    expect(findings.find((f) => f.title === 'Wildcard Action: "*"')?.severity).toBe("CRITICAL");
  });
});
