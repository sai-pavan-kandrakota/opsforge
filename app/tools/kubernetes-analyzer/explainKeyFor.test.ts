import { describe, expect, it } from "vitest";

import { Check, ResourceResult, explainKeyFor } from "./ClientComponent";

const resourceA: ResourceResult = {
  apiVersion: "apps/v1",
  kind: "Deployment",
  name: "api",
  namespace: "default",
  checks: [],
  rawYaml: "kind: Deployment\nmetadata:\n  name: api\n",
};

const resourceB: ResourceResult = {
  ...resourceA,
  name: "worker",
  rawYaml: "kind: Deployment\nmetadata:\n  name: worker\n",
};

const checkA: Check = {
  title: "Privileged container",
  severity: "critical",
  description: "Container runs as privileged.",
};

const checkB: Check = {
  title: "Privileged container",
  severity: "critical",
  description: "A different container, also privileged.",
};

describe("explainKeyFor", () => {
  it("is stable for the same resource, check, and index", () => {
    expect(explainKeyFor(resourceA, checkA, 0)).toBe(explainKeyFor(resourceA, checkA, 0));
  });

  it("differs when the resource is different, even at the same check/index", () => {
    expect(explainKeyFor(resourceA, checkA, 0)).not.toBe(explainKeyFor(resourceB, checkA, 0));
  });

  it("differs when the check's description differs, even with the same title/resource/index - this is what prevents a re-analysis from reusing a stale explanation for a same-titled but different finding", () => {
    expect(explainKeyFor(resourceA, checkA, 0)).not.toBe(explainKeyFor(resourceA, checkB, 0));
  });

  it("differs by index when title and description happen to repeat within one resource", () => {
    expect(explainKeyFor(resourceA, checkA, 0)).not.toBe(explainKeyFor(resourceA, checkA, 1));
  });
});
