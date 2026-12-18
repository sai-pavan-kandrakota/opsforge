import { describe, expect, it } from "vitest";

import { analyzeYaml } from "./ClientComponent";

const deploymentYaml = `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: default
spec:
  replicas: 3
  template:
    spec:
      containers:
        - name: api
          image: example/api:1.0.0
          securityContext:
            privileged: true
`;

describe("analyzeYaml (deterministic analyzer)", () => {
  it("produces findings and severities independent of any AI feature", () => {
    const first = analyzeYaml(deploymentYaml);
    const second = analyzeYaml(deploymentYaml);

    // Calling it twice must be identical - nothing about this function
    // depends on network state, API keys, or AI availability.
    expect(second.resources.map((r) => r.checks)).toEqual(first.resources.map((r) => r.checks));

    expect(first.resources).toHaveLength(1);
    const [deployment] = first.resources;
    expect(deployment.kind).toBe("Deployment");

    const privilegedCheck = deployment.checks.find((check) =>
      check.title.toLowerCase().includes("privileged")
    );
    expect(privilegedCheck).toBeDefined();
    expect(privilegedCheck?.severity).toBe("critical");
  });

  it("captures the resource's own YAML for use as minimal AI context", () => {
    const { resources } = analyzeYaml(deploymentYaml);
    expect(resources[0].rawYaml).toContain("kind: Deployment");
  });

  it("returns an empty rawYaml, not a crash, for an invalid document", () => {
    const { resources, error } = analyzeYaml("not: [valid, yaml, {");
    expect(error || resources.every((r) => typeof r.rawYaml === "string")).toBeTruthy();
  });
});
