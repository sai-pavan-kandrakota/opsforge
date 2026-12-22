import { describe, expect, it } from "vitest";

import { analyzeGitHubActionsWorkflow, exampleWorkflow } from "./ClientComponent";
import { scanForSecrets } from "@/app/lib/ai/redact";

const simpleWorkflow = `
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
`;

describe("analyzeGitHubActionsWorkflow (deterministic analyzer)", () => {
  it("produces findings and severities independent of any AI feature", () => {
    const first = analyzeGitHubActionsWorkflow(simpleWorkflow);
    const second = analyzeGitHubActionsWorkflow(simpleWorkflow);

    // Calling it twice must be identical - nothing about this function
    // depends on network state, API keys, or AI availability.
    expect(second).toEqual(first);

    const nameFinding = first.find((finding) => finding.title === "Workflow name configured");
    expect(nameFinding).toBeDefined();
    expect(nameFinding?.severity).toBe("PASS");
  });

  it("still analyzes the bundled example workflow without throwing", () => {
    expect(() => analyzeGitHubActionsWorkflow(exampleWorkflow)).not.toThrow();
  });
});

describe("the bundled example workflow and the AI redaction guard", () => {
  it("contains a secrets.* reference by design (demonstrating the analyzer's own 'don't log secrets' finding), which must not block Explain with AI", () => {
    expect(exampleWorkflow).toContain("secrets.AWS_SECRET_ACCESS_KEY");

    // The shared rule matches the NAME on both sides of the example's
    // `AWS_SECRET_ACCESS_KEY=${{ secrets.AWS_SECRET_ACCESS_KEY }}`; the
    // workflow-aware scan must recognize both as a reference, not a value.
    expect(scanForSecrets(exampleWorkflow)).toEqual({ status: "secret_detected" });
    expect(scanForSecrets(exampleWorkflow, "github-actions")).toEqual({ status: "clean" });
  });
});
