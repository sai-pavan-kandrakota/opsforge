import { describe, expect, it } from "vitest";

import { analyzeTerraform, exampleTerraform } from "./ClientComponent";
import { containsLikelySecret } from "@/app/lib/ai/redact";

const terraformWithoutTags = `
resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}
`;

describe("analyzeTerraform (deterministic analyzer)", () => {
  it("produces findings and severities independent of any AI feature", () => {
    const first = analyzeTerraform(terraformWithoutTags);
    const second = analyzeTerraform(terraformWithoutTags);

    // Calling it twice must be identical - nothing about this function
    // depends on network state, API keys, or AI availability.
    expect(second).toEqual(first);

    const taggingFinding = first.find((finding) =>
      finding.title.toLowerCase().includes("tags")
    );
    expect(taggingFinding).toBeDefined();
  });

  it("still analyzes the bundled example Terraform without throwing", () => {
    expect(() => analyzeTerraform(exampleTerraform)).not.toThrow();
  });
});

describe("the bundled Terraform example and the AI redaction guard", () => {
  it("no longer trips the credential redaction guard - a first-time user clicking Explain with AI on the unmodified example should get an explanation, not a rejection", () => {
    expect(containsLikelySecret(exampleTerraform)).toBe(false);
  });

  it("still declares db_password as a sensitive variable, just without a hardcoded literal default", () => {
    expect(exampleTerraform).toContain('variable "db_password"');
    expect(exampleTerraform).toMatch(/sensitive\s*=\s*true/);
    expect(exampleTerraform).not.toMatch(/default\s*=\s*"[^"]*ChangeMe/i);
  });
});
