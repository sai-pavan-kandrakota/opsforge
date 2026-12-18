import { describe, expect, it } from "vitest";

import { containsLikelySecret } from "./redact";

describe("containsLikelySecret", () => {
  it("flags an AWS access key id", () => {
    expect(containsLikelySecret("key: AKIAABCDEFGHIJKLMNOP")).toBe(true);
  });

  it("flags a GitHub personal access token", () => {
    expect(containsLikelySecret(`token: ghp_${"a".repeat(36)}`)).toBe(true);
  });

  it("flags a PEM private key header", () => {
    expect(containsLikelySecret("-----BEGIN RSA PRIVATE KEY-----")).toBe(true);
  });

  it("does not flag ordinary Kubernetes YAML", () => {
    const yaml = [
      "apiVersion: apps/v1",
      "kind: Deployment",
      "metadata:",
      "  name: api",
      "spec:",
      "  replicas: 3",
    ].join("\n");

    expect(containsLikelySecret(yaml)).toBe(false);
  });
});
