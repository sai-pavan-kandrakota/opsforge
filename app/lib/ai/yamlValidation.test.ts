import { describe, expect, it } from "vitest";

import { classifyCorrectedYaml } from "./yamlValidation";

describe("classifyCorrectedYaml", () => {
  it("classifies a well-formed YAML mapping as valid", () => {
    const validYaml = [
      "apiVersion: apps/v1",
      "kind: Deployment",
      "spec:",
      "  template:",
      "    spec:",
      "      containers:",
      "        - name: api",
      "          securityContext:",
      "            privileged: false",
    ].join("\n");

    expect(classifyCorrectedYaml(validYaml)).toBe("valid");
  });

  it("classifies malformed YAML as invalid", () => {
    expect(classifyCorrectedYaml("containers: [name: api, unterminated")).toBe("invalid");
  });

  it("classifies a multi-document stream as invalid", () => {
    // A corrected snippet should be exactly one resource - js-yaml rejects
    // more than one document from a single load() call.
    expect(classifyCorrectedYaml("kind: Pod\n---\nkind: Pod\n")).toBe("invalid");
  });

  it("classifies a bare scalar or list as invalid, since a manifest snippet must be a mapping", () => {
    expect(classifyCorrectedYaml("just a plain string, not a manifest")).toBe("invalid");
    expect(classifyCorrectedYaml("- item one\n- item two\n")).toBe("invalid");
  });

  it("classifies null, empty, and whitespace-only input as none", () => {
    expect(classifyCorrectedYaml(null)).toBe("none");
    expect(classifyCorrectedYaml("")).toBe("none");
    expect(classifyCorrectedYaml("   \n  ")).toBe("none");
  });

  it("classifies syntactically valid but dangerous Kubernetes configuration as valid - this is a syntax check only, not a security judgment", () => {
    const dangerousButWellFormed = [
      "apiVersion: v1",
      "kind: Pod",
      "spec:",
      "  hostNetwork: true",
      "  hostPID: true",
      "  containers:",
      "    - name: api",
      "      securityContext:",
      "        privileged: true",
      "      volumeMounts:",
      "        - name: host-root",
      "          mountPath: /host",
      "  volumes:",
      "    - name: host-root",
      "      hostPath:",
      "        path: /",
    ].join("\n");

    // classifyCorrectedYaml has no opinion on privileged/hostNetwork/hostPath -
    // that judgment belongs to the deterministic analyzer and the human
    // reviewer, never to this syntax check.
    expect(classifyCorrectedYaml(dangerousButWellFormed)).toBe("valid");
  });
});
