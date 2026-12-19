import { describe, expect, it } from "vitest";

import { hashContentForKey } from "./contentHashKey";

describe("hashContentForKey", () => {
  it("is stable for the same text", () => {
    const text = "resource \"aws_vpc\" \"main\" {\n  cidr_block = \"10.0.0.0/16\"\n}\n";
    expect(hashContentForKey(text)).toBe(hashContentForKey(text));
  });

  it("differs when the text differs - this is what forces a content-keyed component to remount, and so reset its AI explanation, when the underlying input changes", () => {
    const before = "cidr_block = \"10.0.0.0/16\"";
    const after = "cidr_block = \"10.0.0.0/8\"";
    expect(hashContentForKey(before)).not.toBe(hashContentForKey(after));
  });

  it("differs across unrelated inputs from different analyzers (Dockerfile vs Terraform shaped text)", () => {
    const dockerfile = "FROM node:20-alpine\nCMD [\"node\", \"server.js\"]\n";
    const terraform = "resource \"aws_vpc\" \"main\" {\n  cidr_block = \"10.0.0.0/16\"\n}\n";
    expect(hashContentForKey(dockerfile)).not.toBe(hashContentForKey(terraform));
  });

  it("handles empty input without throwing", () => {
    expect(() => hashContentForKey("")).not.toThrow();
  });
});
