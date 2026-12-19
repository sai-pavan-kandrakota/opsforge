import { describe, expect, it } from "vitest";

import { findMatchingBraceEnd, isBalanced, sanitizeHcl } from "./hclLexer";

describe("sanitizeHcl", () => {
  it("blanks string, comment, and heredoc content while preserving length and newlines", () => {
    const input = '# comment with a { brace\nname = "value with a { brace"';
    const { sanitized, ok } = sanitizeHcl(input);

    expect(ok).toBe(true);
    expect(sanitized.length).toBe(input.length);
    expect(sanitized).not.toContain("{");
    expect(sanitized.split("\n")).toHaveLength(2);
  });

  it("reports ok: false for an unterminated string", () => {
    const { ok } = sanitizeHcl('name = "unterminated');
    expect(ok).toBe(false);
  });

  it("reports ok: false for an unterminated heredoc", () => {
    const { ok } = sanitizeHcl("policy = <<EOF\nbody with no closing delimiter");
    expect(ok).toBe(false);
  });
});

describe("isBalanced", () => {
  it("accepts balanced, mismatched-type-free delimiters", () => {
    expect(isBalanced("{ [ ( ) ] }")).toBe(true);
  });

  it("rejects mismatched delimiter types even when counts balance", () => {
    expect(isBalanced("{ ] ")).toBe(false);
    expect(isBalanced("( }")).toBe(false);
  });
});

describe("findMatchingBraceEnd", () => {
  it("finds the matching close brace for a simple block", () => {
    const sanitized = "variable        {  foo  }";
    const openIndex = sanitized.indexOf("{");
    const closeIndex = findMatchingBraceEnd(sanitized, openIndex);

    expect(closeIndex).toBe(sanitized.lastIndexOf("}"));
  });

  it("skips past nested blocks to find the OUTER matching brace", () => {
    const sanitized = "resource        { ingress { from = 80 } to = 80 }";
    const openIndex = sanitized.indexOf("{");
    const closeIndex = findMatchingBraceEnd(sanitized, openIndex);

    expect(closeIndex).toBe(sanitized.length - 1);
    expect(sanitized[closeIndex!]).toBe("}");
  });

  it("returns null for an unterminated block", () => {
    const sanitized = "resource { foo = 1";
    const openIndex = sanitized.indexOf("{");
    expect(findMatchingBraceEnd(sanitized, openIndex)).toBeNull();
  });

  it("returns null when the given index is not actually an opening brace", () => {
    expect(findMatchingBraceEnd("resource { }", 0)).toBeNull();
  });
});
