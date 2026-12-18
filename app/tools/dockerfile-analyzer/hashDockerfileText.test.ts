import { describe, expect, it } from "vitest";

import { hashDockerfileText } from "./ClientComponent";

describe("hashDockerfileText", () => {
  it("is stable for the same text", () => {
    const text = "FROM node:20-alpine\nUSER node\n";
    expect(hashDockerfileText(text)).toBe(hashDockerfileText(text));
  });

  it("differs when the text differs - this is what forces a FindingCard to remount, and so reset its AI explanation, when the underlying Dockerfile changes", () => {
    const before = "FROM node:20-alpine\nUSER node\n";
    const after = "FROM node:22-alpine\nUSER node\n";
    expect(hashDockerfileText(before)).not.toBe(hashDockerfileText(after));
  });

  it("differs for completely different example Dockerfiles, not just near-identical ones", () => {
    const a = "FROM node:20-alpine\nCMD [\"node\", \"server.js\"]\n";
    const b = "FROM python:3.12-slim\nCMD [\"python\", \"app.py\"]\n";
    expect(hashDockerfileText(a)).not.toBe(hashDockerfileText(b));
  });

  it("handles empty input without throwing", () => {
    expect(() => hashDockerfileText("")).not.toThrow();
  });
});
