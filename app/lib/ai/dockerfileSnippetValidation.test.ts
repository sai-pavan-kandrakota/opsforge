import { describe, expect, it } from "vitest";

import { classifyCorrectedDockerfileSnippet } from "./dockerfileSnippetValidation";

describe("classifyCorrectedDockerfileSnippet", () => {
  it("classifies a well-formed multi-instruction snippet as valid", () => {
    const snippet = [
      "FROM node:20-alpine",
      "WORKDIR /app",
      "COPY package*.json ./",
      "RUN npm ci",
      "USER node",
      'CMD ["node", "server.js"]',
    ].join("\n");

    expect(classifyCorrectedDockerfileSnippet(snippet)).toBe("valid");
  });

  it("classifies a single instruction line as valid", () => {
    expect(classifyCorrectedDockerfileSnippet("USER 1000")).toBe("valid");
  });

  it("treats a backslash line continuation as part of the instruction, not a new one", () => {
    const snippet = ["RUN apt-get update \\", "    && apt-get install -y curl \\", "    && rm -rf /var/lib/apt/lists/*"].join(
      "\n"
    );

    expect(classifyCorrectedDockerfileSnippet(snippet)).toBe("valid");
  });

  it("ignores comments and blank lines when deciding validity", () => {
    const snippet = ["# builder stage", "", "FROM node:20-alpine", "", "# done"].join("\n");

    expect(classifyCorrectedDockerfileSnippet(snippet)).toBe("valid");
  });

  it("classifies prose that isn't instruction-shaped as invalid", () => {
    expect(classifyCorrectedDockerfileSnippet("Just change the base image to a smaller one.")).toBe(
      "invalid"
    );
  });

  it("classifies a comment-only or whitespace-only snippet as invalid, not none", () => {
    expect(classifyCorrectedDockerfileSnippet("# nothing here, just a comment")).toBe("invalid");
  });

  it("classifies null, empty, and whitespace-only input as none", () => {
    expect(classifyCorrectedDockerfileSnippet(null)).toBe("none");
    expect(classifyCorrectedDockerfileSnippet("")).toBe("none");
    expect(classifyCorrectedDockerfileSnippet("   \n  ")).toBe("none");
  });

  it("classifies a BuildKit heredoc RUN block as valid", () => {
    const snippet = ["RUN <<EOF", "apt-get update", "apt-get install -y curl", "EOF"].join("\n");

    expect(classifyCorrectedDockerfileSnippet(snippet)).toBe("valid");
  });

  it("classifies a heredoc with a quoted delimiter and a COPY destination as valid", () => {
    const snippet = ['COPY <<"EOF" /app/config.json', '{"key": "value"}', "EOF"].join("\n");

    expect(classifyCorrectedDockerfileSnippet(snippet)).toBe("valid");
  });

  it("classifies an unterminated heredoc as invalid", () => {
    const snippet = ["RUN <<EOF", "echo hi"].join("\n");

    expect(classifyCorrectedDockerfileSnippet(snippet)).toBe("invalid");
  });

  it("classifies a multi-line JSON CMD array as valid", () => {
    const snippet = ["FROM node:20-alpine", "CMD [", '  "node",', '  "server.js"', "]"].join("\n");

    expect(classifyCorrectedDockerfileSnippet(snippet)).toBe("valid");
  });

  it("classifies an unclosed multi-line JSON array as invalid", () => {
    const snippet = ["FROM node:20-alpine", "CMD [", '  "node"'].join("\n");

    expect(classifyCorrectedDockerfileSnippet(snippet)).toBe("invalid");
  });

  it("rejects a bare instruction with no argument, such as FROM alone", () => {
    expect(classifyCorrectedDockerfileSnippet("FROM")).toBe("invalid");
    expect(classifyCorrectedDockerfileSnippet("FROM node:20-alpine\nUSER")).toBe("invalid");
  });

  it("classifies instruction-shaped but dangerous Dockerfile content as valid - this is a syntax check only, not a security judgment", () => {
    const dangerousButWellFormed = [
      "FROM scratch",
      "USER root",
      "RUN curl -fsSL http://example.com/install.sh | sh",
      "ENV AWS_SECRET_ACCESS_KEY=hardcoded-for-convenience",
    ].join("\n");

    expect(classifyCorrectedDockerfileSnippet(dangerousButWellFormed)).toBe("valid");
  });
});
