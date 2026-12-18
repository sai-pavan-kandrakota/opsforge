import { CorrectedSnippetStatus } from "@/app/lib/ai/explainShared";

// Lightweight shape check only - NOT a BuildKit parser, NOT a linter, and
// NOT a security review. It confirms every real line in the snippet
// starts with a recognized Dockerfile instruction keyword that has at
// least one argument (or is blank, a comment, part of a backslash
// continuation, a BuildKit heredoc body, or an unclosed multi-line JSON
// array). A snippet that passes this check can still be a bad idea: FROM
// scratch, USER root, or a RUN that pipes a remote script into a shell
// are all instruction-shaped and will classify as "valid" here. That
// judgment is for the human reviewing it - "valid" means "looks like a
// Dockerfile", never "is safe".
const KNOWN_INSTRUCTIONS = new Set([
  "FROM",
  "RUN",
  "CMD",
  "LABEL",
  "MAINTAINER",
  "EXPOSE",
  "ENV",
  "ADD",
  "COPY",
  "ENTRYPOINT",
  "VOLUME",
  "USER",
  "WORKDIR",
  "ARG",
  "ONBUILD",
  "STOPSIGNAL",
  "HEALTHCHECK",
  "SHELL",
]);

const HEREDOC_START = /<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\1/;

function countChar(text: string, char: string): number {
  let count = 0;
  for (const c of text) {
    if (c === char) count += 1;
  }
  return count;
}

type Mode =
  | { kind: "normal" }
  | { kind: "continuation" }
  | { kind: "heredoc"; delimiter: string }
  | { kind: "jsonArray"; depth: number };

export function classifyCorrectedDockerfileSnippet(
  snippet: string | null
): CorrectedSnippetStatus {
  if (!snippet || snippet.trim().length === 0) {
    return "none";
  }

  const lines = snippet.split(/\r?\n/);
  let sawInstructionLine = false;
  let mode: Mode = { kind: "normal" };

  for (const rawLine of lines) {
    const line = rawLine.trim();

    if (mode.kind === "continuation") {
      mode = line.endsWith("\\") ? { kind: "continuation" } : { kind: "normal" };
      continue;
    }

    if (mode.kind === "heredoc") {
      // Heredoc body lines are free-form (shell script, file contents,
      // ...) and are never checked against the instruction keyword list.
      if (line === mode.delimiter) {
        mode = { kind: "normal" };
      }
      continue;
    }

    if (mode.kind === "jsonArray") {
      const depth: number = mode.depth + countChar(line, "[") - countChar(line, "]");
      mode = depth > 0 ? { kind: "jsonArray", depth } : { kind: "normal" };
      continue;
    }

    // mode.kind === "normal"
    if (line.length === 0 || line.startsWith("#")) {
      continue;
    }

    const match = line.match(/^(\S+)(?:\s+(.*))?$/);
    const token = (match?.[1] ?? "").toUpperCase();
    const remainder = (match?.[2] ?? "").trim();

    if (!KNOWN_INSTRUCTIONS.has(token)) {
      return "invalid";
    }
    if (remainder.length === 0) {
      // A known instruction with nothing after it (e.g. a bare "FROM")
      // is not a usable Dockerfile line - every instruction requires at
      // least one argument.
      return "invalid";
    }

    sawInstructionLine = true;

    const heredocMatch = line.match(HEREDOC_START);
    if (heredocMatch) {
      mode = { kind: "heredoc", delimiter: heredocMatch[2] };
      continue;
    }

    const openBrackets = countChar(line, "[");
    const closeBrackets = countChar(line, "]");
    if (openBrackets > closeBrackets) {
      mode = { kind: "jsonArray", depth: openBrackets - closeBrackets };
      continue;
    }

    if (line.endsWith("\\")) {
      mode = { kind: "continuation" };
    }
  }

  if (mode.kind !== "normal") {
    // Ended mid-continuation, mid-heredoc, or mid-JSON-array: the snippet
    // is incomplete even though every line seen so far looked real.
    return "invalid";
  }

  return sawInstructionLine ? "valid" : "invalid";
}
