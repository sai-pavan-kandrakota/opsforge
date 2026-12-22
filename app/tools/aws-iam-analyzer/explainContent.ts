// Builds what the IAM "Explain with AI" route sends to the AI provider, from
// the policy text alone. Server-side only; pure and deterministic.
//
// - The finding is re-derived by running the deterministic analyzer, never
//   taken from the caller.
// - Only the statements the finding cites are sent (all statements for a
//   policy-level finding), re-serialized from the parse tree. The output is
//   built as text, never as a JavaScript object, so keys such as
//   "__proto__" cannot affect anything.
// - 12-digit AWS account IDs are replaced by ACCOUNT_ID_1, ACCOUNT_ID_2, ...
//   and sts:ExternalId values by EXTERNAL_ID_1, EXTERNAL_ID_2, ..., in the
//   statements and in all finding text alike. The same value always gets the
//   same label; labels are numbered in order of first appearance.
import type { ExplainFindingCore } from "@/app/lib/ai/explainShared";

import { analyzeIamPolicy, IamFinding } from "./_engine/analyzeIamPolicy";
import { JsonNode, parsePolicyJson } from "./_engine/parsePolicy";
import { IamPolicyTypeChoice, isExplainableFinding } from "./explainTypes";

export const MAX_SENT_CHARS = 16_000;

// How an ExternalId value is found in text, whatever its length:
// - every value, under any sts:ExternalId key, is replaced structurally;
// - elsewhere, matching ignores case, and a value of this length or more is
//   replaced wherever it occurs, even inside a longer word;
// - a shorter value (1-3 characters) is replaced wherever it stands as a
//   whole token (not next to a letter or digit). Replacing "1" inside
//   "2012-10-17" or an ARN would destroy the text without hiding anything.
//   This can over-mask unrelated identical tokens (for example "10" in the
//   Version date), which is the safe direction.
export const SUBSTRING_EXTERNAL_ID_LENGTH = 4;

const ACCOUNT_ID = /(?<![0-9])[0-9]{12}(?![0-9])/g;

export type ExplainPayload = {
  finding: IamFinding;
  core: ExplainFindingCore;
  contextLines: string[];
  // Sent to the provider.
  content: string;
  // The same text before masking. Used only for the credential scan, never
  // sent.
  unmaskedContent: string;
  unmaskedMetadata: string[];
  maskedMetadata: string[];
};

export type BuildFailure =
  | "unanalyzable"
  | "finding_not_found"
  | "finding_not_explainable"
  | "content_too_large";

export type BuildOutcome = { ok: true; payload: ExplainPayload } | { ok: false; reason: BuildFailure };

function isExternalIdKey(key: string): boolean {
  return key.toLowerCase() === "sts:externalid";
}

function lastEntry(node: JsonNode, name: string): JsonNode | null {
  if (node.kind !== "object") return null;
  let found: JsonNode | null = null;
  // Same rule as the analyzer's element lookup: any casing, last one wins.
  for (const entry of node.entries) {
    if (entry.key.toLowerCase() === name) found = entry.value;
  }
  return found;
}

// In order of first appearance in the document.
function collectExternalIds(node: JsonNode, under: boolean, out: string[]): void {
  switch (node.kind) {
    case "string":
      if (under) out.push(node.value);
      return;
    case "number":
      if (under) out.push(node.raw);
      return;
    case "array":
      for (const item of node.items) collectExternalIds(item, under, out);
      return;
    case "object":
      for (const entry of node.entries) collectExternalIds(entry.value, under || isExternalIdKey(entry.key), out);
      return;
    default:
      return;
  }
}

const escapeRegExp = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

export function externalIdPattern(value: string): string {
  const escaped = escapeRegExp(value);
  return value.length >= SUBSTRING_EXTERNAL_ID_LENGTH ? escaped : `(?<![A-Za-z0-9])${escaped}(?![A-Za-z0-9])`;
}

class Masker {
  private readonly accounts = new Map<string, string>();
  // Lower-cased value -> label.
  private readonly externalIds = new Map<string, string>();
  private readonly externalIdRegExp: RegExp | null;

  constructor(externalIds: string[]) {
    for (const value of externalIds) {
      const key = value.toLowerCase();
      if (value.length > 0 && !this.externalIds.has(key)) {
        this.externalIds.set(key, `EXTERNAL_ID_${this.externalIds.size + 1}`);
      }
    }
    // Longest first, so a value that contains another is replaced whole.
    const values = [...this.externalIds.keys()].sort(
      (a, b) => b.length - a.length || (a < b ? -1 : a > b ? 1 : 0)
    );
    this.externalIdRegExp = values.length > 0 ? new RegExp(values.map(externalIdPattern).join("|"), "gi") : null;
  }

  externalIdLabel(value: string): string {
    return value.length === 0 ? value : (this.externalIds.get(value.toLowerCase()) ?? "EXTERNAL_ID");
  }

  // One pass each, so an inserted label is never matched again. Apply once
  // per string.
  mask(text: string): string {
    const out = this.externalIdRegExp
      ? text.replace(this.externalIdRegExp, (match) => this.externalIdLabel(match))
      : text;
    return out.replace(ACCOUNT_ID, (id) => {
      let label = this.accounts.get(id);
      if (!label) {
        label = `ACCOUNT_ID_${this.accounts.size + 1}`;
        this.accounts.set(id, label);
      }
      return label;
    });
  }
}

type Transform = (text: string) => string;

// `externalIdLabel` (null: no redaction) labels values that sit below an
// sts:ExternalId key; `under` says whether this node does.
type SerializeOptions = { transform: Transform; externalIdLabel: Transform | null };

function serialize(node: JsonNode, depth: number, options: SerializeOptions, under: boolean): string {
  const inner = "  ".repeat(depth + 1);
  const outer = "  ".repeat(depth);
  const label = under ? options.externalIdLabel : null;
  switch (node.kind) {
    case "string":
      return JSON.stringify(label ? label(node.value) : options.transform(node.value));
    case "number": {
      if (label) return JSON.stringify(label(node.raw));
      const masked = options.transform(node.raw);
      return masked === node.raw ? node.raw : JSON.stringify(masked);
    }
    case "boolean":
      return node.value ? "true" : "false";
    case "null":
      return "null";
    case "array":
      if (node.items.length === 0) return "[]";
      return `[\n${node.items.map((item) => inner + serialize(item, depth + 1, options, under)).join(",\n")}\n${outer}]`;
    case "object":
      if (node.entries.length === 0) return "{}";
      return `{\n${node.entries
        .map(
          (entry) =>
            `${inner}${JSON.stringify(options.transform(entry.key))}: ${serialize(
              entry.value,
              depth + 1,
              options,
              under || isExternalIdKey(entry.key)
            )}`
        )
        .join(",\n")}\n${outer}}`;
  }
}

function buildDocument(
  version: JsonNode | null,
  statementNode: JsonNode,
  selected: JsonNode[],
  options: SerializeOptions
): string {
  const parts: string[] = [];
  if (version) parts.push(`  "Version": ${serialize(version, 1, options, false)}`);
  const statements =
    statementNode.kind === "array"
      ? selected.length === 0
        ? "[]"
        : `[\n${selected.map((node) => "    " + serialize(node, 2, options, false)).join(",\n")}\n  ]`
      : serialize(statementNode, 1, options, false);
  parts.push(`  "Statement": ${statements}`);
  return `{\n${parts.join(",\n")}\n}`;
}

const identity: Transform = (text) => text;

export function buildExplainPayload(
  policyText: string,
  findingId: string,
  policyType: IamPolicyTypeChoice
): BuildOutcome {
  const parsed = parsePolicyJson(policyText);
  if (!parsed.ok) return { ok: false, reason: "unanalyzable" };

  const analysis = analyzeIamPolicy(policyText, { policyType });
  const finding = analysis.findings.find((f) => f.id === findingId);
  if (!finding) return { ok: false, reason: "finding_not_found" };
  if (!isExplainableFinding(finding)) {
    return { ok: false, reason: "finding_not_explainable" };
  }

  const statementNode = lastEntry(parsed.root, "statement");
  if (!statementNode || (statementNode.kind !== "array" && statementNode.kind !== "object")) {
    return { ok: false, reason: "unanalyzable" };
  }
  const version = lastEntry(parsed.root, "version");
  const allNodes = statementNode.kind === "array" ? statementNode.items : [statementNode];

  const cited = [
    ...new Set(finding.evidence.map((e) => e.statementIndex).filter((i): i is number => i !== null)),
  ]
    .filter((i) => i >= 0 && i < allNodes.length)
    .sort((a, b) => a - b);
  const indexes = cited.length > 0 ? cited : allNodes.map((_, i) => i);
  const selected = indexes.map((i) => allNodes[i]);

  const externalIds: string[] = [];
  collectExternalIds(parsed.root, false, externalIds);
  const masker = new Masker(externalIds);
  const mask: Transform = (text) => masker.mask(text);
  const externalIdLabel: Transform = (value) => masker.externalIdLabel(value);

  // The statements are masked first, so account labels are numbered in the
  // order they appear in the policy.
  const content = buildDocument(version, statementNode, selected, { transform: mask, externalIdLabel });
  if (content.length > MAX_SENT_CHARS) return { ok: false, reason: "content_too_large" };
  const unmaskedContent = buildDocument(version, statementNode, selected, { transform: identity, externalIdLabel: null });

  const typeLabel = analysis.policyType ?? "unknown";
  const included =
    statementNode.kind === "object"
      ? "the policy's only statement"
      : indexes.length === allNodes.length
        ? `all ${allNodes.length} statement(s)`
        : `${indexes.map((i) => `Statement[${i}]`).join(", ")} of ${allNodes.length} statements (the others are omitted)`;

  const unmaskedMetadata = [finding.title, finding.description, finding.recommendation, finding.risk];
  const unmaskedContext = [
    `Rule: ${finding.ruleId}`,
    `Confidence: ${finding.confidence}`,
    `Policy type analyzed as: ${typeLabel}`,
    `Statements included: ${included}`,
    `Risk: ${finding.risk}`,
    "AWS account IDs are replaced by ACCOUNT_ID_n labels and sts:ExternalId values by EXTERNAL_ID_n labels. " +
      "This analyzer reviews one document as written and does not determine effective AWS permissions.",
  ];
  // Every string is masked exactly once, from its unmasked form.
  const [title, description, recommendation] = unmaskedMetadata.map(mask);
  const contextLines = unmaskedContext.map(mask);

  return {
    ok: true,
    payload: {
      finding,
      core: {
        title,
        severity: finding.severity === "CRITICAL" ? "critical" : "warning",
        description,
        recommendation,
      },
      contextLines,
      content,
      unmaskedContent,
      unmaskedMetadata: [...unmaskedMetadata, ...unmaskedContext],
      maskedMetadata: [title, description, recommendation, ...contextLines],
    },
  };
}

// Light syntax check of a model-suggested policy snippet: does it parse as
// a JSON object with the analyzer's own strict parser. It says nothing about
// whether the suggestion is correct or safe.
export function classifyCorrectedPolicy(snippet: string | null): "none" | "valid" | "invalid" {
  if (!snippet || snippet.trim().length === 0) return "none";
  const parsed = parsePolicyJson(snippet);
  return parsed.ok && parsed.root.kind === "object" ? "valid" : "invalid";
}
