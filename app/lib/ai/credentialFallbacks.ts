// Finds a hardcoded fallback for a credential by the name of what is referred
// to, rather than by the key it is assigned to:
//   APP_VALUE: ${{ secrets.DB_PASSWORD || 'hunter2' }}
//   ./deploy ${DB_PASSWORD:-hunter2}
//   app_value = coalesce(var.db_password, "hunter2")
import { describeKey, Harmless } from "@/app/lib/ai/credentialKeys";
import { isHarmlessMetadata } from "@/app/lib/ai/credentialMetadata";
import {
  findClose,
  hclExpressionHasLiteral,
  hclValueIsLiteral,
  isCredentialLiteral,
  SHELL,
  withHarmless,
} from "@/app/lib/ai/credentialValues";
import { EXPRESSION_SOURCE, expressionFallbacks } from "@/app/lib/ai/githubActionsExpressions";
import { readBrace, templateFallbacks } from "@/app/lib/ai/referenceLiterals";
import { stripComments } from "@/app/tools/terraform-analyzer/hardcodedSecrets";

const isFallbackLiteral = (literal: string, harmless: Harmless) =>
  isCredentialLiteral(literal, withHarmless(SHELL, harmless));

// ${SSH_KEY:-$HOME/.ssh/id_rsa}
function isPath(value: string): boolean {
  const path = /^["']?(?:\$\w+|\$\{\w+\}|~|\.{1,2})?(\/[^"']+)["']?$/.exec(value)?.[1];
  return path !== undefined && isHarmlessMetadata(path.replace(/\$\{?\w+\}?/g, "x"), "location");
}

// Whether the ${...} with this content has a literal where a credential is
// expected, judging by the name it refers to.
export function braceFallbackIsLiteral(inner: string): boolean {
  const { name, literals, isAlternate } = readBrace(inner);
  if (literals.length === 0) return false;
  const description = describeKey(name.replace(/^[!#]/, ""));
  if (description === null) return false;
  return literals.some((literal) => {
    if (isPath(literal)) return false;
    if (!isAlternate) return isFallbackLiteral(literal, description.harmless);
    // ${TOKEN:+--token $TOKEN}, ${TOKEN:+set}
    const value = literal.replace(/^["']?--?[A-Za-z][\w-]*(?:[\s=]+|$)/, "");
    return value.length > 3 && isFallbackLiteral(value, description.harmless);
  });
}

function bracesHaveFallback(text: string): boolean {
  for (let i = text.indexOf("${"); i !== -1; ) {
    let next = i + 2;
    if (text[i + 2] !== "{") {
      const close = findClose(text, i + 2, "{", "}");
      const inner = close === null ? "" : text.slice(i + 2, close);
      if (close !== null && braceFallbackIsLiteral(inner)) return true;
      // A credential's fallback was just judged with everything nested in it.
      if (close !== null && describeKey(readBrace(inner).name) !== null) next = close + 1;
    }
    i = text.indexOf("${", next);
  }
  return false;
}

// Everything in the secrets context is one, though not always a sensitive one:
// ${{ secrets.AWS_REGION || 'us-east-1' }}
const harmlessName: Harmless = (value) => isHarmlessMetadata(value, "name");

function expressionsHaveFallback(text: string): boolean {
  return (text.match(new RegExp(EXPRESSION_SOURCE, "g")) ?? []).some((expression) =>
    expressionFallbacks(expression).some(({ reference, literals }) => {
      const name = reference.split(".").at(-1) ?? "";
      const description = describeKey(name) ?? (/^secrets\./i.test(reference) ? { harmless: harmlessName } : null);
      return description !== null && literals.some((literal) => isFallbackLiteral(literal, description.harmless));
    })
  );
}

function templatesHaveFallback(text: string): boolean {
  return [...text.matchAll(/(?<!\$)\{\{((?:[^}]|\}(?!\})){1,1000})\}\}/g)].some(([, inner]) => {
    const literals = templateFallbacks(inner);
    if (literals.length === 0) return false;
    const names = inner.replace(/"[^"]*"|'[^']*'|`[^`]*`/g, " ").match(/[A-Za-z_][\w.-]*/g) ?? [];
    return names.some((name) => {
      const description = describeKey(name);
      return description !== null && literals.some((literal) => isFallbackLiteral(literal, description.harmless));
    });
  });
}

const HCL_REFERENCE = "[A-Za-z_]\\w*(?:\\.[\\w-]+|\\[[^\\]\\n]{0,80}\\])+";
// Bounds the work on input made of nothing but conditions.
const MAX_BRANCH_LENGTH = 200;
const HCL_CALL = /\b(?:coalesce|coalescelist|compact|try|lookup)\s*\(/g;
const HCL_ELSE = new RegExp(`\\?[\\s(]*(${HCL_REFERENCE})[\\s)]*:`, "g"); // ? var.password : "x"
const HCL_THEN = new RegExp(`\\?\\s*("[^"\\n]*"|\\d+)\\s*:[\\s(]*(${HCL_REFERENCE})`, "g"); // ? "x" : var.password

function hclHasFallback(text: string): boolean {
  for (const call of text.matchAll(HCL_CALL)) {
    const open = call.index + call[0].length;
    const close = findClose(text, open, "(", ")");
    if (close === null) continue;
    const inner = stripComments(text.slice(open, close));
    const isLookup = call[0].startsWith("lookup");
    const names = isLookup ? inner.match(/[\w.-]+/g) : inner.match(new RegExp(HCL_REFERENCE, "g"));
    // What is looked up is named by the first two arguments.
    for (const name of (names ?? []).slice(0, isLookup ? 2 : undefined)) {
      const description = describeKey(name);
      if (description && hclExpressionHasLiteral(`${call[0]}${inner})`, 0, description.harmless)) return true;
    }
  }
  for (const match of text.matchAll(HCL_ELSE)) {
    const description = describeKey(match[1]);
    const branch = match.index + match[0].length;
    if (description && hclValueIsLiteral(text.slice(branch, branch + MAX_BRANCH_LENGTH), 0, description.harmless)) return true;
  }
  for (const match of text.matchAll(HCL_THEN)) {
    const description = describeKey(match[2]);
    if (description && hclValueIsLiteral(match[1], 0, description.harmless)) return true;
  }
  return false;
}

export function containsCredentialFallback(text: string, isTerraform: boolean): boolean {
  return (
    bracesHaveFallback(text) ||
    expressionsHaveFallback(text) ||
    templatesHaveFallback(text) ||
    (isTerraform && hclHasFallback(text))
  );
}
