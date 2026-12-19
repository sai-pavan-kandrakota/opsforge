import { describe, expect, it } from "vitest";

import { containsLikelySecret, scanForSecrets } from "./redact";

describe("containsLikelySecret - existing fixed-shape patterns", () => {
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

  it("does not flag an ordinary Dockerfile", () => {
    const dockerfile = ["FROM node:20-alpine", "WORKDIR /app", "COPY . .", "CMD [\"node\", \"server.js\"]"].join(
      "\n"
    );

    expect(containsLikelySecret(dockerfile)).toBe(false);
  });

  it("does not flag an ordinary, non-sensitive Terraform resource block", () => {
    const hcl = [
      'resource "aws_vpc" "main" {',
      '  cidr_block = "10.0.0.0/16"',
      "",
      "  tags = {",
      '    Name        = "opsforge-vpc"',
      '    Environment = "production"',
      "  }",
      "}",
    ].join("\n");

    expect(containsLikelySecret(hcl)).toBe(false);
  });
});

// Every case in this block was a confirmed, reproduced bypass in the
// prior adversarial audit against the earlier \b-anchored, double-
// quote-only implementation. Each is a regression test against that
// specific, named bypass.
describe("containsLikelySecret - prefixed/compound credential attribute names (audit finding 1.1)", () => {
  it("flags db_password with a hardcoded literal", () => {
    expect(containsLikelySecret('db_password = "ChangeMe123!"')).toBe(true);
  });

  it("flags rds_master_password (multi-segment prefix) with a hardcoded literal", () => {
    expect(containsLikelySecret('rds_master_password = "ChangeMe123!"')).toBe(true);
  });

  it("flags stripe_api_key with a hardcoded literal", () => {
    expect(containsLikelySecret('stripe_api_key = "sk_live_abcdefghijklmnop"')).toBe(true);
  });

  it("still flags the bare, unprefixed forms", () => {
    expect(containsLikelySecret('password = "Sup3rSecretValue!"')).toBe(true);
    expect(containsLikelySecret('access_key = "AKIAIOSFODNN7EXAMPLE123"')).toBe(true);
    expect(containsLikelySecret('client_secret = "abcdef1234567890"')).toBe(true);
  });

  it("does not flag an unrelated attribute that merely ends similarly (password_hash, not password)", () => {
    expect(containsLikelySecret('password_hash = "d41d8cd98f00b204e9800998ecf8427e"')).toBe(false);
  });
});

describe("containsLikelySecret - single-quoted literals (audit finding 1.2)", () => {
  it("flags a single-quoted password literal", () => {
    expect(containsLikelySecret("password = 'Sup3rSecretValue!'")).toBe(true);
  });

  it("flags a single-quoted, prefixed credential literal", () => {
    expect(containsLikelySecret("db_password = 'ChangeMe123!'")).toBe(true);
  });
});

describe("containsLikelySecret - previously-missing attribute names: token, secret, access_token (audit finding 1.3)", () => {
  it("flags a bare access_token literal", () => {
    expect(containsLikelySecret('access_token = "realSecretTokenValue1234567890"')).toBe(true);
  });

  it("flags a bare token literal", () => {
    expect(containsLikelySecret('token = "d41d8cd98f00b204e9800998ecf8427e"')).toBe(true);
  });

  it("flags a bare secret literal", () => {
    expect(containsLikelySecret('secret = "d41d8cd98f00b204e9800998ecf8427e"')).toBe(true);
  });
});

describe("containsLikelySecret - credential attribute references are not flagged", () => {
  it("does not flag a variable reference", () => {
    expect(containsLikelySecret("access_key = var.aws_access_key")).toBe(false);
    expect(containsLikelySecret("db_password = var.db_password")).toBe(false);
  });

  it("does not flag a pure interpolation reference", () => {
    expect(containsLikelySecret('secret_key = "${var.aws_secret_key}"')).toBe(false);
  });

  it("does not flag a data-source or Vault-style reference", () => {
    expect(
      containsLikelySecret('api_token = data.vault_generic_secret.this.data["token"]')
    ).toBe(false);
    expect(
      containsLikelySecret('db_password = data.aws_secretsmanager_secret_version.db.secret_string')
    ).toBe(false);
  });
});

describe("containsLikelySecret - interpolation + hardcoded suffix (audit finding 1.4 / requirement B)", () => {
  it("flags an interpolation followed by a suspicious hardcoded suffix", () => {
    expect(
      containsLikelySecret('secret_key = "${var.env}-hardcodedSuffixSecretValue123"')
    ).toBe(true);
  });

  it("does not flag an interpolation followed by ordinary trailing text", () => {
    expect(containsLikelySecret('name_prefix = "${var.prefix}-staging"')).toBe(false);
    expect(containsLikelySecret('tag_value   = "${var.prefix}-us-east-1"')).toBe(false);
  });

  it("flags a hardcoded secret across multiple interpolation spans", () => {
    expect(
      containsLikelySecret('secret_key = "${var.a}-${var.b}-actualSecretValue123"')
    ).toBe(true);
  });

  it("does not flag plain reference-only interpolation with nothing else in the string", () => {
    expect(containsLikelySecret('secret_key = "${var.aws_secret_key}"')).toBe(false);
  });

  it("flags a hardcoded secret even behind Terraform's $${ escaped-interpolation syntax", () => {
    expect(
      containsLikelySecret('secret_key = "literal $${not_real} plus hardcodedSecretValue123"')
    ).toBe(true);
  });
});

describe("containsLikelySecret - sensitive + default, block-aware (audit finding 1.5 / requirement C)", () => {
  it("flags a sensitive Terraform variable with a hardcoded literal default on adjacent lines (unmodified bundled-example shape)", () => {
    const hcl = [
      'variable "db_password" {',
      '  description = "Database password"',
      "  type        = string",
      "  sensitive   = true",
      '  default     = "ChangeMe123!"',
      "}",
    ].join("\n");

    expect(containsLikelySecret(hcl)).toBe(true);
  });

  it("flags the same pattern even when default and sensitive are separated by multiple validation blocks (the confirmed line-window bypass)", () => {
    const hcl = [
      'variable "db_password" {',
      '  default = "ChangeMe123!"',
      "  type    = string",
      "",
      "  validation {",
      "    condition     = length(var.db_password) > 8",
      '    error_message = "Password must be longer than 8 characters."',
      "  }",
      "",
      "  validation {",
      '    condition     = can(regex("[A-Z]", var.db_password))',
      '    error_message = "Password must contain an uppercase letter."',
      "  }",
      "",
      "  sensitive = true",
      "}",
    ].join("\n");

    expect(containsLikelySecret(hcl)).toBe(true);
  });

  it("does not flag an unrelated variable's harmless default sitting near a different, default-less sensitive variable (the confirmed false positive)", () => {
    const hcl = [
      'variable "region" {',
      '  default = "us-east-1"',
      "}",
      "",
      'variable "db_password" {',
      "  sensitive = true",
      "}",
    ].join("\n");

    expect(containsLikelySecret(hcl)).toBe(false);
  });

  it("does not flag a sensitive variable with no default at all", () => {
    const hcl = ['variable "db_password" {', "  type      = string", "  sensitive = true", "}"].join(
      "\n"
    );

    expect(containsLikelySecret(hcl)).toBe(false);
  });

  it("does not flag a sensitive variable with an empty or fully-interpolated default", () => {
    const emptyDefault = [
      'variable "db_password" {',
      "  sensitive = true",
      '  default   = ""',
      "}",
    ].join("\n");
    expect(containsLikelySecret(emptyDefault)).toBe(false);

    const interpolatedDefault = [
      'variable "db_password" {',
      "  sensitive = true",
      '  default   = "${data.aws_secretsmanager_secret_version.db.secret_string}"',
      "}",
    ].join("\n");
    expect(containsLikelySecret(interpolatedDefault)).toBe(false);
  });

  it("does not let a brace inside a nested block, comment, or string confuse where the variable block ends", () => {
    const hcl = [
      'variable "region" {',
      '  description = "deliberately contains a stray { brace in a string"',
      "  # another stray } brace, in a comment",
      '  default = "us-east-1"',
      "}",
    ].join("\n");

    expect(containsLikelySecret(hcl)).toBe(false);
  });
});

// Each case here is a confirmed, reproduced bypass from the second
// adversarial audit: extractVariableBlocks previously ignored
// sanitizeHcl's `ok` flag, so an unterminated block comment or heredoc
// anywhere in the text silently disabled sensitive-default detection
// for everything after it. scanForSecrets now fails closed instead.
describe("scanForSecrets / containsLikelySecret - fail closed on an incomplete scan", () => {
  const hardcodedSensitiveBlock = [
    'variable "oauth_client_identifier" {',
    "  sensitive = true",
    '  default   = "RealHardcodedSecretValue123"',
    "}",
  ].join("\n");

  it("blocks a sensitive variable's hardcoded default that appears AFTER an unterminated block comment", () => {
    const text = ["/* oops, forgot to close this block comment", "", hardcodedSensitiveBlock].join(
      "\n"
    );

    expect(containsLikelySecret(text)).toBe(true);
    expect(scanForSecrets(text)).toEqual({ status: "scan_incomplete" });
  });

  it("blocks the same pattern after an unterminated heredoc", () => {
    const text = [
      'resource "aws_instance" "x" {',
      "  user_data = <<EOF",
      "  no closing delimiter here",
      "",
      hardcodedSensitiveBlock,
    ].join("\n");

    expect(containsLikelySecret(text)).toBe(true);
    expect(scanForSecrets(text)).toEqual({ status: "scan_incomplete" });
  });

  it("the unmodified block alone (no malformed prefix) is still blocked, and reported as an actual detection, not merely an incomplete scan", () => {
    expect(containsLikelySecret(hardcodedSensitiveBlock)).toBe(true);
    expect(scanForSecrets(hardcodedSensitiveBlock)).toEqual({ status: "secret_detected" });
  });

  it("malformed input with no obvious credential at all is still safely rejected as incomplete, not reported clean", () => {
    const text = [
      "/* unterminated comment with nothing suspicious after it",
      "",
      'resource "aws_vpc" "main" {',
      '  cidr_block = "10.0.0.0/16"',
      "}",
    ].join("\n");

    expect(containsLikelySecret(text)).toBe(true);
    expect(scanForSecrets(text)).toEqual({ status: "scan_incomplete" });
  });

  it("a real secret pattern found before an unterminated construct still reports as a genuine detection, not just an incomplete scan", () => {
    const text = ["key: AKIAABCDEFGHIJKLMNOP", "", "/* unterminated"].join("\n");

    expect(scanForSecrets(text)).toEqual({ status: "secret_detected" });
  });

  it("ordinary, fully-parseable Terraform with no sensitive content is still reported clean - the fix does not make the scan over-eager", () => {
    const hcl = [
      'resource "aws_vpc" "main" {',
      '  cidr_block = "10.0.0.0/16"',
      "",
      "  tags = {",
      '    Name = "opsforge-vpc"',
      "  }",
      "}",
    ].join("\n");

    expect(scanForSecrets(hcl)).toEqual({ status: "clean" });
    expect(containsLikelySecret(hcl)).toBe(false);
  });
});

describe("containsLikelySecret - not every string is a secret", () => {
  it("does not flag ordinary short, non-credential attribute values", () => {
    const hcl = [
      'resource "aws_instance" "web" {',
      '  instance_type = "t3.micro"',
      '  ami           = "ami-0123456789abcdef0"',
      "}",
    ].join("\n");

    expect(containsLikelySecret(hcl)).toBe(false);
  });
});
