import { describe, expect, it } from "vitest";

import { classifyCorrectedTerraformSnippet } from "./terraformSnippetValidation";

describe("classifyCorrectedTerraformSnippet", () => {
  it("classifies a well-formed resource block with nested blocks and attributes as valid", () => {
    const hcl = [
      'resource "aws_security_group" "web" {',
      '  name        = "web-sg"',
      '  description = "Allow HTTP and HTTPS"',
      "",
      "  ingress {",
      "    from_port   = 80",
      "    to_port     = 80",
      '    protocol    = "tcp"',
      '    cidr_blocks = ["0.0.0.0/0"]',
      "  }",
      "}",
    ].join("\n");

    expect(classifyCorrectedTerraformSnippet(hcl)).toBe("valid");
  });

  it("classifies an unclosed resource block as invalid", () => {
    const hcl = [
      'resource "aws_security_group" "web" {',
      '  name = "web-sg"',
      "  ingress {",
      "    from_port = 80",
    ].join("\n");

    expect(classifyCorrectedTerraformSnippet(hcl)).toBe("invalid");
  });

  it("classifies a malformed doubled-equals assignment as invalid", () => {
    const hcl = ['resource "aws_security_group" "web" {', '  name = = "web-sg"', "}"].join("\n");

    expect(classifyCorrectedTerraformSnippet(hcl)).toBe("invalid");
  });

  it("does not flag a genuine == comparison expression as a malformed assignment", () => {
    const hcl = [
      'resource "aws_instance" "web" {',
      "  lifecycle {",
      "    precondition {",
      "      condition     = var.environment == \"production\"",
      '      error_message = "must be production"',
      "    }",
      "  }",
      "}",
    ].join("\n");

    expect(classifyCorrectedTerraformSnippet(hcl)).toBe("valid");
  });

  it("classifies a snippet with a heredoc value as valid", () => {
    const hcl = [
      'resource "aws_iam_role_policy" "example" {',
      "  policy = <<EOF",
      "{",
      '  "Version": "2012-10-17"',
      "}",
      "EOF",
      "}",
    ].join("\n");

    expect(classifyCorrectedTerraformSnippet(hcl)).toBe("valid");
  });

  it("classifies an unterminated heredoc as invalid", () => {
    const hcl = ['resource "aws_iam_role_policy" "example" {', "  policy = <<EOF", "{"].join("\n");

    expect(classifyCorrectedTerraformSnippet(hcl)).toBe("invalid");
  });

  it("ignores comments, including ones that contain stray braces, when checking balance", () => {
    const hcl = [
      "# this comment has a stray { brace and does not need a matching one",
      '// same here: } and ) and ]',
      'resource "aws_vpc" "main" {',
      '  cidr_block = "10.0.0.0/16" /* block comment with a stray { too */',
      "}",
    ].join("\n");

    expect(classifyCorrectedTerraformSnippet(hcl)).toBe("valid");
  });

  it("does not miscount a brace character that appears inside a string literal", () => {
    const hcl = [
      'resource "aws_vpc" "main" {',
      '  cidr_block = "10.0.0.0/16"',
      "",
      "  tags = {",
      '    Name = "prod-{1}"',
      "  }",
      "}",
    ].join("\n");

    expect(classifyCorrectedTerraformSnippet(hcl)).toBe("valid");
  });

  it("classifies syntactically valid but operationally dangerous configuration as valid - this is a syntax check only, not a security judgment", () => {
    const hcl = [
      'resource "aws_security_group" "wide_open" {',
      "  ingress {",
      "    from_port   = 0",
      "    to_port     = 65535",
      '    protocol    = "-1"',
      '    cidr_blocks = ["0.0.0.0/0"]',
      "  }",
      "}",
    ].join("\n");

    expect(classifyCorrectedTerraformSnippet(hcl)).toBe("valid");
  });

  it("classifies prose that isn't block-shaped as invalid", () => {
    expect(
      classifyCorrectedTerraformSnippet("Just restrict the ingress CIDR block to your office IP.")
    ).toBe("invalid");
  });

  it("classifies null, empty, and whitespace-only input as none", () => {
    expect(classifyCorrectedTerraformSnippet(null)).toBe("none");
    expect(classifyCorrectedTerraformSnippet("")).toBe("none");
    expect(classifyCorrectedTerraformSnippet("   \n  ")).toBe("none");
  });

  it("classifies a bare attribute assignment with no enclosing block as invalid - no recognized top-level block header", () => {
    expect(classifyCorrectedTerraformSnippet('cidr_block = "10.0.0.0/16"')).toBe("invalid");
  });

  describe("block label count", () => {
    it("rejects a resource block with no labels (real Terraform requires exactly 2)", () => {
      expect(classifyCorrectedTerraformSnippet('resource {\n  foo = "bar"\n}')).toBe("invalid");
    });

    it("rejects a resource block with only one label", () => {
      expect(classifyCorrectedTerraformSnippet('resource "aws_vpc" {\n  foo = "bar"\n}')).toBe(
        "invalid"
      );
    });

    it("accepts a resource block with the correct two labels", () => {
      expect(
        classifyCorrectedTerraformSnippet('resource "aws_vpc" "main" {\n  cidr_block = "10.0.0.0/16"\n}')
      ).toBe("valid");
    });

    it("rejects a data block with no labels (real Terraform requires exactly 2)", () => {
      expect(classifyCorrectedTerraformSnippet('data {\n  id = "x"\n}')).toBe("invalid");
    });

    it("accepts a data block with the correct two labels", () => {
      expect(
        classifyCorrectedTerraformSnippet('data "aws_vpc" "default" {\n  default = true\n}')
      ).toBe("valid");
    });

    it("rejects a variable block with no label (real Terraform requires exactly 1)", () => {
      expect(classifyCorrectedTerraformSnippet('variable {\n  default = "x"\n}')).toBe("invalid");
    });

    it("accepts a variable block with its one required label", () => {
      expect(classifyCorrectedTerraformSnippet('variable "region" {\n  default = "us-east-1"\n}')).toBe(
        "valid"
      );
    });

    it("rejects an output, module, or provider block with no label", () => {
      expect(classifyCorrectedTerraformSnippet('output {\n  value = "x"\n}')).toBe("invalid");
      expect(classifyCorrectedTerraformSnippet('module {\n  source = "./mod"\n}')).toBe("invalid");
      expect(classifyCorrectedTerraformSnippet('provider {\n  region = "us-east-1"\n}')).toBe(
        "invalid"
      );
    });

    it("accepts an output, module, or provider block with its one required label", () => {
      expect(classifyCorrectedTerraformSnippet('output "vpc_id" {\n  value = aws_vpc.main.id\n}')).toBe(
        "valid"
      );
      expect(
        classifyCorrectedTerraformSnippet('module "network" {\n  source = "./network"\n}')
      ).toBe("valid");
      expect(classifyCorrectedTerraformSnippet('provider "aws" {\n  region = "us-east-1"\n}')).toBe(
        "valid"
      );
    });

    it("accepts terraform and locals blocks with zero labels (their correct shape)", () => {
      expect(
        classifyCorrectedTerraformSnippet('terraform {\n  required_version = ">= 1.6.0"\n}')
      ).toBe("valid");
      expect(classifyCorrectedTerraformSnippet('locals {\n  name = "prod"\n}')).toBe("valid");
    });

    it("rejects a terraform or locals block that incorrectly carries a label", () => {
      expect(
        classifyCorrectedTerraformSnippet('terraform "x" {\n  required_version = ">= 1.6.0"\n}')
      ).toBe("invalid");
      expect(classifyCorrectedTerraformSnippet('locals "x" {\n  name = "prod"\n}')).toBe("invalid");
    });

    it("preserves label validation for a resource block containing nested blocks and strings with stray braces", () => {
      const hcl = [
        'resource "aws_security_group" "web" {',
        '  name = "web-{sg}"',
        "  ingress {",
        '    cidr_blocks = ["0.0.0.0/0"]',
        "  }",
        "}",
      ].join("\n");

      expect(classifyCorrectedTerraformSnippet(hcl)).toBe("valid");
    });
  });

  // Each of these is a confirmed, reproduced gap from the second
  // adversarial audit: hasValidTopLevelBlockHeader (now
  // hasOnlyValidTopLevelBlockHeaders) used to return true on the FIRST
  // valid header it found, so a malformed block sitting next to a
  // well-formed one was never caught.
  describe("every recognized block header must be valid, not just one of them", () => {
    it("rejects a malformed label-less resource block even when a well-formed resource block follows it", () => {
      const hcl = [
        "resource {",
        '  foo = "bar"',
        "}",
        "",
        'resource "aws_vpc" "main" {',
        '  cidr_block = "10.0.0.0/16"',
        "}",
      ].join("\n");

      expect(classifyCorrectedTerraformSnippet(hcl)).toBe("invalid");
    });

    it("accepts two well-formed resource blocks together", () => {
      const hcl = [
        'resource "aws_vpc" "main" {',
        '  cidr_block = "10.0.0.0/16"',
        "}",
        "",
        'resource "aws_subnet" "public" {',
        "  vpc_id = aws_vpc.main.id",
        "}",
      ].join("\n");

      expect(classifyCorrectedTerraformSnippet(hcl)).toBe("valid");
    });

    it("rejects a malformed label-less variable block even when a well-formed locals block follows it", () => {
      const hcl = [
        "variable {",
        '  default = "x"',
        "}",
        "",
        'locals {',
        '  name = "prod"',
        "}",
      ].join("\n");

      expect(classifyCorrectedTerraformSnippet(hcl)).toBe("invalid");
    });

    it("rejects a malformed block even when it comes AFTER a well-formed one, not just before", () => {
      const hcl = [
        'resource "aws_vpc" "main" {',
        '  cidr_block = "10.0.0.0/16"',
        "}",
        "",
        "variable {",
        '  default = "x"',
        "}",
      ].join("\n");

      expect(classifyCorrectedTerraformSnippet(hcl)).toBe("invalid");
    });

    it("accepts multiple valid block types used together", () => {
      const hcl = [
        'terraform {',
        '  required_version = ">= 1.6.0"',
        "}",
        "",
        'variable "region" {',
        '  default = "us-east-1"',
        "}",
        "",
        'resource "aws_vpc" "main" {',
        "  cidr_block = var.region",
        "}",
        "",
        'output "vpc_id" {',
        "  value = aws_vpc.main.id",
        "}",
      ].join("\n");

      expect(classifyCorrectedTerraformSnippet(hcl)).toBe("valid");
    });
  });
});
