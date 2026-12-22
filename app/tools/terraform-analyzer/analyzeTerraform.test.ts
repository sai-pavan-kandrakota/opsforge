import { describe, expect, it } from "vitest";

import { analyzeTerraform, exampleTerraform } from "./ClientComponent";
import { scanForSecrets } from "@/app/lib/ai/redact";

const terraformWithoutTags = `
resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}
`;

describe("analyzeTerraform (deterministic analyzer)", () => {
  it("produces findings and severities independent of any AI feature", () => {
    const first = analyzeTerraform(terraformWithoutTags);
    const second = analyzeTerraform(terraformWithoutTags);

    // Calling it twice must be identical - nothing about this function
    // depends on network state, API keys, or AI availability.
    expect(second).toEqual(first);

    const taggingFinding = first.find((finding) =>
      finding.title.toLowerCase().includes("tags")
    );
    expect(taggingFinding).toBeDefined();
  });

  it("still analyzes the bundled example Terraform without throwing", () => {
    expect(() => analyzeTerraform(exampleTerraform)).not.toThrow();
  });
});

describe("analyzeTerraform syntax pre-check (strings, heredocs and comments)", () => {
  const SYNTAX_TITLE = "Terraform syntax appears incomplete";

  const publicSshGroup = `
resource "aws_security_group" "admin" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`;

  function titles(terraformText: string): string[] {
    return analyzeTerraform(terraformText).map((finding) => finding.title);
  }

  function find(terraformText: string, title: string) {
    return analyzeTerraform(terraformText).find((finding) => finding.title === title);
  }

  it("does not treat // inside a URL string as a comment", () => {
    const terraformText = `
module "vpc" {
  source = "git::https://example.com/vpc.git?ref=v1.2.0"
}

resource "aws_s3_bucket" "site" {
  bucket = "site"
  acl    = "public-read"
}
`;

    expect(titles(terraformText)).not.toContain(SYNTAX_TITLE);
    expect(find(terraformText, "S3 bucket appears publicly accessible or broadly shared")?.severity).toBe("WARNING");
  });

  it("does not treat # inside a string as a comment", () => {
    const terraformText = `
resource "aws_ssm_parameter" "color" {
  name  = "/app/color"
  value = "#ff0000"
}
${publicSshGroup}`;

    expect(titles(terraformText)).not.toContain(SYNTAX_TITLE);
    expect(find(terraformText, "Public SSH, RDP, or database access detected")?.severity).toBe("CRITICAL");
  });

  it("does not count braces, brackets or apostrophes inside heredoc bodies", () => {
    const terraformText = `
resource "aws_instance" "web" {
  ami       = "ami-123456"
  user_data = <<-EOF
    #!/bin/bash
    echo it's { not closed [ here (
    EOF

  tags = {
    Name = "web"
  }
}

resource "aws_iam_policy" "admin" {
  policy = <<POLICY
{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*","Sid":"don't"}]}
POLICY
}
`;

    expect(titles(terraformText)).not.toContain(SYNTAX_TITLE);
    expect(find(terraformText, "IAM policy grants wildcard action and wildcard resource")?.severity).toBe("CRITICAL");
  });

  it("does not treat an unpaired quote inside a heredoc body as an open string", () => {
    const terraformText = `
resource "aws_instance" "web" {
  ami       = "ami-123456"
  user_data = <<EOF
echo "unbalanced quote # not a comment {
EOF
}
`;

    const findings = analyzeTerraform(terraformText);
    expect(findings.map((finding) => finding.title)).not.toContain(SYNTAX_TITLE);
    expect(findings.find((finding) => finding.title === "Terraform blocks detected")?.severity).toBe("PASS");
  });

  it("accepts a heredoc written with CRLF line endings", () => {
    const terraformText = [
      'resource "aws_instance" "web" {',
      '  ami       = "ami-123456"',
      "  user_data = <<EOF",
      "echo { not closed",
      "EOF",
      "}",
      publicSshGroup,
    ].join("\r\n");

    expect(terraformText).toContain("<<EOF\r\n");
    expect(titles(terraformText)).not.toContain(SYNTAX_TITLE);
    expect(find(terraformText, "Public SSH, RDP, or database access detected")?.severity).toBe("CRITICAL");
  });

  it("accepts an indented closing marker in a <<- heredoc", () => {
    const terraformText = `
resource "aws_instance" "web" {
  ami       = "ami-123456"
  user_data = <<-EOT
    if [ -f /etc/app ]; then {
    EOT
}
${publicSshGroup}`;

    expect(titles(terraformText)).not.toContain(SYNTAX_TITLE);
    expect(find(terraformText, "Public SSH, RDP, or database access detected")?.severity).toBe("CRITICAL");
  });

  it("accepts a heredoc passed to a function whose closing parenthesis is on a later line", () => {
    const terraformText = `
resource "aws_iam_policy" "admin" {
  policy = trimspace(<<EOF
{"Statement":[{"Sid":"rule #1","Effect":"Allow","Action":"*","Resource":"*"}]}
EOF
  )
}
`;

    expect(titles(terraformText)).not.toContain(SYNTAX_TITLE);
    expect(find(terraformText, "IAM policy grants wildcard action and wildcard resource")?.severity).toBe("CRITICAL");
  });

  it("only ends a heredoc at a line that is exactly the closing marker", () => {
    const terraformText = `
resource "aws_instance" "web" {
  ami       = "ami-123456"
  user_data = <<EOF
EOFX {
  EOF_NOT_YET [
echo EOF (
EOF
}
${publicSshGroup}`;

    expect(titles(terraformText)).not.toContain(SYNTAX_TITLE);
    expect(find(terraformText, "Public SSH, RDP, or database access detected")?.severity).toBe("CRITICAL");
  });

  it("does not let comments containing brackets or quotes cause a syntax warning", () => {
    const terraformText = `
# don't add a { here, or a " quote, or a [ bracket
// another ) one with "quotes and 'apostrophes
/* block comment with } ] ) and "an unclosed quote
   spanning lines */
${publicSshGroup}`;

    expect(titles(terraformText)).not.toContain(SYNTAX_TITLE);
    expect(find(terraformText, "Public SSH, RDP, or database access detected")?.severity).toBe("CRITICAL");
  });

  it("still reports public SSH as CRITICAL in a file that also contains a URL", () => {
    const terraformText = `
provider "aws" {
  region = "us-east-1"

  endpoints {
    s3 = "https://s3.us-east-1.amazonaws.com"
  }
}
${publicSshGroup}`;

    const findings = analyzeTerraform(terraformText);
    expect(findings.map((finding) => finding.title)).not.toContain(SYNTAX_TITLE);
    expect(findings.find((finding) => finding.title === "Public SSH, RDP, or database access detected")?.severity).toBe("CRITICAL");
    expect(findings.find((finding) => finding.title === "Public network exposure detected")?.severity).toBe("CRITICAL");
  });

  it("still reports a genuinely unclosed resource block, and stops there", () => {
    const terraformText = `
resource "aws_s3_bucket" "site" {
  bucket = "https://example.com"
  acl    = "public-read"
`;

    const findings = analyzeTerraform(terraformText);
    expect(findings).toHaveLength(1);
    expect(findings[0].title).toBe(SYNTAX_TITLE);
    expect(findings[0].severity).toBe("WARNING");
  });

  it("still reports a heredoc that is never closed", () => {
    const terraformText = `
resource "aws_iam_policy" "p" {
  policy = <<EOF
{"Statement": []}
}
`;

    expect(titles(terraformText)).toEqual([SYNTAX_TITLE]);
  });

  it("still reports a stray closing brace outside any string", () => {
    expect(titles(`resource "aws_vpc" "v" {\n  cidr_block = "10.0.0.0/16"\n}\n}\n`)).toEqual([SYNTAX_TITLE]);
  });
});

describe("the bundled Terraform example and the AI redaction guard", () => {
  it("no longer trips the credential redaction guard - a first-time user clicking Explain with AI on the unmodified example should get an explanation, not a rejection", () => {
    expect(scanForSecrets(exampleTerraform).status).toBe("clean");
  });

  it("still declares db_password as a sensitive variable, just without a hardcoded literal default", () => {
    expect(exampleTerraform).toContain('variable "db_password"');
    expect(exampleTerraform).toMatch(/sensitive\s*=\s*true/);
    expect(exampleTerraform).not.toMatch(/default\s*=\s*"[^"]*ChangeMe/i);
  });
});
