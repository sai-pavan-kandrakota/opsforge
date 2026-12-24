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

describe("public ingress detection across security group rule styles", () => {
  const PER_GROUP_CRITICAL = "Public SSH, RDP, or database access detected";
  const PER_GROUP_WARNING = "Public application exposure detected";
  const PER_GROUP_PASS = "No public firewall exposure detected";
  const WHOLE_FILE = "Public network exposure detected";
  const WHOLE_FILE_PASS = "Public ingress not obviously exposed";
  const PUBLIC_TITLES = [PER_GROUP_CRITICAL, PER_GROUP_WARNING, WHOLE_FILE];

  const securityGroup = `
resource "aws_security_group" "app" {
  name   = "app"
  vpc_id = "vpc-123"
}
`;

  function standaloneRule(type: "ingress" | "egress", body: string, withGroup = true): string {
    return `${withGroup ? securityGroup : ""}
resource "aws_vpc_security_group_${type}_rule" "rule" {
  security_group_id = aws_security_group.app.id
${body}
}
`;
  }

  function severityOf(terraformText: string, title: string) {
    return analyzeTerraform(terraformText).find((finding) => finding.title === title)?.severity;
  }

  function titles(terraformText: string): string[] {
    return analyzeTerraform(terraformText).map((finding) => finding.title);
  }

  describe("aws_vpc_security_group_ingress_rule", () => {
    it("reports public IPv4 SSH as CRITICAL", () => {
      const terraformText = standaloneRule(
        "ingress",
        `  cidr_ipv4   = "0.0.0.0/0"\n  from_port   = 22\n  to_port     = 22\n  ip_protocol = "tcp"`,
      );

      expect(severityOf(terraformText, PER_GROUP_CRITICAL)).toBe("CRITICAL");
      expect(severityOf(terraformText, WHOLE_FILE)).toBe("CRITICAL");
    });

    it("reports public IPv6 SSH as CRITICAL", () => {
      const terraformText = standaloneRule(
        "ingress",
        `  cidr_ipv6   = "::/0"\n  from_port   = 22\n  to_port     = 22\n  ip_protocol = "tcp"`,
      );

      expect(severityOf(terraformText, PER_GROUP_CRITICAL)).toBe("CRITICAL");
      expect(severityOf(terraformText, WHOLE_FILE)).toBe("CRITICAL");
    });

    it('reports all protocols (ip_protocol = "-1", no ports) open to the internet as CRITICAL', () => {
      const terraformText = standaloneRule("ingress", `  cidr_ipv4   = "0.0.0.0/0"\n  ip_protocol = "-1"`);

      expect(severityOf(terraformText, PER_GROUP_CRITICAL)).toBe("CRITICAL");
      expect(severityOf(terraformText, WHOLE_FILE)).toBe("CRITICAL");
    });

    it("reports all protocols written as an unquoted number (ip_protocol = -1) as CRITICAL", () => {
      const terraformText = standaloneRule("ingress", `  cidr_ipv4   = "0.0.0.0/0"\n  ip_protocol = -1`);

      expect(terraformText).toContain("ip_protocol = -1\n");
      expect(severityOf(terraformText, PER_GROUP_CRITICAL)).toBe("CRITICAL");
      expect(severityOf(terraformText, WHOLE_FILE)).toBe("CRITICAL");
    });

    it("does not count cidr_ipv4 = \"0.0.0.0/0\" in a resource that is not a security group rule", () => {
      const terraformText = `
resource "aws_ec2_client_vpn_authorization_rule" "all" {
  client_vpn_endpoint_id = "cvpn-endpoint-0123456789abcdef0"
  cidr_ipv4              = "0.0.0.0/0"
  authorize_all_groups   = true
}
`;
      const found = titles(terraformText);

      for (const title of PUBLIC_TITLES) expect(found).not.toContain(title);
      expect(severityOf(terraformText, WHOLE_FILE_PASS)).toBe("PASS");
    });

    it("ignores a fully commented-out aws_vpc_security_group_ingress_rule", () => {
      const terraformText = `${securityGroup}
# resource "aws_vpc_security_group_ingress_rule" "ssh" {
#   security_group_id = aws_security_group.app.id
#   cidr_ipv4         = "0.0.0.0/0"
#   from_port         = 22
#   to_port           = 22
#   ip_protocol       = "tcp"
# }

/*
resource "aws_vpc_security_group_ingress_rule" "all" {
  security_group_id = aws_security_group.app.id
  cidr_ipv6         = "::/0"
  ip_protocol       = "-1"
}
*/
`;
      const found = titles(terraformText);

      for (const title of PUBLIC_TITLES) expect(found).not.toContain(title);
      expect(severityOf(terraformText, PER_GROUP_PASS)).toBe("PASS");
      expect(severityOf(terraformText, WHOLE_FILE_PASS)).toBe("PASS");
    });

    it("reports a public TCP 0-65535 range as CRITICAL", () => {
      const terraformText = standaloneRule(
        "ingress",
        `  cidr_ipv4   = "0.0.0.0/0"\n  from_port   = 0\n  to_port     = 65535\n  ip_protocol = "tcp"`,
      );

      expect(severityOf(terraformText, PER_GROUP_CRITICAL)).toBe("CRITICAL");
      expect(severityOf(terraformText, WHOLE_FILE)).toBe("CRITICAL");
    });

    it("reports public port 443 as WARNING", () => {
      const terraformText = standaloneRule(
        "ingress",
        `  cidr_ipv4   = "0.0.0.0/0"\n  from_port   = 443\n  to_port     = 443\n  ip_protocol = "tcp"`,
      );

      expect(severityOf(terraformText, PER_GROUP_WARNING)).toBe("WARNING");
      expect(severityOf(terraformText, WHOLE_FILE)).toBe("WARNING");
      expect(titles(terraformText)).not.toContain(PER_GROUP_CRITICAL);
    });

    it("does not treat a restricted CIDR, a referenced security group or a prefix list as public", () => {
      for (const source of [
        `  cidr_ipv4 = "10.0.0.0/8"`,
        `  referenced_security_group_id = "sg-0123456789abcdef0"`,
        `  prefix_list_id = "pl-0123456789abcdef0"`,
      ]) {
        const terraformText = standaloneRule(
          "ingress",
          `${source}\n  from_port   = 22\n  to_port     = 22\n  ip_protocol = "tcp"`,
        );
        const found = titles(terraformText);

        for (const title of PUBLIC_TITLES) expect(found, source).not.toContain(title);
        expect(severityOf(terraformText, PER_GROUP_PASS), source).toBe("PASS");
        expect(severityOf(terraformText, WHOLE_FILE_PASS), source).toBe("PASS");
      }
    });

    it("is detected when the file has no aws_security_group resource", () => {
      const terraformText = standaloneRule(
        "ingress",
        `  cidr_ipv4   = "0.0.0.0/0"\n  from_port   = 3389\n  to_port     = 3389\n  ip_protocol = "tcp"`,
        false,
      );

      expect(terraformText).not.toContain('resource "aws_security_group" ');
      expect(severityOf(terraformText, PER_GROUP_CRITICAL)).toBe("CRITICAL");
      expect(severityOf(terraformText, WHOLE_FILE)).toBe("CRITICAL");
    });

    it("produces no contradictory PASS findings when public ingress is detected", () => {
      const terraformText = standaloneRule(
        "ingress",
        `  cidr_ipv4   = "0.0.0.0/0"\n  from_port   = 22\n  to_port     = 22\n  ip_protocol = "tcp"`,
      );
      const found = titles(terraformText);

      expect(found).not.toContain(PER_GROUP_PASS);
      expect(found).not.toContain(WHOLE_FILE_PASS);
    });
  });

  describe("aws_vpc_security_group_egress_rule", () => {
    it("is not reported as ingress exposure, by either check", () => {
      const terraformText = standaloneRule("egress", `  cidr_ipv4   = "0.0.0.0/0"\n  ip_protocol = "-1"`);
      const found = titles(terraformText);

      for (const title of PUBLIC_TITLES) expect(found).not.toContain(title);
      expect(severityOf(terraformText, WHOLE_FILE_PASS)).toBe("PASS");
      expect(severityOf(terraformText, PER_GROUP_PASS)).toBe("PASS");
    });

    it("does not hide a public standalone ingress rule in the same file", () => {
      const terraformText =
        standaloneRule("egress", `  cidr_ipv4   = "0.0.0.0/0"\n  ip_protocol = "-1"`) +
        standaloneRule(
          "ingress",
          `  cidr_ipv4   = "0.0.0.0/0"\n  from_port   = 22\n  to_port     = 22\n  ip_protocol = "tcp"`,
          false,
        ).replace('"rule"', '"ssh"');

      expect(severityOf(terraformText, PER_GROUP_CRITICAL)).toBe("CRITICAL");
      expect(severityOf(terraformText, WHOLE_FILE)).toBe("CRITICAL");
    });
  });

  describe("existing rule styles keep their behavior", () => {
    const inlineIngress = (body: string) => `
resource "aws_security_group" "legacy" {
  ingress {
${body}
  }
}
`;

    it("inline public SSH stays CRITICAL in both checks", () => {
      const terraformText = inlineIngress(
        `    from_port   = 22\n    to_port     = 22\n    protocol    = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]`,
      );

      expect(severityOf(terraformText, PER_GROUP_CRITICAL)).toBe("CRITICAL");
      expect(severityOf(terraformText, WHOLE_FILE)).toBe("CRITICAL");
    });

    it("inline public 443 stays WARNING in both checks", () => {
      const terraformText = inlineIngress(
        `    from_port   = 443\n    to_port     = 443\n    protocol    = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]`,
      );

      expect(severityOf(terraformText, PER_GROUP_WARNING)).toBe("WARNING");
      expect(severityOf(terraformText, WHOLE_FILE)).toBe("WARNING");
    });

    it("inline restricted ingress stays PASS in both checks", () => {
      const terraformText = inlineIngress(
        `    from_port   = 22\n    to_port     = 22\n    protocol    = "tcp"\n    cidr_blocks = ["10.0.0.0/8"]`,
      );

      expect(severityOf(terraformText, PER_GROUP_PASS)).toBe("PASS");
      expect(severityOf(terraformText, WHOLE_FILE_PASS)).toBe("PASS");
    });

    it("aws_security_group_rule public SSH stays CRITICAL in the whole-file check only", () => {
      const terraformText = `
resource "aws_security_group_rule" "ssh" {
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = "sg-1"
}
`;
      const found = titles(terraformText);

      expect(severityOf(terraformText, WHOLE_FILE)).toBe("CRITICAL");
      expect(found).not.toContain(PER_GROUP_CRITICAL);
      expect(found).not.toContain(PER_GROUP_PASS);
    });

    it("aws_security_group_rule public egress is not public exposure", () => {
      const terraformText = `
resource "aws_security_group_rule" "out" {
  type              = "egress"
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = "sg-1"
}
`;

      expect(severityOf(terraformText, WHOLE_FILE_PASS)).toBe("PASS");
      expect(titles(terraformText)).not.toContain(WHOLE_FILE);
    });
  });

  describe("public egress and commented-out CIDRs are not public exposure", () => {
    function group(blocks: string): string {
      return `
resource "aws_security_group" "app" {
  name   = "app"
  vpc_id = "vpc-123"
${blocks}
}
`;
    }

    function rule(name: string, port: number, cidrs = '["0.0.0.0/0"]', type = "ingress"): string {
      return `  ${type} {
    from_port   = ${port}
    to_port     = ${port}
    protocol    = "tcp"
    cidr_blocks = ${cidrs}
  }
`.replace("tcp", name === "all" ? "-1" : "tcp");
    }

    const defaultEgress = `  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
`;

    const networkFindings = (terraformText: string) =>
      analyzeTerraform(terraformText)
        .filter((finding) => finding.category === "Networking")
        .map((finding) => `${finding.severity} ${finding.title}`);

    it.each([
      ["private ingress with the default egress rule", group(rule("https", 443, '["10.0.0.0/8"]') + defaultEgress)],
      ["an egress-only security group", group(defaultEgress)],
      [
        "egress to ::/0",
        group(`  egress {
    from_port        = 0
    to_port          = 0
    protocol         = "-1"
    cidr_blocks      = ["0.0.0.0/0"]
    ipv6_cidr_blocks = ["::/0"]
  }
`),
      ],
      ["egress on port 443 only", group(rule("https", 443, '["0.0.0.0/0"]', "egress"))],
      [
        "a dynamic egress block",
        group(`  dynamic "egress" {
    for_each = [443]
    content {
      from_port   = egress.value
      to_port     = egress.value
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
`),
      ],
    ])("%s gives PASS", (_label, terraformText) => {
      expect(networkFindings(terraformText)).toEqual([`PASS ${WHOLE_FILE_PASS}`, `PASS ${PER_GROUP_PASS}`]);
    });

    it.each([
      ["#", '    # cidr_blocks = ["0.0.0.0/0"]\n'],
      ["//", '    // cidr_blocks = ["0.0.0.0/0"]\n'],
      ["/* */", '    /* cidr_blocks = ["0.0.0.0/0"] */\n'],
    ])("a %s commented-out public CIDR in private ingress clears the whole-file check (the per-group check, out of scope, still reads it)", (_label, comment) => {
      const terraformText = group(`  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
${comment}    cidr_blocks = ["10.0.0.0/8"]
  }
`);

      expect(networkFindings(terraformText)).toEqual([`PASS ${WHOLE_FILE_PASS}`, `CRITICAL ${PER_GROUP_CRITICAL}`]);
    });

    it("a commented-out public rule resource gives PASS", () => {
      const terraformText = `
/*
resource "aws_security_group_rule" "ssh" {
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = "sg-1"
}
*/
`;

      expect(severityOf(terraformText, WHOLE_FILE_PASS)).toBe("PASS");
      expect(titles(terraformText)).not.toContain(WHOLE_FILE);
    });

    it("public 443 ingress next to egress stays WARNING", () => {
      expect(networkFindings(group(rule("https", 443) + defaultEgress))).toEqual([
        `WARNING ${WHOLE_FILE}`,
        `WARNING ${PER_GROUP_WARNING}`,
      ]);
    });

    it.each([22, 3389])("public %i ingress next to egress stays CRITICAL", (port) => {
      expect(networkFindings(group(rule("admin", port) + defaultEgress))).toEqual([
        `CRITICAL ${WHOLE_FILE}`,
        `CRITICAL ${PER_GROUP_CRITICAL}`,
      ]);
    });

    it("legacy aws_security_group_rule ingress to 0.0.0.0/0 stays WARNING", () => {
      const terraformText = `
resource "aws_security_group_rule" "https" {
  type              = "ingress"
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = "sg-1"
}
`;

      expect(severityOf(terraformText, WHOLE_FILE)).toBe("WARNING");
    });

    it("aws_vpc_security_group_ingress_rule on 22 next to an egress rule stays CRITICAL", () => {
      const terraformText =
        standaloneRule("ingress", `  cidr_ipv4   = "0.0.0.0/0"\n  from_port   = 22\n  to_port     = 22\n  ip_protocol = "tcp"`) +
        group(defaultEgress).replace('resource "aws_security_group" "app"', 'resource "aws_security_group" "other"');

      expect(severityOf(terraformText, WHOLE_FILE)).toBe("CRITICAL");
      expect(severityOf(terraformText, PER_GROUP_CRITICAL)).toBe("CRITICAL");
    });

    it("a commented-out public CIDR does not hide a real one in the same file", () => {
      const terraformText = group(`  # cidr_blocks = ["0.0.0.0/0"]\n` + rule("admin", 22) + defaultEgress);

      expect(severityOf(terraformText, WHOLE_FILE)).toBe("CRITICAL");
    });

    it("a legacy public SSH ingress rule whose description mentions type = 'egress' stays reported", () => {
      const terraformText = `
resource "aws_security_group_rule" "ssh" {
  type              = "ingress"
  description       = "not type = 'egress'; inbound admin"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = "sg-1"
}
`;

      // WARNING, as on origin/main: the severity step is unchanged in this fix.
      expect(severityOf(terraformText, WHOLE_FILE)).toBe("WARNING");
      expect(titles(terraformText)).not.toContain(WHOLE_FILE_PASS);
    });

    it("a public dynamic ingress block on port 22 stays CRITICAL", () => {
      const terraformText = group(`  dynamic "ingress" {
    for_each = [1]
    content {
      from_port   = 22
      to_port     = 22
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
`);

      expect(networkFindings(terraformText)).toEqual([`CRITICAL ${WHOLE_FILE}`, `CRITICAL ${PER_GROUP_CRITICAL}`]);
    });

    it("public IPv6 ingress on port 22 stays CRITICAL", () => {
      const terraformText = group(`  ingress {
    from_port        = 22
    to_port          = 22
    protocol         = "tcp"
    ipv6_cidr_blocks = ["::/0"]
  }
`);

      expect(networkFindings(terraformText)).toEqual([`CRITICAL ${WHOLE_FILE}`, `CRITICAL ${PER_GROUP_CRITICAL}`]);
    });

    it("the bundled example keeps its WARNING and per-group WARNING", () => {
      expect(networkFindings(exampleTerraform)).toEqual([`WARNING ${WHOLE_FILE}`, `WARNING ${PER_GROUP_WARNING}`]);
    });
  });
});

describe("IAM trust policy wildcard principals", () => {
  const ANY = "IAM trust policy allows any AWS principal";
  const ARN = "IAM trust policy uses a wildcard inside a principal ARN";

  function trustFindings(terraformText: string) {
    return analyzeTerraform(terraformText)
      .filter((finding) => finding.title.startsWith("IAM trust policy"))
      .map((finding) => `${finding.severity} ${finding.title}`);
  }

  function role(name: string, assumeRolePolicy: string): string {
    return `
resource "aws_iam_role" "${name}" {
  name               = "${name}"
  assume_role_policy = ${assumeRolePolicy}
  tags = {
    Name = "${name}"
  }
}
`;
  }

  function jsonencodeTrust(principal: string, extra = "", effect = "Allow"): string {
    return `jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "${effect}"
      Action    = "sts:AssumeRole"
      Principal = ${principal}${extra}
    }]
  })`;
  }

  function policyDocument(name: string, statementBody: string): string {
    return `
data "aws_iam_policy_document" "${name}" {
  statement {
${statementBody}
  }
}
`;
  }

  describe("CRITICAL: any AWS principal with no restricting condition", () => {
    it.each([
      ['Principal = "*"', '"*"'],
      ['Principal = { AWS = "*" }', '{ AWS = "*" }'],
      ['Principal = { AWS = ["*"] } next to a specific account', '{ AWS = ["arn:aws:iam::111122223333:root", "*"] }'],
    ])("jsonencode %s", (_label, principal) => {
      expect(trustFindings(role("deploy", jsonencodeTrust(principal)))).toEqual([`CRITICAL ${ANY}: aws_iam_role.deploy`]);
    });

    it("heredoc JSON, attributed to each role by name", () => {
      const terraformText =
        role(
          "public_string",
          `<<EOF
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":"*"}]}
EOF`,
        ) +
        role(
          "public_aws",
          `<<-POLICY
    {
      "Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": "*"}}
      ]
    }
    POLICY`,
        ) +
        role("private", jsonencodeTrust('{ Service = "ec2.amazonaws.com" }'));

      expect(trustFindings(terraformText)).toEqual([
        `CRITICAL ${ANY}: aws_iam_role.public_string`,
        `CRITICAL ${ANY}: aws_iam_role.public_aws`,
      ]);
    });

    it.each(["AWS", "*"])('aws_iam_policy_document principals with type = "%s", attributed to the document', (type) => {
      const terraformText =
        policyDocument(
          "trust",
          `    actions = ["sts:AssumeRole"]
    principals {
      type        = "${type}"
      identifiers = ["*"]
    }`,
        ) + role("deploy", "data.aws_iam_policy_document.trust.json");

      expect(trustFindings(terraformText)).toEqual([`CRITICAL ${ANY}: data.aws_iam_policy_document.trust`]);
    });

    it("stays CRITICAL when only one of several open statements is restricted", () => {
      const terraformText = role(
        "mixed",
        `jsonencode({
    Statement = [
      {
        Effect    = "Allow"
        Action    = "sts:AssumeRole"
        Principal = { AWS = "*" }
        Condition = { StringEquals = { "aws:PrincipalOrgID" = "o-abc123" } }
      },
      {
        Effect    = "Allow"
        Action    = "sts:AssumeRole"
        Principal = "*"
      }
    ]
  })`,
      );

      expect(trustFindings(terraformText)).toEqual([`CRITICAL ${ANY}: aws_iam_role.mixed`]);
    });
  });

  describe("WARNING", () => {
    it("any AWS principal limited by a restricting condition (jsonencode)", () => {
      const terraformText = role(
        "org",
        jsonencodeTrust('{ AWS = "*" }', '\n      Condition = { StringEquals = { "aws:PrincipalOrgID" = "o-abc123" } }'),
      );

      expect(trustFindings(terraformText)).toEqual([`WARNING ${ANY}: aws_iam_role.org`]);
    });

    it("any AWS principal limited by a restricting condition block (aws_iam_policy_document)", () => {
      const terraformText = policyDocument(
        "org_trust",
        `    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalOrgID"
      values   = ["o-abc123"]
    }`,
      );

      expect(trustFindings(terraformText)).toEqual([`WARNING ${ANY}: data.aws_iam_policy_document.org_trust`]);
    });

    it("a condition on a key that does not restrict the caller does not lower the severity", () => {
      const terraformText = role(
        "mfa",
        jsonencodeTrust('{ AWS = "*" }', '\n      Condition = { Bool = { "aws:MultiFactorAuthPresent" = "true" } }'),
      );

      expect(trustFindings(terraformText)).toEqual([`CRITICAL ${ANY}: aws_iam_role.mfa`]);
    });

    it("a wildcard inside a principal ARN, in jsonencode and in a policy document", () => {
      const terraformText =
        role("partial", jsonencodeTrust('{ AWS = "arn:aws:iam::*:root" }')) +
        policyDocument(
          "partial_doc",
          `    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::111122223333:role/deploy-*"]
    }`,
        );

      expect(trustFindings(terraformText)).toEqual([
        `WARNING ${ARN}: aws_iam_role.partial`,
        `WARNING ${ARN}: data.aws_iam_policy_document.partial_doc`,
      ]);
    });
  });

  describe("does not trigger", () => {
    it.each([
      ["Effect = Deny", role("deny", jsonencodeTrust('"*"', "", "Deny"))],
      ["a service principal", role("ec2", jsonencodeTrust('{ Service = "ec2.amazonaws.com" }'))],
      ["a specific AWS account", role("partner", jsonencodeTrust('{ AWS = "arn:aws:iam::111122223333:root" }'))],
      [
        "a Federated principal",
        role(
          "github",
          `jsonencode({
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }
    }]
  })`,
        ),
      ],
      [
        "a policy document statement with Deny",
        policyDocument(
          "deny_doc",
          `    effect  = "Deny"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }`,
        ),
      ],
      [
        "a policy document that does not grant role assumption",
        policyDocument(
          "bucket_read",
          `    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::site/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }`,
        ),
      ],
      [
        "a wildcard principal that only appears in a comment",
        role(
          "commented_line",
          `jsonencode({
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      # Principal = "*"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })`,
        ),
      ],
      [
        "an unresolved reference (not followed)",
        role("by_var", "var.trust_policy") + role("by_file", 'file("${path.module}/trust.json")'),
      ],
    ])("%s", (_label, terraformText) => {
      expect(trustFindings(terraformText)).toEqual([]);
    });

    it("a commented-out role block", () => {
      const terraformText = `
# resource "aws_iam_role" "old" {
#   assume_role_policy = jsonencode({
#     Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = "*" }]
#   })
# }

/*
resource "aws_iam_role" "older" {
  assume_role_policy = jsonencode({
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = "*" } }]
  })
}
*/
`;

      expect(trustFindings(terraformText)).toEqual([]);
    });
  });

  describe("existing findings are unchanged", () => {
    it("keeps the IAM wildcard action/resource finding and adds the trust finding separately", () => {
      const terraformText =
        `
resource "aws_iam_policy" "admin" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
}
` + role("deploy", jsonencodeTrust('{ AWS = "*" }'));
      const findings = analyzeTerraform(terraformText);

      expect(findings.find((finding) => finding.title === "IAM policy grants wildcard action and wildcard resource")?.severity).toBe("CRITICAL");
      expect(trustFindings(terraformText)).toEqual([`CRITICAL ${ANY}: aws_iam_role.deploy`]);
    });

    it("keeps the tagging result for aws_iam_role", () => {
      const untagged = `
resource "aws_iam_role" "untagged" {
  assume_role_policy = ${jsonencodeTrust('"*"')}
}
`;
      const tagged = role("tagged", jsonencodeTrust('"*"'));

      expect(analyzeTerraform(untagged).find((finding) => finding.title === "AWS resources appear to be missing tags")?.severity).toBe("WARNING");
      expect(analyzeTerraform(tagged).find((finding) => finding.title === "Resource tagging appears present")?.severity).toBe("PASS");
    });
  });
  describe("condition clauses are judged like the IAM Analyzer's isRestrictiveClause", () => {
    const condition = (clauses: string) => jsonencodeTrust('{ AWS = "*" }', `\n      Condition = ${clauses}`);

    it.each([
      ["StringLike with only wildcard values", '{ StringLike = { "aws:PrincipalOrgID" = ["*", "*"] } }'],
      ["StringNotEquals", '{ StringNotEquals = { "aws:PrincipalOrgID" = "o-abc123" } }'],
      ["StringEqualsIfExists", '{ StringEqualsIfExists = { "aws:SourceAccount" = "111122223333" } }'],
      ["Null", '{ Null = { "aws:PrincipalOrgID" = "true" } }'],
      ["a recognized key name only as a value", '{ StringEquals = { "aws:RequestedRegion" = "aws:SourceIp" } }'],
      ["Bool with a false value", '{ Bool = { "aws:SourceVpce" = ["true", "false"] } }'],
      ["a ForAllValues operator", '{ "ForAllValues:StringEquals" = { "aws:PrincipalOrgPaths" = ["o-abc123/r-root/*"] } }'],
      ["no values", '{ StringEquals = { "aws:PrincipalOrgID" = [] } }'],
    ])("CRITICAL: %s", (_label, clauses) => {
      expect(trustFindings(role("open", condition(clauses)))).toEqual([`CRITICAL ${ANY}: aws_iam_role.open`]);
    });

    it.each([
      ["StringEquals", '{ StringEquals = { "aws:PrincipalOrgID" = "o-abc123" } }'],
      ["ArnLike with a list", '{ ArnLike = { "aws:PrincipalArn" = ["arn:aws:iam::111122223333:role/ci-*"] } }'],
      ["a ForAnyValue operator", '{ "ForAnyValue:StringLike" = { "aws:PrincipalOrgPaths" = ["o-abc123/r-root/*"] } }'],
      ["IpAddress", '{ IpAddress = { "aws:SourceIp" = "203.0.113.0/24" } }'],
      ["Bool with only true values", '{ Bool = { "aws:SourceVpce" = true } }'],
      ["an unresolved value, kept as written", '{ StringEquals = { "aws:PrincipalOrgID" = var.org_id } }'],
      [
        "one restrictive clause next to non-restrictive ones",
        '{ StringNotEquals = { "aws:PrincipalOrgID" = "o-other" }, StringEquals = { "aws:PrincipalArn" = "arn:aws:iam::111122223333:role/ci" } }',
      ],
    ])("WARNING: %s", (_label, clauses) => {
      expect(trustFindings(role("limited", condition(clauses)))).toEqual([`WARNING ${ANY}: aws_iam_role.limited`]);
    });

    it("non-restrictive clauses together do not lower the severity", () => {
      const clauses =
        '{ StringNotEquals = { "aws:PrincipalOrgID" = "o-other" }, StringEquals = { "aws:RequestedRegion" = "eu-west-1" } }';

      expect(trustFindings(role("mixed", condition(clauses)))).toEqual([`CRITICAL ${ANY}: aws_iam_role.mixed`]);
    });

    it("a restrictive clause in one statement does not lower another statement", () => {
      const terraformText = role(
        "two",
        `jsonencode({
    Statement = [
      {
        Effect    = "Allow"
        Action    = "sts:AssumeRole"
        Principal = { AWS = "*" }
        Condition = { StringEquals = { "aws:PrincipalOrgID" = "o-abc123" } }
      },
      {
        Effect    = "Allow"
        Action    = "sts:AssumeRole"
        Principal = { AWS = "*" }
        Condition = { StringNotEquals = { "aws:PrincipalOrgID" = "o-abc123" } }
      }
    ]
  })`,
      );

      expect(trustFindings(terraformText)).toEqual([`CRITICAL ${ANY}: aws_iam_role.two`]);
    });

    const documentWithCondition = (test: string, variable: string, values: string) =>
      policyDocument(
        "doc",
        `    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "${test}"
      variable = "${variable}"
      values   = ${values}
    }`,
      );

    it.each([
      ["StringLike with a wildcard value", "StringLike", "aws:PrincipalOrgID", '["*"]'],
      ["StringNotEquals", "StringNotEquals", "aws:PrincipalOrgID", '["o-abc123"]'],
      ["StringEqualsIfExists", "StringEqualsIfExists", "aws:SourceAccount", '["111122223333"]'],
      ["Null", "Null", "aws:PrincipalOrgID", '["true"]'],
      ["Bool with a false value", "Bool", "aws:SourceVpce", '["false"]'],
      ["a ForAllValues operator", "ForAllValues:StringEquals", "aws:PrincipalOrgPaths", '["o-abc123/r-root/*"]'],
      ["no values", "StringEquals", "aws:PrincipalOrgID", "[]"],
    ])("policy document condition, CRITICAL: %s", (_label, test, variable, values) => {
      expect(trustFindings(documentWithCondition(test, variable, values))).toEqual([
        `CRITICAL ${ANY}: data.aws_iam_policy_document.doc`,
      ]);
    });

    it.each([
      ["StringEquals", "StringEquals", "aws:PrincipalOrgID", '["o-abc123"]'],
      ["ArnLike", "ArnLike", "aws:PrincipalArn", '["arn:aws:iam::111122223333:role/ci-*"]'],
    ])("policy document condition, WARNING: %s", (_label, test, variable, values) => {
      expect(trustFindings(documentWithCondition(test, variable, values))).toEqual([
        `WARNING ${ANY}: data.aws_iam_policy_document.doc`,
      ]);
    });
  });

  describe("statement keys are read only from the statement's own top level", () => {
    it.each([
      [
        'a jsonencode Sid "Principal: any" before the real Principal',
        `jsonencode({
    Statement = [{
      Sid       = "Principal: any"
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = "*" }
    }]
  })`,
      ],
      [
        'a JSON Sid "Principal = any" before the real Principal',
        `<<EOF
{"Version":"2012-10-17","Statement":[{"Sid":"Principal = any","Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"*"}}]}
EOF`,
      ],
      [
        "a Condition key ending in /Effect before the real Effect",
        `jsonencode({
    Statement = [{
      Condition = { StringEquals = { "aws:RequestTag/Effect" = "Deny" } }
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = "*" }
    }]
  })`,
      ],
      [
        "a Condition key ending in /Principal before the real Principal",
        `jsonencode({
    Statement = [{
      Condition = { StringEquals = { "aws:PrincipalTag/Principal" = "team" } }
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = "*" }
    }]
  })`,
      ],
      [
        "a Sid naming a restricting condition key",
        `jsonencode({
    Statement = [{
      Sid       = "Condition: aws:PrincipalOrgID"
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = "*" }
    }]
  })`,
      ],
      [
        "multi-line JSON with values on the next line",
        `<<-EOT
    {
      "Version": "2012-10-17",
      "Statement": [
        {
          "Effect":
            "Allow",
          "Action": "sts:AssumeRole",
          "Principal":
            { "AWS": [ "arn:aws:iam::111122223333:root", "*" ] }
        }
      ]
    }
  EOT`,
      ],
    ])("CRITICAL: %s", (_label, assumeRolePolicy) => {
      expect(trustFindings(role("keys", assumeRolePolicy))).toEqual([`CRITICAL ${ANY}: aws_iam_role.keys`]);
    });

    it("a Principal named only inside a string does not trigger", () => {
      const terraformText = role(
        "service",
        `jsonencode({
    Statement = [{
      Sid       = "Principal = { AWS = \\"*\\" }"
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
    }]
  })`,
      );

      expect(trustFindings(terraformText)).toEqual([]);
    });
  });

  describe("policy documents count only statements that let an AWS principal assume a role", () => {
    const document = (actions: string, extra = "") =>
      policyDocument(
        "doc",
        `    actions = ${actions}${extra}
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }`,
      );

    it.each([
      ["sts:AssumeRole", '["sts:AssumeRole"]'],
      ["sts:AssumeRole next to sts:TagSession", '["sts:AssumeRole", "sts:TagSession"]'],
      ["sts:Assume*", '["sts:Assume*"]'],
      ["sts:*", '["sts:*"]'],
      ['"*" with no resources', '["*"]'],
    ])("CRITICAL: %s", (_label, actions) => {
      expect(trustFindings(document(actions))).toEqual([`CRITICAL ${ANY}: data.aws_iam_policy_document.doc`]);
    });

    it.each([
      ["sts:AssumeRoleWithWebIdentity", '["sts:AssumeRoleWithWebIdentity"]', ""],
      ["sts:AssumeRoleWithSAML", '["sts:AssumeRoleWithSAML"]', ""],
      ["sts:AssumeRoleWith*", '["sts:AssumeRoleWith*"]', ""],
      ["s3:GetObject", '["s3:GetObject"]', ""],
      ['"*" on named resources (a resource policy)', '["*"]', '\n    resources = ["arn:aws:s3:::site/*"]'],
    ])("no finding: %s", (_label, actions, extra) => {
      expect(trustFindings(document(actions, extra))).toEqual([]);
    });
  });
});

describe("S3 public access style check stays inside S3 resource blocks", () => {
  const STYLE = "S3 public access style issue";
  const STYLE_PASS = "S3 access policy not obviously public";
  const BUCKET = "S3 bucket appears publicly accessible or broadly shared";
  const TRUST = "IAM trust policy allows any AWS principal";

  // Severity and title of the style finding and the per-bucket finding only.
  function s3Findings(terraformText: string) {
    return analyzeTerraform(terraformText)
      .filter((finding) => [STYLE, STYLE_PASS, BUCKET].includes(finding.title))
      .map((finding) => `${finding.severity} ${finding.title}`);
  }

  const privateBucket = `
resource "aws_s3_bucket" "private" {
  bucket = "private-data"
  tags = {
    Owner = "platform"
  }
}
`;

  const serviceRoleOneLine = `
resource "aws_iam_role" "ci" {
  name               = "ci"
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" }, Resource = "*" }] })
}
`;

  const wildcardTrustRole = `
resource "aws_iam_role" "open" {
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = "*" }] })
}
`;

  const bucketAcl = `
resource "aws_s3_bucket_acl" "private" {
  bucket = aws_s3_bucket.private.id
  acl    = "public-read"
}
`;

  describe("text outside S3 resources no longer triggers the style WARNING", () => {
    it.each([
      ["A1: a service-principal trust policy with Resource = \"*\" after a private bucket", privateBucket + serviceRoleOneLine],
      ["A3: a wildcard trust policy before a private bucket", wildcardTrustRole + privateBucket],
      [
        "B1: an aws_iam_policy with a wildcard ARN",
        privateBucket +
          `
resource "aws_iam_policy" "logs" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "logs:PutLogEvents", Resource = "arn:aws:logs:*:*:*" }] })
}
`,
      ],
      [
        "B2: an SQS queue policy",
        privateBucket +
          `
resource "aws_sqs_queue_policy" "events" {
  queue_url = "https://sqs.us-east-1.amazonaws.com/111122223333/events"
  policy    = jsonencode({ Statement = [{ Effect = "Allow", Principal = { Service = "sns.amazonaws.com" }, Action = "sqs:SendMessage", Resource = "*" }] })
}
`,
      ],
      [
        "B3: a security group description string",
        privateBucket +
          `
resource "aws_security_group" "web" {
  description = "policy = allow * from the load balancer only"
}
`,
      ],
      [
        "B4: a variable default string",
        privateBucket +
          `
variable "note" {
  default = "bucket acl = 'public-read' is forbidden"
}
`,
      ],
      ["C1: a # comment", privateBucket + `# acl = "public-read"   (old setting, removed)\n`],
      ["C2: a // comment", privateBucket + `// policy = "*" was rejected in review\n`],
      [
        "C3: a commented-out public bucket",
        privateBucket +
          `
/*
resource "aws_s3_bucket" "old" {
  acl = "public-read"
}
*/
`,
      ],
    ])("%s", (_label, terraformText) => {
      expect(s3Findings(terraformText)).toEqual([`PASS ${STYLE_PASS}`]);
    });

    it("a comment inside the bucket block clears the style check (the per-bucket check, out of scope, still reads it)", () => {
      const terraformText = `
resource "aws_s3_bucket" "private" {
  bucket = "private-data"
  # acl = "public-read"
  // policy = "*"
}
`;

      expect(s3Findings(terraformText)).toEqual([`PASS ${STYLE_PASS}`, `WARNING ${BUCKET}`]);
    });

    it("C4: a commented-out bucket header does not enable the check", () => {
      const terraformText = `
# resource "aws_s3_bucket" "x" {}
resource "aws_iam_policy" "logs" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "logs:*", Resource = "*" }] })
}
`;

      expect(s3Findings(terraformText)).toEqual([`PASS ${STYLE_PASS}`]);
    });

    it("A2: a wildcard trust policy keeps its IAM trust CRITICAL without an S3 style WARNING", () => {
      const terraformText = privateBucket + wildcardTrustRole;
      const trust = analyzeTerraform(terraformText)
        .filter((finding) => finding.title.startsWith(TRUST))
        .map((finding) => `${finding.severity} ${finding.title}`);

      expect(s3Findings(terraformText)).toEqual([`PASS ${STYLE_PASS}`]);
      expect(trust).toEqual([`CRITICAL ${TRUST}: aws_iam_role.open`]);
    });
  });

  describe("public ACLs and policies in S3 resources are still reported", () => {
    it.each([
      ["N1: aws_s3_bucket_acl after the bucket", privateBucket + bucketAcl],
      ["N2: aws_s3_bucket_acl before the bucket", bucketAcl + privateBucket],
      [
        "N3: a one-line aws_s3_bucket_policy with Principal \"*\"",
        privateBucket +
          `
resource "aws_s3_bucket_policy" "private" {
  bucket = aws_s3_bucket.private.id
  policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "arn:aws:s3:::private-data/*" }] })
}
`,
      ],
      [
        "B5: aws_s3_object with a public ACL",
        privateBucket +
          `
resource "aws_s3_object" "index" {
  bucket = aws_s3_bucket.private.id
  key    = "index.html"
  acl    = "public-read"
}
`,
      ],
      [
        "B5: aws_s3_bucket_object with a public ACL",
        privateBucket +
          `
resource "aws_s3_bucket_object" "index" {
  bucket = aws_s3_bucket.private.id
  key    = "index.html"
  acl    = "public-read-write"
}
`,
      ],
    ])("%s", (_label, terraformText) => {
      expect(s3Findings(terraformText)).toEqual([`WARNING ${STYLE}`]);
    });

    it("P2: an inline public ACL on the bucket", () => {
      const terraformText = `
resource "aws_s3_bucket" "public" {
  bucket = "public-site"
  acl    = "public-read"
}
`;

      expect(s3Findings(terraformText)).toEqual([`WARNING ${STYLE}`, `WARNING ${BUCKET}`]);
    });

    it("P1 (out of scope, P1-5): the loose policy heuristic still flags a specific account on object ARNs", () => {
      const terraformText = `
resource "aws_s3_bucket" "shared" {
  bucket = "shared"
  policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::111122223333:root" }, Action = "s3:GetObject", Resource = "arn:aws:s3:::shared/*" }] })
}
`;

      expect(s3Findings(terraformText)).toEqual([`WARNING ${STYLE}`, `WARNING ${BUCKET}`]);
    });

    it("the bundled example keeps its style WARNING and per-bucket WARNING", () => {
      expect(s3Findings(exampleTerraform)).toEqual([`WARNING ${STYLE}`, `WARNING ${BUCKET}`]);
    });
  });

  describe("unchanged behavior", () => {
    it("A4: the PASS is still reported when no S3 bucket is defined", () => {
      expect(s3Findings(wildcardTrustRole)).toEqual([`PASS ${STYLE_PASS}`]);
    });

    it("an S3 public ACL resource without any aws_s3_bucket does not run the check", () => {
      expect(s3Findings(bucketAcl)).toEqual([`PASS ${STYLE_PASS}`]);
    });

    it("a private bucket on its own", () => {
      expect(s3Findings(privateBucket)).toEqual([`PASS ${STYLE_PASS}`]);
    });
  });
});

describe("whole-file encryption check reads every resource block", () => {
  const WHOLE = "Encryption safeguards may be missing";
  const WHOLE_PASS = "Encryption requirements appear covered";
  const S3 = "S3 encryption may be missing";
  const RDS = "RDS encryption is not explicitly enabled";

  function encryptionFindings(terraformText: string) {
    return analyzeTerraform(terraformText)
      .filter((finding) => [WHOLE, WHOLE_PASS, S3, RDS].includes(finding.title))
      .map((finding) => `${finding.severity} ${finding.title}`);
  }

  const bucket = (name: string, body = "") => `
resource "aws_s3_bucket" "${name}" {
  bucket = "${name}"
${body}}
`;

  const separateSse = (name: string, reference = "id") => `
resource "aws_s3_bucket_server_side_encryption_configuration" "${name}" {
  bucket = aws_s3_bucket.${name}.${reference}
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}
`;

  const inlineSse = `  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
    }
  }
`;

  const db = (name: string, body: string) => `
resource "aws_db_instance" "${name}" {
  identifier = "${name}"
${body}}
`;

  const ebs = (name: string, body: string) => `
resource "aws_ebs_volume" "${name}" {
  availability_zone = "us-east-1a"
  size              = 10
${body}}
`;

  describe("encrypted resources give PASS", () => {
    it.each([
      ["an S3 bucket with a separate SSE resource", bucket("logs") + separateSse("logs")],
      ["S3 tags before inline SSE", bucket("logs", `  tags = { Owner = "platform" }\n` + inlineSse)],
      ["RDS tags before storage_encrypted = true", db("main", `  tags = { Owner = "platform" }\n  storage_encrypted = true\n`)],
      ["EBS tags before encrypted = true", ebs("data", `  tags = { Name = "data" }\n  encrypted = true\n`)],
      [
        "a fully encrypted mixed configuration",
        bucket("logs") + separateSse("logs") + db("main", "  storage_encrypted = true\n") + ebs("data", "  encrypted = true\n"),
      ],
      [
        "a commented-out EBS header next to an encrypted EBS",
        `# resource "aws_ebs_volume" "old" {}\n` + ebs("data", "  encrypted = true\n"),
      ],
    ])("%s", (_label, terraformText) => {
      expect(encryptionFindings(terraformText)).toEqual([`PASS ${WHOLE_PASS}`]);
    });
  });

  describe("any unencrypted resource gives WARNING", () => {
    it("two EBS volumes, only the first encrypted", () => {
      expect(encryptionFindings(ebs("a", "  encrypted = true\n") + ebs("b", ""))).toEqual([`WARNING ${WHOLE}`]);
    });

    it("two EBS volumes, only the second encrypted", () => {
      expect(encryptionFindings(ebs("a", "") + ebs("b", "  encrypted = true\n"))).toEqual([`WARNING ${WHOLE}`]);
    });

    it("two S3 buckets, the second unencrypted, agrees with the per-bucket check", () => {
      expect(encryptionFindings(bucket("a", inlineSse) + bucket("b"))).toEqual([`WARNING ${WHOLE}`, `WARNING ${S3}`]);
    });

    it("two RDS instances, the second unencrypted, agrees with the per-instance check", () => {
      expect(encryptionFindings(db("a", "  storage_encrypted = true\n") + db("b", ""))).toEqual([
        `WARNING ${WHOLE}`,
        `WARNING ${RDS}`,
      ]);
    });

    it("a separate SSE resource whose only bucket reference is commented out does not count", () => {
      const terraformText = `
resource "aws_s3_bucket" "a" {
  bucket = "a"
}
resource "aws_s3_bucket_server_side_encryption_configuration" "x" {
  # bucket = aws_s3_bucket.a.id
  bucket = "literal-name"
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}
`;

      // The per-bucket check (out of scope) still reads the comment, so only
      // the whole-file finding reports it.
      expect(encryptionFindings(terraformText)).toEqual([`WARNING ${WHOLE}`]);
    });

    it("an EBS volume whose encrypted = true is only in a comment", () => {
      expect(encryptionFindings(ebs("data", "  # encrypted = true\n"))).toEqual([`WARNING ${WHOLE}`]);
    });

    it("an RDS instance whose storage_encrypted = true is only in a comment (the per-instance check, out of scope, still reads it)", () => {
      expect(encryptionFindings(db("main", "  # storage_encrypted = true\n"))).toEqual([`WARNING ${WHOLE}`]);
    });
  });

  describe("unchanged results", () => {
    it.each([
      ["an unencrypted S3 bucket", bucket("logs"), [`WARNING ${WHOLE}`, `WARNING ${S3}`]],
      ["an unencrypted RDS instance", db("main", '  engine = "postgres"\n'), [`WARNING ${WHOLE}`, `WARNING ${RDS}`]],
      ["an unencrypted EBS volume", ebs("data", ""), [`WARNING ${WHOLE}`]],
      ["RDS with storage_encrypted = false", db("main", "  storage_encrypted = false\n"), [`WARNING ${WHOLE}`, `WARNING ${RDS}`]],
      ["inline SSE before tags", bucket("logs", inlineSse + `  tags = { Owner = "platform" }\n`), [`PASS ${WHOLE_PASS}`]],
      ["no encryptable resources", `resource "aws_vpc" "main" {\n  cidr_block = "10.0.0.0/16"\n}\n`, [`PASS ${WHOLE_PASS}`]],
      [
        "a separate SSE resource referencing .bucket (known gap, same as the per-bucket check)",
        bucket("logs") + separateSse("logs", "bucket"),
        [`WARNING ${WHOLE}`, `WARNING ${S3}`],
      ],
      ["the bundled example", exampleTerraform, [`WARNING ${WHOLE}`, `WARNING ${S3}`]],
    ])("%s", (_label, terraformText, expected) => {
      expect(encryptionFindings(terraformText)).toEqual(expected);
    });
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
