// What an analyzer warns about as a hardcoded credential must never be sent to
// the AI provider by that analyzer's own "Explain with AI" route.
//
// Samples are only used if the real analyzer flags them, so this follows the
// analyzers if their rules change. `fetch` is always mocked.
import { NextRequest } from "next/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { toCanonicalSeverity } from "@/app/lib/ai/explainShared";
import { analyzeDockerfile } from "@/app/tools/dockerfile-analyzer/ClientComponent";
import { analyzeGitHubActionsWorkflow } from "@/app/tools/github-actions-analyzer/ClientComponent";
import { analyzeYaml } from "@/app/tools/kubernetes-analyzer/ClientComponent";
import { analyzeTerraform } from "@/app/tools/terraform-analyzer/ClientComponent";

import { POST as explainDockerfile } from "./explain-dockerfile-finding/route";
import { POST as explainWorkflow } from "./explain-github-actions-finding/route";
import { POST as explainKubernetes } from "./explain-kubernetes-finding/route";
import { POST as explainTerraform } from "./explain-terraform-finding/route";

type Finding = { title: string; severity: string; description: string; recommendation?: string };

const HARDCODED = /^(?:hardcoded (?:secret|credential)|aws access key pattern|sensitive variable should)/i;
const credentialFindings = (findings: Finding[]) =>
  findings.filter((finding) => HARDCODED.test(finding.title) && finding.severity !== "PASS");

const KEYS = [
  "password", "DB_PASSWORD", "DB_PASSWORD_PROD", "PASSWORD_1", "db_password_main", "api_key", "API_KEY_2",
  "API_KEY_STAGING", "token", "AUTH_TOKEN_DEV", "TOKEN_V2", "secret", "CLIENT_SECRET_OLD", "SECRET_KEY_BASE",
  "private_key", "access_key", "secret_key", "AWS_SECRET_ACCESS_KEY", "passwd", "credentials", "GITHUB_TOKEN",
];
const VALUES = [
  "hunter2hunter2", "correct-horse-battery", "p@ss/w0rd=!", "`hunter2hunter2`", "{{hunter2hunter2}}", "id=hunter2hunter2",
  "AKIAABCDEFGHIJKLMNOP", "change me please", "hunter2,hunter2",
];
// Names that only describe a credential do not make a credential harmless.
const METADATA_KEYS = [
  "password_hash", "PASSWORD_FILE", "existing_secret", "token_ttl", "secret_id", "token_id", "secret_name",
  "password_version", "secret_label", "password_hint", "token_issuer", "secret_reference", "password_digest",
  "token_fingerprint", "api_key_id", "secret_path", "max_tokens", "http_tokens", "key_name", "tokenizer",
];
const CREDENTIALS = ["hunter2hunter2", "$2b$12$hunter2hunter2hunter2", "hunter2Hunter2!"];
const combine = (shapes: ((key: string, value: string) => string)[]) =>
  shapes.flatMap((shape) => [
    ...KEYS.flatMap((key) => VALUES.map((value) => shape(key, value))),
    ...METADATA_KEYS.flatMap((key) => CREDENTIALS.map((value) => shape(key, value))),
  ]);

const AWS_KEY = "AKIAABCDEFGHIJKLMNOP";
const PEM = "-----BEGIN RSA PRIVATE KEY-----";

const analyzers = [
  {
    name: "dockerfile",
    format: "dockerfile" as const,
    analyze: analyzeDockerfile as (text: string) => Finding[],
    post: explainDockerfile,
    body: (finding: Finding, content: string) => ({ finding, dockerfileText: content }),
    samples: [
      `FROM alpine\nRUN echo ${AWS_KEY}`,
      `FROM alpine\nRUN echo "${PEM}"`,
      "FROM alpine\nRUN vault login token hunter2hunter2",
      "FROM alpine\nRUN echo my password: hunter2hunter2",
      ...combine([
        (key, value) => `FROM alpine\nENV ${key}="${value}"`,
        (key, value) => `FROM alpine\nENV ${key}=${value}`,
        (key, value) => `FROM alpine\nARG ${key}='${value}'`,
        (key, value) => `FROM alpine\nENV ${key} ${value}`,
        (key, value) => `FROM alpine\nRUN export ${key}="${value}" && ./x`,
        (key, value) => `FROM alpine\nRUN ./x --${key} "${value}"`,
        (key, value) => `FROM alpine\nLABEL note="${key}: ${value}"`,
      ]),
    ],
    minimumFlagged: 500,
  },
  {
    name: "terraform",
    format: "terraform" as const,
    analyze: analyzeTerraform as (text: string) => Finding[],
    post: explainTerraform,
    body: (finding: Finding, content: string) => ({ finding, terraformText: content }),
    samples: [
      `provider "aws" {\n  access_key = "${AWS_KEY}"\n}`,
      `locals {\n  x = "${AWS_KEY}"\n}`,
      ...combine([
        (key, value) => `resource "a" "b" {\n  ${key} = "${value}"\n}`,
        (key, value) => `locals {\n  x = { ${key} = "${value}" }\n}`,
        (key, value) => `variable "${key}" {\n  default = "${value}"\n}`,
        (key, value) => `resource "a" "b" {\n  user_data = <<EOF\n${key}="${value}"\nEOF\n}`,
        (key, value) => `resource "a" "b" {\n  ${key} = '${value}'\n}`,
      ]),
    ],
    minimumFlagged: 500,
  },
  {
    name: "github-actions",
    format: "github-actions" as const,
    analyze: analyzeGitHubActionsWorkflow as (text: string) => Finding[],
    post: explainWorkflow,
    body: (finding: Finding, content: string) => ({ finding, workflowYaml: content }),
    samples: [
      "on: push\njobs:\n  a:\n    steps:\n      - run: echo ghp_abc123",
      'on: push\njobs:\n  a:\n    steps:\n      - run: login as admin with password:"hunter2"',
      ...combine([
        (key, value) => `on: push\nenv:\n  ${key}: "${value}"`,
        (key, value) => `on: push\njobs:\n  a:\n    steps:\n      - with:\n          ${key}: '${value}'`,
        (key, value) => `on: push\njobs:\n  a:\n    steps:\n      - run: |\n          ${key}="${value}" ./x`,
        (key, value) => `on: push\nenv: { ${key}: "${value}" }`,
      ]),
    ],
    minimumFlagged: 200,
  },
];

const fetchMock = vi.fn();
const originalFetch = global.fetch;
const logged: unknown[][] = [];
let client = 0;

beforeEach(() => {
  vi.stubEnv("ANTHROPIC_API_KEY", "fake-key-for-tests");
  vi.stubEnv("AI_EXPLAIN_MODEL", "test-model");
  logged.length = 0;
  for (const method of ["log", "info", "warn", "error"] as const) {
    vi.spyOn(console, method).mockImplementation((...args) => void logged.push(args));
  }
  for (const stream of [process.stdout, process.stderr]) {
    vi.spyOn(stream, "write").mockImplementation((chunk) => Boolean(logged.push([String(chunk)])));
  }
  fetchMock.mockReset().mockRejectedValue(new Error("must not be called"));
  global.fetch = fetchMock;
});

afterEach(() => {
  global.fetch = originalFetch;
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

// Has to recognize every credential used in the samples, see below.
const LEAK = /hunter2|AKIA|horse|p@ss|change me|PRIVATE KEY|ghp_/i;

it("can tell if any of the sample credentials leaks", () => {
  for (const value of [...VALUES, ...CREDENTIALS, AWS_KEY, PEM, "ghp_abc123"]) expect(value).toMatch(LEAK);
});

async function expectRejected(post: (request: NextRequest) => Promise<Response>, body: unknown, label: string) {
  client += 1;
  const response = await post(
    new NextRequest("http://localhost/api/ai", {
      method: "POST",
      headers: { "x-forwarded-for": `invariant-${client}` },
      body: JSON.stringify(body),
    })
  );
  const text = await response.text();
  expect(response.status, label).toBe(400);
  expect(text, label).toContain("credential");
  expect(text + JSON.stringify(logged), label).not.toMatch(LEAK);
}

describe.each(analyzers)("$name analyzer", (analyzer) => {
  it("never has a credential it flags accepted by its explain route", async () => {
    let flagged = 0;
    for (const content of analyzer.samples) {
      const findings = credentialFindings(analyzer.analyze(content));
      if (findings.length === 0) continue;
      flagged += 1;
      const [finding] = findings;
      const severity = toCanonicalSeverity(finding.severity) ?? "";
      await expectRejected(analyzer.post, analyzer.body({ ...finding, severity }, content), content);
    }
    expect(flagged).toBeGreaterThan(analyzer.minimumFlagged);
    expect(fetchMock).toHaveBeenCalledTimes(0);
  }, 30_000); // well over a thousand requests

  it("is not enforced by rejecting everything", async () => {
    const references = { dockerfile: 'FROM alpine\nENV TOKEN="${TOKEN}"', terraform: "token = var.token", "github-actions": "env:\n  TOKEN: ${{ secrets.T }}" };
    const finding = { title: "Example finding", severity: "warning", description: "Something to review." };
    client += 1;
    await analyzer.post(
      new NextRequest("http://localhost/api/ai", {
        method: "POST",
        headers: { "x-forwarded-for": `invariant-${client}` },
        body: JSON.stringify(analyzer.body(finding, references[analyzer.format])),
      })
    );
    expect(fetchMock).toHaveBeenCalled();
  });
});

// The Kubernetes analyzer has no hardcoded-credential rule of its own, so the
// same promise is made for every finding it reports about such a manifest.
describe("kubernetes analyzer", () => {
  it.each(KEYS)("has no finding accepted for a manifest with a literal %s", async (key) => {
    const manifest = [
      "apiVersion: apps/v1", "kind: Deployment", "metadata:", "  name: api", "spec:", "  template:", "    spec:",
      "      containers:", "        - name: api", "          image: example/api:latest", "          env:",
      `            - name: ${key}`, '              value: "hunter2hunter2"',
    ].join("\n");
    const [resource] = analyzeYaml(manifest).resources;
    const findings = (resource.checks as Finding[]).filter((check) => toCanonicalSeverity(check.severity)).slice(0, 5);
    expect(findings.length).toBeGreaterThan(0);

    for (const finding of findings) {
      const body = {
        finding: { ...finding, severity: toCanonicalSeverity(finding.severity) },
        resourceKind: "Deployment",
        resourceName: "api",
        resourceNamespace: "default",
        resourceYaml: resource.rawYaml,
      };
      await expectRejected(explainKubernetes, body, `${key}: ${finding.title}`);
    }
    expect(fetchMock).toHaveBeenCalledTimes(0);
  });
});
