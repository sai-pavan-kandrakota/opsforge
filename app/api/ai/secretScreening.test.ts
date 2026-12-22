// Route-level proof, for all four AI explain routes, that rejected content
// never reaches the provider. `fetch` is always mocked; no test here can make
// a real provider call.
import { NextRequest } from "next/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { toCanonicalSeverity } from "@/app/lib/ai/explainShared";
import { TOKEN_SAMPLES } from "@/app/lib/ai/tokenSamples.testdata";
import { analyzeDockerfile } from "@/app/tools/dockerfile-analyzer/ClientComponent";
import {
  analyzeGitHubActionsWorkflow,
  exampleWorkflow,
} from "@/app/tools/github-actions-analyzer/ClientComponent";
import { analyzeYaml } from "@/app/tools/kubernetes-analyzer/ClientComponent";
import { analyzeTerraform, exampleTerraform } from "@/app/tools/terraform-analyzer/ClientComponent";

import { POST as explainDockerfile } from "./explain-dockerfile-finding/route";
import { POST as explainWorkflow } from "./explain-github-actions-finding/route";
import { POST as explainKubernetes } from "./explain-kubernetes-finding/route";
import { POST as explainTerraform } from "./explain-terraform-finding/route";

type Finding = { title: string; severity: string; description: string; recommendation?: string };

const baseFinding: Finding = {
  title: "Example finding",
  severity: "warning",
  description: "Something to review.",
  recommendation: "Review it.",
};

const dockerfile = [
  "FROM debian:12",
  "ARG NPM_TOKEN",
  "RUN apt-get update && apt-get install -y curl && rm -rf /var/lib/apt/lists/*",
  "COPY dist/* /app/",
  'CMD ["node", "server.js"]',
].join("\n");

const manifest = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: api
          image: example/api:latest
          env:
            - name: AWS_SECRET_ACCESS_KEY
              valueFrom:
                secretKeyRef:
                  name: aws
                  key: secret
`;
const deployment = analyzeYaml(manifest).resources[0];

const routes = [
  {
    name: "kubernetes",
    tool: "kubernetes",
    post: explainKubernetes,
    body: (finding: Finding, content: string) => ({
      finding,
      resourceKind: "Deployment",
      resourceName: "api",
      resourceNamespace: "default",
      resourceYaml: content,
    }),
    safeContent: deployment.rawYaml,
    findings: deployment.checks as Finding[],
    malformed: "kind: Pod\nspec: [unclosed",
    secrets: [
      "kind: Pod\nenv:\n  - name: DB_PASSWORD\n    value: hunter2",
      "kind: Secret\nstringData:\n  config: hunter2",
      "kind: Secret\ndata:\n  config: aHVudGVyMg==",
      'kind: Pod\nargs: ["--password", "hunter2"]',
      "kind: Pod\nenv:\n  - name: DB_PASSWORD_PROD\n    value: hunter2",
      "kind: X\npasswords:\n  admin: hunter2",
      "kind: Pod\nenv:\n  - name: STRIPE_KEY\n    value: `hunter2`",
    ],
  },
  {
    name: "dockerfile",
    tool: "dockerfile",
    post: explainDockerfile,
    body: (finding: Finding, content: string) => ({ finding, dockerfileText: content }),
    safeContent: dockerfile,
    findings: analyzeDockerfile(dockerfile) as Finding[],
    malformed: 'FROM alpine\nRUN echo "unterminated',
    secrets: [
      "FROM alpine\nENV DB_PASSWORD=hunter2",
      "FROM alpine\nENV DB_PASSWORD hunter2",
      "FROM alpine\nARG API_TOKEN=hunter2",
      "FROM alpine\nRUN ./migrate --password hunter2",
      "FROM alpine\nENV API_KEY_STAGING=hunter2",
      "FROM alpine\nENV PASSWORD=$(hunter2)",
      `FROM alpine\nENV PASSWORDS='{"admin":"hunter2"}'`,
    ],
  },
  {
    name: "terraform",
    tool: "terraform",
    post: explainTerraform,
    body: (finding: Finding, content: string) => ({ finding, terraformText: content }),
    safeContent: exampleTerraform,
    findings: analyzeTerraform(exampleTerraform) as Finding[],
    malformed: "/* never closed",
    secrets: [
      'tags = {\n  "password" = "hunter2"\n}',
      "user_data = <<EOF\nexport DB_PASSWORD=hunter2\nEOF",
      'variable "db_password" {\n  default = "hunter2"\n}',
      'url = "postgres://app:hunter2@db/x"',
      'SECRET_KEY_BASE = "hunter2"',
      'x = { password : "hunter2" }',
      'passwords = { admin = "hunter2" }',
    ],
  },
  {
    name: "github-actions",
    tool: "github_actions",
    post: explainWorkflow,
    body: (finding: Finding, content: string) => ({ finding, workflowYaml: content }),
    safeContent: exampleWorkflow,
    findings: analyzeGitHubActionsWorkflow(exampleWorkflow) as Finding[],
    malformed: "jobs: [unclosed",
    secrets: [
      "run: deploy --password hunter2",
      "run: export DB_PASSWORD=hunter2",
      "env:\n  DB_PASSWORD: ${{ secrets.X || 'hunter2' }}",
      "env:\n  DB_PASSWORD: hunter2",
      "env:\n  GITHUB_PAT: hunter2",
      "env:\n  TOKEN_V2: $(hunter2)",
      "tokens:\n  ci: hunter2",
    ],
  },
];

describe.each(routes)("secret screening: $name route", (route) => {
  const originalFetch = global.fetch;
  const fetchMock = vi.fn();
  const logged: unknown[][] = [];
  let client = 0;

  beforeEach(() => {
    vi.stubEnv("ANTHROPIC_API_KEY", "fake-key-for-tests");
    vi.stubEnv("AI_EXPLAIN_MODEL", "test-model");
    logged.length = 0;
    for (const method of ["log", "info", "warn", "error"] as const) {
      vi.spyOn(console, method).mockImplementation((...args) => void logged.push(args));
    }
    fetchMock.mockReset().mockImplementation(async () =>
      Response.json({
        content: [
          {
            type: "tool_use",
            name: `submit_${route.tool}_finding_explanation`,
            input: {
              explanation: "e",
              whyItMatters: "w",
              potentialImpact: "p",
              remediation: "r",
              correctedYaml: null,
              risks: "r",
              assumptions: [],
            },
          },
        ],
      })
    );
    global.fetch = fetchMock;
  });

  afterEach(() => {
    global.fetch = originalFetch;
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  function post(finding: Finding, content: string) {
    client += 1;
    return route.post(
      new NextRequest("http://localhost/api/ai", {
        method: "POST",
        headers: { "x-forwarded-for": `screening-${route.name}-${client}` },
        body: JSON.stringify(route.body(finding, content)),
      })
    );
  }

  it.each(route.secrets)("rejects %j without calling the provider or echoing it", async (content) => {
    const response = await post(baseFinding, content);
    const text = await response.text();

    expect(response.status).toBe(400);
    expect(text).toContain("credential-shaped");
    expect(fetchMock).toHaveBeenCalledTimes(0);
    expect(text + JSON.stringify(logged)).not.toMatch(/hunter2|aHVudGVyMg/);
  });

  it.each(TOKEN_SAMPLES)("rejects a %s without calling the provider or echoing it", async (_provider, token) => {
    for (const [finding, content] of [
      [baseFinding, `${route.safeContent}\n# ${token}`],
      [{ ...baseFinding, title: token }, route.safeContent],
    ] as const) {
      const response = await post(finding, content);
      const text = await response.text();

      expect(response.status).toBe(400);
      expect(fetchMock).toHaveBeenCalledTimes(0);
      expect(text + JSON.stringify(logged)).not.toContain(token.slice(-20));
    }
  });

  it("rejects a credential in the finding text without calling the provider", async () => {
    const response = await post(
      { ...baseFinding, description: "password: hunter2" },
      route.safeContent
    );

    expect(response.status).toBe(400);
    expect(fetchMock).toHaveBeenCalledTimes(0);
    expect((await response.text()) + JSON.stringify(logged)).not.toContain("hunter2");
  });

  it("fails closed on malformed content without calling the provider", async () => {
    const response = await post(baseFinding, route.malformed);
    const json = await response.json();

    expect(response.status).toBe(400);
    expect(json.message).toContain("could not be fully checked");
    expect(fetchMock).toHaveBeenCalledTimes(0);
  });

  it.each(["not json", "null", "[]", "{}", '{"finding":{}}'])("rejects the body %s", async (body) => {
    const response = await route.post(
      new NextRequest("http://localhost/api/ai", {
        method: "POST",
        headers: { "x-forwarded-for": `malformed-${route.name}` },
        body,
      })
    );
    expect(response.status).toBe(400);
    expect(fetchMock).toHaveBeenCalledTimes(0);
  });

  it("accepts every real analyzer finding for credential-free content", async () => {
    expect(route.findings.length).toBeGreaterThan(0);

    for (const finding of route.findings) {
      const severity = toCanonicalSeverity(finding.severity);
      const response = await post({ ...finding, severity: severity ?? "" }, route.safeContent);
      expect(response.status, finding.title).toBe(200);
    }
    expect(fetchMock).toHaveBeenCalledTimes(route.findings.length);
  });
});

it("rejects a credential in a Kubernetes resource name without calling the provider", async () => {
  // Configured, so that the provider would be called if the request got through.
  vi.stubEnv("ANTHROPIC_API_KEY", "fake-key-for-tests");
  vi.stubEnv("AI_EXPLAIN_MODEL", "test-model");
  const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
  const fetchMock = vi.spyOn(global, "fetch").mockImplementation(async () => new Response("{}", { status: 500 }));
  const post = (resourceName: string) =>
    explainKubernetes(
      new NextRequest("http://localhost/api/ai", {
        method: "POST",
        headers: { "x-forwarded-for": "screening-resource-name" },
        body: JSON.stringify({ ...routes[0].body(baseFinding, "kind: Pod"), resourceName }),
      })
    );

  const response = await post(`ghp_${"a1B2".repeat(8)}`);
  expect(response.status).toBe(400);
  expect(fetchMock).not.toHaveBeenCalled();

  await post("api");
  expect(fetchMock).toHaveBeenCalled();

  fetchMock.mockRestore();
  warn.mockRestore();
  vi.unstubAllEnvs();
});
