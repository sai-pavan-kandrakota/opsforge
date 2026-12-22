// Sends requests through the real AI explain routes with a mocked provider that
// is configured and reachable, so that "not called" means "refused". Everything
// written to the console, stdout, and stderr is captured.
import { NextRequest } from "next/server";
import { afterEach, beforeEach, expect, vi } from "vitest";

import { POST as explainDockerfile } from "./explain-dockerfile-finding/route";
import { POST as explainWorkflow } from "./explain-github-actions-finding/route";
import { POST as explainKubernetes } from "./explain-kubernetes-finding/route";
import { POST as explainTerraform } from "./explain-terraform-finding/route";

const finding = {
  title: "Example finding",
  severity: "warning",
  description: "Something to review.",
  recommendation: "Review it.",
};

export const ROUTES = {
  kubernetes: {
    post: explainKubernetes,
    content: "resourceYaml",
    body: { finding, resourceKind: "Pod", resourceName: "api", resourceNamespace: "default", resourceYaml: "kind: Pod" },
  },
  dockerfile: { post: explainDockerfile, content: "dockerfileText", body: { finding, dockerfileText: "FROM alpine" } },
  terraform: { post: explainTerraform, content: "terraformText", body: { finding, terraformText: 'region = "us-east-1"' } },
  "github-actions": { post: explainWorkflow, content: "workflowYaml", body: { finding, workflowYaml: "on: push" } },
};
export type Format = keyof typeof ROUTES;
export const FORMATS = Object.keys(ROUTES) as Format[];

// Random, common, with a shell metacharacter, and with separators.
export const CREDENTIALS = ["xK9mPq2vLw8zRt", "Winter2026!", "Tr0ub4dor%3", "s3cr3t-Pa55"];

const fetchMock = vi.fn();
const logged: string[] = [];
let client = 0;

const readable = (value: unknown) => {
  if (value instanceof Error) return `${value.stack} ${String(value.cause)}`;
  return typeof value === "string" ? value : JSON.stringify(value);
};

export function mockProvider() {
  const originalFetch = global.fetch;
  beforeEach(() => {
    vi.stubEnv("ANTHROPIC_API_KEY", "fake-key-for-tests");
    vi.stubEnv("AI_EXPLAIN_MODEL", "test-model");
    for (const method of ["log", "info", "warn", "error", "debug"] as const) {
      vi.spyOn(console, method).mockImplementation((...args) => void logged.push(...args.map(readable)));
    }
    for (const stream of [process.stdout, process.stderr]) {
      vi.spyOn(stream, "write").mockImplementation((chunk) => Boolean(logged.push(String(chunk))));
    }
    global.fetch = fetchMock;
  });
  afterEach(() => {
    global.fetch = originalFetch;
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });
}

export async function post(
  format: Format,
  body: unknown,
  provider: () => Promise<Response> = async () => new Response("{}", { status: 500 })
) {
  client += 1;
  logged.length = 0;
  fetchMock.mockReset().mockImplementation(provider);
  const response = await ROUTES[format].post(
    new NextRequest("http://localhost/api/ai", {
      method: "POST",
      headers: { "x-forwarded-for": `harness-${format}-${client}` },
      body: JSON.stringify(body),
    })
  );
  return {
    status: response.status,
    text: await response.text(),
    prompts: fetchMock.mock.calls.map(([, init]) => JSON.parse(init.body).messages[0].content as string),
    logs: logged.join("\n"),
  };
}

export const withContent = (format: Format, content: string) => ({
  ...ROUTES[format].body,
  [ROUTES[format].content]: content,
});

// Neither the credential nor either end of it, as it is or the way JSON has it.
export function expectNoTrace(output: string, credential: string, label: string) {
  const forms = [credential, JSON.stringify(credential).slice(1, -1), credential.slice(0, 7), credential.slice(-7)];
  expect(forms.filter((form) => output.includes(form)), `${label}: leaks`).toEqual([]);
}

export async function expectRefused(format: Format, body: unknown, credential: string) {
  const request = JSON.stringify(body);
  // Otherwise the checks below could not fail.
  expect(request).toContain(JSON.stringify(credential).slice(1, -1));

  const { status, text, prompts, logs } = await post(format, body);
  expect(prompts.length, `provider calls for ${format}: ${request}`).toBe(0);
  expect(status, request).toBe(400);
  expect(text, request).toContain("credential-shaped");
  expectNoTrace(text + logs, credential, request);
}

export async function expectAccepted(format: Format, content: string) {
  const { prompts } = await post(format, withContent(format, content));
  expect(prompts.length, `provider calls for ${format}: ${content}`).toBeGreaterThan(0);
  // Sent as it is, apart from escaped angle brackets.
  expect(prompts[0]).toContain(content.replace(/</g, "&lt;").replace(/>/g, "&gt;"));
}
