// The credential scan is the expensive step of every AI explain route, so the
// rate limit has to come first and has to count requests the scan rejects.
// `fetch` is always mocked; no test here can make a real provider call.
import { NextRequest } from "next/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { scanRequestForSecrets } from "@/app/lib/ai/redact";

import { POST as explainDockerfile } from "./explain-dockerfile-finding/route";
import { POST as explainWorkflow } from "./explain-github-actions-finding/route";
import { POST as explainKubernetes } from "./explain-kubernetes-finding/route";
import { POST as explainTerraform } from "./explain-terraform-finding/route";

vi.mock("@/app/lib/ai/redact", async (importOriginal) => {
  const original = await importOriginal<typeof import("@/app/lib/ai/redact")>();
  return { ...original, scanRequestForSecrets: vi.fn(original.scanRequestForSecrets) };
});

const finding = { title: "t", severity: "warning", description: "d" };
const routes = [
  {
    name: "kubernetes",
    post: explainKubernetes,
    body: (content: string) => ({
      finding,
      resourceKind: "Pod",
      resourceName: "api",
      resourceNamespace: "default",
      resourceYaml: content,
    }),
    safe: "kind: Pod",
    blocked: "password: hunter2",
  },
  {
    name: "dockerfile",
    post: explainDockerfile,
    body: (content: string) => ({ finding, dockerfileText: content }),
    safe: "FROM alpine",
    blocked: "ENV PASSWORD=hunter2",
  },
  {
    name: "terraform",
    post: explainTerraform,
    body: (content: string) => ({ finding, terraformText: content }),
    safe: 'region = "us-east-1"',
    blocked: 'password = "hunter2"',
  },
  {
    name: "github-actions",
    post: explainWorkflow,
    body: (content: string) => ({ finding, workflowYaml: content }),
    safe: "name: CI",
    blocked: "password: hunter2",
  },
];
const LIMIT = 8;

describe.each(routes)("rate limit before screening: $name route", (route) => {
  const scan = vi.mocked(scanRequestForSecrets);
  const fetchMock = vi.fn();
  const originalFetch = global.fetch;

  beforeEach(() => {
    vi.stubEnv("ANTHROPIC_API_KEY", "fake-key-for-tests");
    vi.stubEnv("AI_EXPLAIN_MODEL", "test-model");
    vi.spyOn(console, "warn").mockImplementation(() => {});
    scan.mockClear();
    fetchMock.mockReset().mockResolvedValue(new Response("{}", { status: 500 }));
    global.fetch = fetchMock;
  });

  afterEach(() => {
    global.fetch = originalFetch;
    vi.unstubAllEnvs();
  });

  const post = (client: string, content: string) =>
    route.post(
      new NextRequest("http://localhost/api/ai", {
        method: "POST",
        headers: { "x-forwarded-for": `order-${route.name}-${client}` },
        body: JSON.stringify(route.body(content)),
      })
    );

  it("counts rejected content, and stops scanning once the limit is reached", async () => {
    for (let i = 0; i < LIMIT; i += 1) expect((await post("a", route.blocked)).status).toBe(400);
    expect(scan).toHaveBeenCalledTimes(LIMIT);

    expect((await post("a", route.blocked)).status).toBe(429);
    expect((await post("a", route.safe)).status).toBe(429);
    expect(scan).toHaveBeenCalledTimes(LIMIT);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("still screens and serves other clients, and lets a corrected input through", async () => {
    expect((await post("b", route.blocked)).status).toBe(400);
    expect(fetchMock).not.toHaveBeenCalled();

    await post("b", route.safe);
    expect(fetchMock).toHaveBeenCalled();
  });

  it("does not count requests that are invalid before any scan", async () => {
    for (let i = 0; i < LIMIT + 1; i += 1) expect((await post("c", "")).status).toBe(400);
    expect(scan).not.toHaveBeenCalled();
    expect((await post("c", route.blocked)).status).toBe(400);
    expect(scan).toHaveBeenCalledTimes(1);
  });
});
