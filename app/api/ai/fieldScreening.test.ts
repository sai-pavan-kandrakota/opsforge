// Every field a caller controls is screened on its own: a credential in any one
// of them stops the request, and nothing of it is logged or returned.
import { describe, expect, it } from "vitest";

import {
  CREDENTIALS,
  expectNoTrace,
  expectRefused,
  Format,
  FORMATS,
  post,
  ROUTES,
  mockProvider,
  withContent,
} from "./routeHarness.testdata";

mockProvider();

type Body = Record<string, unknown> & { finding: Record<string, unknown> };
const bodyOf = (format: Format) => ROUTES[format].body as unknown as Body;

const FINDING_FIELDS = ["title", "description", "recommendation"];
const FIELDS = FORMATS.flatMap((format) => [
  ...FINDING_FIELDS.map((field) => [format, `finding.${field}`] as const),
  ...Object.keys(bodyOf(format)).filter((field) => field !== "finding").map((field) => [format, field] as const),
]);

function withField(format: Format, field: string, value: string): Body {
  const body = bodyOf(format);
  const name = field.replace("finding.", "");
  return name === field ? { ...body, [field]: value } : { ...body, finding: { ...body.finding, [name]: value } };
}

const TOKEN = `ghp_${"a1B2".repeat(8)}`;
const SHAPES = [(value: string) => `password=${value}`, (value: string) => `password: "${value}"`];

describe("fields of every route", () => {
  it("are all covered here", () => {
    // Three of the finding, the content, and the Kubernetes resource's three.
    expect(FIELDS.length).toBe(4 * (FINDING_FIELDS.length + 1) + 3);
  });

  it.each(FIELDS)("%s: refuses a credential in %s", async (format, field) => {
    await expectRefused(format, withField(format, field, TOKEN), TOKEN);
    for (const credential of CREDENTIALS) {
      for (const shape of SHAPES) await expectRefused(format, withField(format, field, shape(credential)), credential);
    }
  });

  // Proves that the field is sent at all, and that the mock would be called.
  it.each(FIELDS)("%s: sends %s without one", async (format, field) => {
    const { status, prompts } = await post(format, withField(format, field, "marker-value"));
    expect(prompts.length).toBeGreaterThan(0);
    expect(prompts[0]).toContain("marker-value");
    expect(status).toBe(502); // the mocked provider fails
  });

  it.each(FORMATS)("%s: sends neither unknown fields nor an unknown severity", async (format) => {
    const body = bodyOf(format);
    const extra = { ...body, note: "marker-extra", finding: { ...body.finding, note: "marker-extra" } };
    const { prompts } = await post(format, extra);
    expect(prompts.join()).not.toContain("marker-extra");

    const severity = await post(format, withField(format, "finding.severity", `password=${CREDENTIALS[0]}`));
    expect([severity.status, severity.prompts.length]).toEqual([400, 0]);
    expectNoTrace(severity.text + severity.logs, CREDENTIALS[0], "severity");
  });
});

describe("output while handling a request", () => {
  const CONTENT: Record<Format, string> = {
    kubernetes: "kind: Pod\nmetadata:\n  name: marker-content",
    dockerfile: "FROM marker-content",
    terraform: 'name = "marker-content"',
    "github-actions": "on: push\nname: marker-content",
  };
  const MALFORMED: Record<Format, string> = {
    kubernetes: "a: [marker-content",
    dockerfile: 'RUN echo "marker-content',
    terraform: "/* marker-content",
    "github-actions": "a: [marker-content",
  };
  const FAILURES: [string, () => Promise<Response>][] = [
    ["an error status", async () => new Response("marker-content", { status: 500 })],
    ["an unusable answer", async () => new Response("marker-content")],
    ["an unexpected structure", async () => Response.json({ content: [{ type: "text", text: "marker-content" }] })],
    [
      "a network error",
      async () => {
        throw new Error("marker-content", { cause: "marker-content" });
      },
    ],
  ];

  it.each(FORMATS.flatMap((format) => FAILURES.map(([name, failure]) => [format, name, failure] as const)))(
    "%s: holds nothing of the request after %s",
    async (format, _name, failure) => {
      const { status, text, prompts, logs } = await post(format, withContent(format, CONTENT[format]), failure);
      expect(prompts[0]).toContain("marker-content");
      expect(status).toBe(502);
      expect(logs).toContain("failed"); // the capture works
      expect(text + logs).not.toMatch(/marker-content|Something to review/);
    }
  );

  it.each(FORMATS)("%s: is captured from stderr and stdout too", async (format) => {
    const { logs } = await post(format, bodyOf(format), async () => {
      process.stderr.write("to-stderr");
      process.stdout.write("to-stdout");
      return new Response("{}", { status: 500 });
    });
    expect(logs).toMatch(/to-stderr[\s\S]*to-stdout/);
  });

  it.each(FORMATS)("%s: holds nothing of content that could not be checked", async (format) => {
    const { status, text, prompts, logs } = await post(format, withContent(format, MALFORMED[format]));
    expect([status, prompts.length]).toEqual([400, 0]);
    expect(text).toContain("could not be fully checked");
    expect(text + logs).not.toContain("marker-content");
  });
});
