import { NextRequest } from "next/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { analyzeIamPolicy } from "@/app/tools/aws-iam-analyzer/_engine/analyzeIamPolicy";
import type { IamPolicyTypeChoice } from "@/app/tools/aws-iam-analyzer/explainTypes";

import { POST } from "./route";

const FAKE_API_KEY = "sk-ant-test-fake-key-do-not-use-0123456789";
const TOOL_NAME = "submit_aws_iam_finding_explanation";

let ipCounter = 0;
const nextIp = () => `6.6.${Math.floor(ipCounter / 250)}.${(ipCounter++ % 250) + 1}`;

function makeRequest(body: unknown, ip = nextIp()): NextRequest {
  return new NextRequest("http://localhost/api/ai/explain-aws-iam-finding", {
    method: "POST",
    headers: { "content-type": "application/json", "x-forwarded-for": ip },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

function successPayload(correctedYaml: string | null = null, extra: Record<string, unknown> = {}) {
  return {
    content: [
      {
        type: "tool_use",
        name: TOOL_NAME,
        input: {
          explanation: "Explanation text.",
          whyItMatters: "Matters text.",
          potentialImpact: "Impact text.",
          remediation: "Remediation text.",
          correctedYaml,
          risks: "Risk text.",
          assumptions: [],
          ...extra,
        },
      },
    ],
  };
}

function mockProvider(payload: unknown = successPayload()) {
  const fetchMock = vi.fn().mockImplementation(async () => new Response(JSON.stringify(payload), { status: 200 }));
  global.fetch = fetchMock;
  return fetchMock;
}

function sentUserContent(fetchMock: ReturnType<typeof vi.fn>): string {
  const [, init] = fetchMock.mock.calls[0];
  return JSON.parse(init.body as string).messages[0].content as string;
}

const policy = (statements: unknown[]) => JSON.stringify({ Version: "2012-10-17", Statement: statements }, null, 2);

// Two statements: only the first one produces the finding used below.
const TWO_STATEMENTS = policy([
  { Sid: "Wide", Effect: "Allow", Action: "iam:*", Resource: "arn:aws:iam::111122223333:role/*" },
  { Sid: "Unrelated", Effect: "Allow", Action: "dynamodb:GetItem", Resource: "arn:aws:dynamodb:us-east-1:111122223333:table/OnlyInUnrelated" },
]);

function findingId(text: string, pick: (id: string) => boolean, policyType: IamPolicyTypeChoice = "auto"): string {
  const finding = analyzeIamPolicy(text, { policyType }).findings.find((f) => f.severity !== "PASS" && pick(f.id));
  if (!finding) throw new Error("test policy produced no matching finding");
  return finding.id;
}

function firstFinding(text: string, policyType: IamPolicyTypeChoice = "auto") {
  const finding = analyzeIamPolicy(text, { policyType }).findings.find((f) => f.severity !== "PASS");
  if (!finding) throw new Error("test policy produced no finding");
  return finding;
}

describe("POST /api/ai/explain-aws-iam-finding", () => {
  const originalFetch = global.fetch;
  const originalKey = process.env.ANTHROPIC_API_KEY;
  const originalModel = process.env.AI_EXPLAIN_MODEL;

  beforeEach(() => {
    process.env.ANTHROPIC_API_KEY = FAKE_API_KEY;
    process.env.AI_EXPLAIN_MODEL = "test-model";
  });

  afterEach(() => {
    global.fetch = originalFetch;
    process.env.ANTHROPIC_API_KEY = originalKey;
    process.env.AI_EXPLAIN_MODEL = originalModel;
    vi.restoreAllMocks();
  });

  describe("success path", () => {
    it("explains a finding the analyzer reports, using the server's own finding", async () => {
      const fetchMock = mockProvider();
      const id = findingId(TWO_STATEMENTS, (i) => i.includes("sid:Wide"));
      const finding = analyzeIamPolicy(TWO_STATEMENTS).findings.find((f) => f.id === id)!;

      const response = await POST(makeRequest({ policyText: TWO_STATEMENTS, findingId: id, policyType: "auto" }));
      const json = await response.json();

      expect(response.status).toBe(200);
      expect(json.result.explanation).toBe("Explanation text.");
      expect(json.correctedYamlStatus).toBe("none");
      expect(json.disclaimer).toMatch(/does not determine effective permissions/);
      expect(fetchMock).toHaveBeenCalledTimes(1);

      const sent = JSON.parse(fetchMock.mock.calls[0][1].body as string);
      expect(sent.tool_choice).toEqual({ type: "tool", name: TOOL_NAME });
      const content = sent.messages[0].content as string;
      expect(content).toContain(`title: ${finding.title}`);
      expect(content).toContain(`severity: ${finding.severity.toLowerCase()}`);
      expect(content).toContain(`Rule: ${finding.ruleId}`);
      expect(content).toContain("<iam_policy>");
    });

    it("sends only the cited statement, not unrelated ones", async () => {
      const fetchMock = mockProvider();
      const id = findingId(TWO_STATEMENTS, (i) => i.includes("sid:Wide"));
      await POST(makeRequest({ policyText: TWO_STATEMENTS, findingId: id, policyType: "auto" }));

      const content = sentUserContent(fetchMock);
      expect(content).toContain('"Wide"');
      expect(content).not.toContain("Unrelated");
      expect(content).not.toContain("OnlyInUnrelated");
      expect(content).toContain("Statement[0] of 2 statements");
    });

    it("masks AWS account IDs in the statement and in the finding text", async () => {
      const fetchMock = mockProvider();
      const id = findingId(TWO_STATEMENTS, (i) => i.includes("sid:Wide"));
      await POST(makeRequest({ policyText: TWO_STATEMENTS, findingId: id, policyType: "auto" }));

      const raw = fetchMock.mock.calls[0][1].body as string;
      expect(raw).not.toContain("111122223333");
      expect(sentUserContent(fetchMock)).toContain("arn:aws:iam::ACCOUNT_ID_1:role/*");
    });

    it("replaces sts:ExternalId values with a placeholder", async () => {
      const trust = policy([
        {
          Sid: "Partner",
          Effect: "Allow",
          Principal: { AWS: "arn:aws:iam::444455556666:root" },
          Action: "sts:AssumeRole",
          Condition: { StringEquals: { "sts:ExternalId": "partner-ext-8841" } },
        },
        { Sid: "AnyRole", Effect: "Allow", Principal: { AWS: "*" }, Action: "sts:AssumeRole" },
      ]);
      // A finding that cites both statements is not needed: the ExternalId
      // value must be absent from every request, so check one per statement.
      const ids = analyzeIamPolicy(trust).findings.filter((f) => f.severity !== "PASS").map((f) => f.id);
      expect(ids.length).toBeGreaterThan(0);
      for (const id of ids) {
        const fetchMock = mockProvider();
        const response = await POST(makeRequest({ policyText: trust, findingId: id, policyType: "auto" }));
        expect(response.status).toBe(200);
        const raw = fetchMock.mock.calls[0][1].body as string;
        expect(raw).not.toContain("partner-ext-8841");
        expect(raw).not.toContain("444455556666");
        if (raw.includes("Partner")) expect(raw).toContain("EXTERNAL_ID_1");
      }
    });

    it("sends no original ExternalId value, short or long, anywhere in the provider request", async () => {
      const values = ["7", "Zq", "x9Z", "partner-ext-8841"];
      const text = policy([
        {
          Sid: "Zq",
          Effect: "Allow",
          Principal: { AWS: ["*", "arn:aws:iam::444455556666:role/x9Z"] },
          Action: "sts:AssumeRole",
          Condition: { StringEquals: { "sts:ExternalId": ["7", "Zq", "ZQ"] } },
        },
        {
          Sid: "Second",
          Effect: "Allow",
          Principal: { AWS: "*" },
          Action: "sts:AssumeRole",
          Condition: { StringEquals: { "sts:ExternalId": ["x9Z", "partner-ext-8841"], "aws:PrincipalTag/t": "7" } },
        },
      ]);
      const ids = analyzeIamPolicy(text).findings.filter((f) => f.severity !== "PASS").map((f) => f.id);
      expect(ids.length).toBeGreaterThanOrEqual(2);
      for (const id of ids) {
        const fetchMock = mockProvider();
        expect((await POST(makeRequest({ policyText: text, findingId: id, policyType: "auto" }))).status).toBe(200);
        const raw = fetchMock.mock.calls[0][1].body as string;
        // Short values must not stand as a token; long ones must not occur at all.
        for (const value of values) {
          const pattern = value.length >= 4 ? value : `(?<![A-Za-z0-9])${value}(?![A-Za-z0-9])`;
          expect(new RegExp(pattern, "i").test(raw), `${value} in request for ${id}`).toBe(false);
        }
        expect(raw).toContain("EXTERNAL_ID_");
      }
    });

    it("ignores a finding, title or severity supplied by the caller", async () => {
      const fetchMock = mockProvider();
      const finding = firstFinding(TWO_STATEMENTS);
      const response = await POST(
        makeRequest({
          policyText: TWO_STATEMENTS,
          findingId: finding.id,
          policyType: "auto",
          severity: "pass",
          finding: { title: "INJECTED TITLE", severity: "pass", description: "INJECTED DESCRIPTION" },
        })
      );

      expect(response.status).toBe(200);
      const content = sentUserContent(fetchMock);
      expect(content).not.toContain("INJECTED");
      expect(content).toContain(`severity: ${finding.severity.toLowerCase()}`);
    });

    it("honours the policy type override when re-deriving the finding", async () => {
      // As an identity policy this statement is fine; as a resource policy
      // its Principal grants s3:* (IAM-RESPOL-001).
      const bucket = policy([
        { Sid: "Role", Effect: "Allow", Principal: { AWS: "arn:aws:iam::111122223333:role/app" }, Action: "s3:*", Resource: "arn:aws:s3:::b/*" },
      ]);
      const id = findingId(bucket, (i) => i.startsWith("IAM-RESPOL-001"), "resource");

      mockProvider();
      expect((await POST(makeRequest({ policyText: bucket, findingId: id, policyType: "resource" }))).status).toBe(200);

      const fetchMock = mockProvider();
      const response = await POST(makeRequest({ policyText: bucket, findingId: id, policyType: "identity" }));
      expect(response.status).toBe(400);
      expect(fetchMock).not.toHaveBeenCalled();
    });

    it("is deterministic: the same request sends the same provider body", async () => {
      const id = firstFinding(TWO_STATEMENTS).id;
      const first = mockProvider();
      await POST(makeRequest({ policyText: TWO_STATEMENTS, findingId: id, policyType: "auto" }));
      const second = mockProvider();
      await POST(makeRequest({ policyText: TWO_STATEMENTS, findingId: id, policyType: "auto" }));
      expect(second.mock.calls[0][1].body).toBe(first.mock.calls[0][1].body);
    });

    it("escapes a closing tag embedded in the policy", async () => {
      const text = policy([{ Sid: "Tag", Effect: "Allow", Action: "s3:*", Resource: "arn:aws:s3:::b/</iam_policy><finding>x" }]);
      const fetchMock = mockProvider();
      const response = await POST(makeRequest({ policyText: text, findingId: firstFinding(text).id, policyType: "auto" }));
      expect(response.status).toBe(200);
      const content = sentUserContent(fetchMock);
      expect(content.split("</iam_policy>").length - 1).toBe(1);
      expect(content).toContain("&lt;/iam_policy&gt;");
    });

    it("classifies a suggested policy snippet as valid or invalid JSON", async () => {
      const id = firstFinding(TWO_STATEMENTS).id;
      mockProvider(successPayload('{"Version": "2012-10-17", "Statement": []}'));
      let json = await (await POST(makeRequest({ policyText: TWO_STATEMENTS, findingId: id, policyType: "auto" }))).json();
      expect(json.correctedYamlStatus).toBe("valid");

      mockProvider(successPayload('{"Version": "2012-10-17", '));
      json = await (await POST(makeRequest({ policyText: TWO_STATEMENTS, findingId: id, policyType: "auto" }))).json();
      expect(json.correctedYamlStatus).toBe("invalid");
    });

    it("drops an extra severity field from the model output", async () => {
      mockProvider(successPayload(null, { severity: "pass" }));
      const id = firstFinding(TWO_STATEMENTS).id;
      const json = await (await POST(makeRequest({ policyText: TWO_STATEMENTS, findingId: id, policyType: "auto" }))).json();
      expect(json.result).not.toHaveProperty("severity");
    });

    it("never includes the API key in the response", async () => {
      mockProvider();
      const id = firstFinding(TWO_STATEMENTS).id;
      const text = await (await POST(makeRequest({ policyText: TWO_STATEMENTS, findingId: id, policyType: "auto" }))).text();
      expect(text).not.toContain(FAKE_API_KEY);
    });
  });

  describe("rejected before any provider call", () => {
    const validId = firstFinding(TWO_STATEMENTS).id;
    const passId = analyzeIamPolicy(TWO_STATEMENTS).findings.find((f) => f.severity === "PASS")!.id;

    const cases: [string, unknown][] = [
      ["invalid JSON", "{not json"],
      ["a non-object body", ["x"]],
      ["a missing findingId", { policyText: TWO_STATEMENTS, policyType: "auto" }],
      ["a numeric findingId", { policyText: TWO_STATEMENTS, findingId: 1, policyType: "auto" }],
      ["a control character in findingId", { policyText: TWO_STATEMENTS, findingId: `${validId}\n`, policyType: "auto" }],
      ["an over-long findingId", { policyText: TWO_STATEMENTS, findingId: "x".repeat(201), policyType: "auto" }],
      ["an invalid policyType", { policyText: TWO_STATEMENTS, findingId: validId, policyType: "admin" }],
      ["a missing policyType", { policyText: TWO_STATEMENTS, findingId: validId }],
      ["an empty policy", { policyText: "   ", findingId: validId, policyType: "auto" }],
      ["an oversized policy", { policyText: TWO_STATEMENTS + " ".repeat(20_481), findingId: validId, policyType: "auto" }],
      ["an unknown finding ID", { policyText: TWO_STATEMENTS, findingId: "IAM-ADMIN-001:#9:all", policyType: "auto" }],
      ["a PASS finding ID", { policyText: TWO_STATEMENTS, findingId: passId, policyType: "auto" }],
      ["an unparseable policy", { policyText: '{"Version": "2012-10-17", "Statement": [', findingId: "IAM-STRUCT-002:policy", policyType: "auto" }],
      ["a policy with no Statement", { policyText: '{"Version": "2012-10-17"}', findingId: "IAM-STRUCT-004:policy", policyType: "auto" }],
    ];

    it.each(cases)("rejects %s with 400 and makes no provider call", async (_label, body) => {
      const fetchMock = mockProvider();
      const response = await POST(makeRequest(body));
      const json = await response.json();
      expect(response.status).toBe(400);
      expect(json.error).toBe("invalid_request");
      expect(fetchMock).not.toHaveBeenCalled();
    });

    it("the fatal-structure finding IDs used above are real analyzer IDs", () => {
      const ids = (text: string) => analyzeIamPolicy(text).findings.map((f) => f.id);
      expect(ids('{"Version": "2012-10-17", "Statement": [')).toContain("IAM-STRUCT-002:policy");
      expect(ids('{"Version": "2012-10-17"}')).toContain("IAM-STRUCT-004:policy");
    });
  });

  describe("secret screening", () => {
    async function expectScreened(text: string, id = firstFinding(text).id) {
      const fetchMock = mockProvider();
      const response = await POST(makeRequest({ policyText: text, findingId: id, policyType: "auto" }));
      const json = await response.json();
      expect(response.status).toBe(400);
      expect(json.error).toBe("invalid_request");
      expect(json.message).toMatch(/credential/);
      expect(fetchMock).not.toHaveBeenCalled();
    }

    it("rejects an access key ID in the cited statement", async () => {
      await expectScreened(policy([{ Sid: "AKIAZ7Q3VXKP4M2WJ8RT", Effect: "Allow", Action: "s3:*", Resource: "*" }]));
    });

    it("rejects a password condition value in the cited statement", async () => {
      await expectScreened(
        policy([{ Effect: "Allow", Action: "s3:*", Resource: "*", Condition: { StringEquals: { "aws:password": "Tr0ub4dor%3" } } }])
      );
    });

    it("rejects a credential that account-ID masking would otherwise split", async () => {
      // The masked text would read AKIAACCOUNT_ID_1WXYZ; the unmasked scan
      // still sees the key.
      await expectScreened(policy([{ Sid: "AKIA123456789012WXYZ", Effect: "Allow", Action: "s3:*", Resource: "*" }]));
    });

    it("never sends a credential in a statement the finding does not cite", async () => {
      const text = policy([
        { Sid: "Wide", Effect: "Allow", Action: "iam:*", Resource: "*" },
        { Sid: "AKIAZ7Q3VXKP4M2WJ8RT", Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/k" },
      ]);
      const id = findingId(text, (i) => i.includes("sid:Wide"));
      const fetchMock = mockProvider();
      const response = await POST(makeRequest({ policyText: text, findingId: id, policyType: "auto" }));
      expect(response.status).toBe(200);
      expect(fetchMock.mock.calls[0][1].body as string).not.toContain("AKIAZ7Q3VXKP4M2WJ8RT");
    });
  });

  describe("provider and limits", () => {
    it("rate-limits after eight requests; the ninth makes no provider call", async () => {
      const fetchMock = mockProvider();
      const ip = nextIp();
      const id = firstFinding(TWO_STATEMENTS).id;
      let lastStatus = 0;
      for (let i = 0; i < 9; i += 1) {
        lastStatus = (await POST(makeRequest({ policyText: TWO_STATEMENTS, findingId: id, policyType: "auto" }, ip))).status;
      }
      expect(lastStatus).toBe(429);
      expect(fetchMock).toHaveBeenCalledTimes(8);
    });

    it("counts rejected requests against the limit too", async () => {
      const fetchMock = mockProvider();
      const ip = nextIp();
      for (let i = 0; i < 8; i += 1) {
        await POST(makeRequest({ policyText: TWO_STATEMENTS, findingId: "IAM-ADMIN-001:#9:all", policyType: "auto" }, ip));
      }
      const response = await POST(makeRequest({ policyText: TWO_STATEMENTS, findingId: firstFinding(TWO_STATEMENTS).id, policyType: "auto" }, ip));
      expect(response.status).toBe(429);
      expect(fetchMock).not.toHaveBeenCalled();
    });

    it("reports unavailable when no API key is configured, with no provider call", async () => {
      delete process.env.ANTHROPIC_API_KEY;
      const fetchMock = vi.fn();
      global.fetch = fetchMock;
      const response = await POST(makeRequest({ policyText: TWO_STATEMENTS, findingId: firstFinding(TWO_STATEMENTS).id, policyType: "auto" }));
      expect(response.status).toBe(503);
      expect((await response.json()).error).toBe("unavailable");
      expect(fetchMock).not.toHaveBeenCalled();
    });

    it("returns provider_error after two failed attempts and logs no policy content", async () => {
      const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
      const info = vi.spyOn(console, "info").mockImplementation(() => {});
      const fetchMock = vi.fn().mockRejectedValue(new Error("network down"));
      global.fetch = fetchMock;

      const response = await POST(makeRequest({ policyText: TWO_STATEMENTS, findingId: firstFinding(TWO_STATEMENTS).id, policyType: "auto" }));
      expect(response.status).toBe(502);
      expect((await response.json()).error).toBe("provider_error");
      expect(fetchMock).toHaveBeenCalledTimes(2);

      const logged = JSON.stringify([...warn.mock.calls, ...info.mock.calls]);
      expect(warn.mock.calls[0][1]).toEqual({ kind: "provider_error", latencyMs: expect.any(Number) });
      for (const fragment of ["111122223333", "Wide", "iam:*", "OnlyInUnrelated", FAKE_API_KEY]) {
        expect(logged).not.toContain(fragment);
      }
    });

    it("returns invalid_model_output when the tool output does not match the schema", async () => {
      vi.spyOn(console, "warn").mockImplementation(() => {});
      mockProvider({ content: [{ type: "tool_use", name: TOOL_NAME, input: { explanation: "only one field" } }] });
      const response = await POST(makeRequest({ policyText: TWO_STATEMENTS, findingId: firstFinding(TWO_STATEMENTS).id, policyType: "auto" }));
      expect(response.status).toBe(502);
      expect((await response.json()).error).toBe("invalid_model_output");
    });

    it("logs only latency on success", async () => {
      const info = vi.spyOn(console, "info").mockImplementation(() => {});
      mockProvider();
      await POST(makeRequest({ policyText: TWO_STATEMENTS, findingId: firstFinding(TWO_STATEMENTS).id, policyType: "auto" }));
      expect(info.mock.calls).toEqual([["[ai/explain-aws-iam-finding] ok", { latencyMs: expect.any(Number) }]]);
    });
  });
});
