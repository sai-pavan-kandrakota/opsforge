"use client";

import { useMemo, useRef, useState } from "react";

import AiExplainPanel, { ExplainUiState } from "@/app/components/AiExplainPanel";
import { hashContentForKey } from "@/app/lib/ai/contentHashKey";
import { isValidExplainFindingResult } from "@/app/lib/ai/explainShared";

import {
  analyzeIamPolicy,
  ANALYSIS_SCOPE_NOTE,
  AnalysisResult,
  IamFinding,
  PolicyType,
} from "./_engine/analyzeIamPolicy";
import { EXAMPLE_POLICIES } from "./examples";
import { ExplainIamFindingRequest, IamPolicyTypeChoice, isExplainableFinding, LIMITS } from "./explainTypes";

type Analysis = { text: string; policyType: IamPolicyTypeChoice; result: AnalysisResult };

const TYPE_LABELS: Record<PolicyType, string> = {
  identity: "Identity-based policy",
  resource: "Resource-based policy",
  trust: "Role trust policy",
};

const TYPE_CHOICES: { value: IamPolicyTypeChoice; label: string }[] = [
  { value: "auto", label: "Auto-detect" },
  { value: "identity", label: TYPE_LABELS.identity },
  { value: "resource", label: TYPE_LABELS.resource },
  { value: "trust", label: TYPE_LABELS.trust },
];

function analyze(text: string, policyType: IamPolicyTypeChoice): Analysis {
  return { text, policyType, result: analyzeIamPolicy(text, { policyType }) };
}

const SEVERITY_STYLES: Record<IamFinding["severity"], string> = {
  PASS: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  WARNING: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  CRITICAL: "border-red-500/30 bg-red-500/10 text-red-300",
};

const CONFIDENCE_TITLES: Record<IamFinding["confidence"], string> = {
  high: "The rule matched an unambiguous pattern.",
  medium: "The rule matched, but context outside this document could change the outcome.",
  low: "A heuristic match: review it, but it may not be a real problem.",
};

const SENT_CONTENT =
  "the policy statement(s) it cites, with AWS account IDs and sts:ExternalId values replaced by placeholders,";

function FindingCard({ finding, analysis }: { finding: IamFinding; analysis: Analysis }) {
  const [explainState, setExplainState] = useState<ExplainUiState>({ status: "idle" });
  const explainable = isExplainableFinding(finding);

  async function explainFinding() {
    if (analysis.text.length > LIMITS.policyText) {
      setExplainState({
        status: "error",
        message: `AI explanations are available for policies up to ${LIMITS.policyText.toLocaleString("en-US")} characters.`,
      });
      return;
    }

    setExplainState({ status: "loading" });

    // Only the policy and the finding's ID are sent: the server re-runs the
    // analyzer and explains the finding it derives itself.
    const requestBody: ExplainIamFindingRequest = {
      policyText: analysis.text,
      findingId: finding.id,
      policyType: analysis.policyType,
    };

    try {
      const response = await fetch("/api/ai/explain-aws-iam-finding", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(requestBody),
      });

      const payload = await response.json();

      if (response.ok && payload && isValidExplainFindingResult(payload.result)) {
        const correctedYamlStatus =
          payload.correctedYamlStatus === "valid" || payload.correctedYamlStatus === "invalid"
            ? payload.correctedYamlStatus
            : "none";

        setExplainState({
          status: "done",
          result: payload.result,
          disclaimer: payload.disclaimer || "",
          correctedYamlStatus,
        });
        return;
      }

      if (response.status === 503) {
        setExplainState({ status: "unavailable" });
        return;
      }

      setExplainState({
        status: "error",
        message: typeof payload?.message === "string" ? payload.message : "The AI explanation request failed.",
      });
    } catch {
      setExplainState({ status: "error", message: "Could not reach the AI explanation service." });
    }
  }

  return (
    <div className="rounded-xl border border-zinc-800 bg-zinc-950/40 p-4">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0">
          <div className="text-base font-semibold text-white break-words">{finding.title}</div>
          <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-xs text-zinc-500">
            <span>{finding.ruleId}</span>
            {finding.evidence[0] ? (
              <span className="break-all">
                {finding.evidence[0].sid ? `Sid "${finding.evidence[0].sid}"` : finding.evidence[0].path}
                {finding.evidence[0].line !== null ? ` · line ${finding.evidence[0].line}` : ""}
              </span>
            ) : null}
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {finding.severity !== "PASS" ? (
            <span
              title={CONFIDENCE_TITLES[finding.confidence]}
              className="rounded-full border border-zinc-700 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-[0.15em] text-zinc-400"
            >
              {finding.confidence} confidence
            </span>
          ) : null}
          <span
            className={`inline-flex items-center rounded-full border px-2.5 py-1 text-[10px] font-bold uppercase tracking-[0.2em] ${SEVERITY_STYLES[finding.severity]}`}
          >
            {finding.severity}
          </span>
        </div>
      </div>

      <p className="mt-3 text-sm leading-6 text-zinc-400 break-words">{finding.description}</p>

      {finding.evidence.some((e) => e.excerpt) ? (
        <div className="mt-3">
          <div className="text-xs uppercase tracking-widest text-zinc-600">Evidence</div>
          <ul className="mt-2 space-y-2">
            {finding.evidence
              .filter((e) => e.excerpt)
              .map((e, i) => (
                <li key={`${e.path}-${i}`} className="rounded-lg border border-zinc-800 bg-zinc-900/60 p-2">
                  <div className="font-mono text-[11px] text-zinc-500 break-all">
                    {e.line !== null ? `Line ${e.line} · ` : ""}
                    {e.path}
                  </div>
                  <pre className="mt-1 whitespace-pre-wrap break-all font-mono text-xs text-zinc-300">{e.excerpt}</pre>
                </li>
              ))}
          </ul>
        </div>
      ) : null}

      {finding.severity !== "PASS" && finding.risk ? (
        <p className="mt-3 text-sm leading-6 text-zinc-400 break-words">
          <span className="font-semibold text-zinc-300">Risk:</span> {finding.risk}
        </p>
      ) : null}

      {finding.recommendation ? (
        <p className="mt-3 rounded-lg border border-zinc-700 bg-zinc-900/60 p-3 text-sm text-cyan-200 break-words">
          <span className="font-semibold text-cyan-300">Recommendation:</span> {finding.recommendation}
        </p>
      ) : null}

      {finding.references.length > 0 ? (
        <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 text-xs">
          {finding.references.map((ref) => (
            <a
              key={ref.url}
              href={ref.url}
              target="_blank"
              rel="noopener noreferrer"
              className="text-cyan-400 underline-offset-2 hover:underline"
            >
              {ref.label}
            </a>
          ))}
        </div>
      ) : null}

      {explainable ? (
        <AiExplainPanel
          state={explainState}
          snippetLabel="Suggested policy JSON"
          sentContent={SENT_CONTENT}
          onExplain={explainFinding}
          onRetry={explainFinding}
          onCollapse={() => setExplainState({ status: "idle" })}
        />
      ) : null}
    </div>
  );
}

export default function AwsIamAnalyzerPage() {
  const [input, setInput] = useState(EXAMPLE_POLICIES[0].text);
  const [policyType, setPolicyType] = useState<IamPolicyTypeChoice>("auto");
  const [exampleId, setExampleId] = useState(EXAMPLE_POLICIES[0].id);
  const [analysis, setAnalysis] = useState<Analysis | null>(() => analyze(EXAMPLE_POLICIES[0].text, "auto"));
  const gutterRef = useRef<HTMLPreElement>(null);

  const findings = useMemo(() => analysis?.result.findings ?? [], [analysis]);
  const summary = useMemo(
    () => ({
      PASS: findings.filter((item) => item.severity === "PASS").length,
      WARNING: findings.filter((item) => item.severity === "WARNING").length,
      CRITICAL: findings.filter((item) => item.severity === "CRITICAL").length,
    }),
    [findings],
  );

  const lineNumbers = useMemo(() => {
    const count = input.split("\n").length;
    return Array.from({ length: count }, (_, i) => i + 1).join("\n");
  }, [input]);

  const isStale = analysis !== null && (analysis.text !== input || analysis.policyType !== policyType);
  const analysisKey = analysis ? `${hashContentForKey(analysis.text)}-${analysis.policyType}` : "";

  const handleAnalyze = () => {
    setAnalysis(analyze(input, policyType));
  };

  const handleClear = () => {
    setInput("");
    setAnalysis(null);
  };

  const handleLoadExample = () => {
    const example = EXAMPLE_POLICIES.find((e) => e.id === exampleId) ?? EXAMPLE_POLICIES[0];
    setInput(example.text);
    setPolicyType("auto");
    setAnalysis(analyze(example.text, "auto"));
  };

  const groups: { severity: "CRITICAL" | "WARNING"; label: string }[] = [
    { severity: "CRITICAL", label: "Critical" },
    { severity: "WARNING", label: "Warnings" },
  ];
  const passFindings = findings.filter((f) => f.severity === "PASS");

  return (
    <div className="min-h-screen bg-zinc-950 text-white">
      <div className="mx-auto max-w-7xl px-4 py-10 sm:px-6 lg:px-8">
        <div className="mb-8 rounded-2xl border border-zinc-800 bg-zinc-900/80 p-6 shadow-xl shadow-zinc-950/40">
          <p className="text-xs font-semibold uppercase tracking-[0.25em] text-cyan-400">OpsForge</p>
        </div>

        <div className="grid gap-6 lg:grid-cols-[1.3fr_0.7fr]">
          <section className="rounded-2xl border border-zinc-800 bg-zinc-900/80 p-4 shadow-xl shadow-zinc-950/40">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-lg font-semibold text-white">IAM policy JSON</h2>
              <label className="flex items-center gap-2 text-sm text-zinc-400">
                Policy type
                <select
                  value={policyType}
                  onChange={(event) => setPolicyType(event.target.value as IamPolicyTypeChoice)}
                  className="rounded-lg border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-sm text-zinc-200 outline-none focus:border-cyan-500"
                >
                  {TYPE_CHOICES.map((choice) => (
                    <option key={choice.value} value={choice.value}>
                      {choice.label}
                    </option>
                  ))}
                </select>
              </label>
            </div>

            <div className="flex h-[460px] overflow-hidden rounded-xl border border-zinc-700 bg-zinc-950 transition focus-within:border-cyan-500 focus-within:ring-2 focus-within:ring-cyan-500/30">
              <pre
                ref={gutterRef}
                aria-hidden="true"
                className="m-0 select-none overflow-hidden border-r border-zinc-800 bg-zinc-900/60 px-3 pt-3 pb-10 text-right font-mono text-sm leading-6 text-zinc-600"
              >
                {lineNumbers}
              </pre>
              <textarea
                value={input}
                onChange={(event) => setInput(event.target.value)}
                onScroll={(event) => {
                  if (gutterRef.current) gutterRef.current.scrollTop = event.currentTarget.scrollTop;
                }}
                spellCheck={false}
                wrap="off"
                aria-label="AWS IAM policy JSON input"
                className="flex-1 resize-none overflow-auto whitespace-pre bg-transparent px-4 py-3 font-mono text-sm leading-6 text-zinc-200 outline-none"
                placeholder="Paste an AWS IAM policy JSON document here..."
              />
            </div>

            <div className="mt-4 flex flex-wrap items-center gap-3">
              <select
                value={exampleId}
                onChange={(event) => setExampleId(event.target.value)}
                aria-label="Example policy"
                className="rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-2.5 text-sm text-zinc-300 outline-none focus:border-cyan-500"
              >
                {EXAMPLE_POLICIES.map((example) => (
                  <option key={example.id} value={example.id}>
                    {example.label}
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={handleLoadExample}
                className="rounded-lg border border-zinc-700 bg-zinc-800 px-4 py-2.5 text-sm font-medium text-zinc-300 transition hover:border-cyan-500 hover:text-cyan-300"
              >
                Load example
              </button>
              <button
                type="button"
                onClick={handleAnalyze}
                className="rounded-lg bg-cyan-500 px-4 py-2.5 text-sm font-semibold text-zinc-950 transition hover:bg-cyan-400"
              >
                Analyze Policy
              </button>
              <button
                type="button"
                onClick={handleClear}
                className="rounded-lg border border-zinc-700 bg-zinc-800 px-4 py-2.5 text-sm font-medium text-zinc-300 transition hover:border-zinc-500 hover:text-white"
              >
                Clear
              </button>
            </div>
          </section>

          <aside className="space-y-4">
            <div className="rounded-2xl border border-zinc-800 bg-zinc-900/80 p-5 shadow-xl shadow-zinc-950/40">
              <h2 className="mb-4 text-sm font-semibold uppercase tracking-[0.2em] text-zinc-500">Summary</h2>
              <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-1 xl:grid-cols-3">
                {[
                  { label: "PASSED", value: summary.PASS, badge: "text-emerald-400", border: "border-emerald-500/30", bg: "bg-emerald-500/10" },
                  { label: "WARNINGS", value: summary.WARNING, badge: "text-amber-400", border: "border-amber-500/30", bg: "bg-amber-500/10" },
                  { label: "CRITICAL", value: summary.CRITICAL, badge: "text-red-400", border: "border-red-500/30", bg: "bg-red-500/10" },
                ].map((item) => (
                  <div key={item.label} className={`rounded-xl border p-4 ${item.border} ${item.bg}`}>
                    <div className={`text-xs font-semibold uppercase tracking-[0.2em] ${item.badge}`}>
                      {item.label}
                    </div>
                    <div className="mt-2 text-3xl font-bold text-white">{item.value}</div>
                  </div>
                ))}
              </div>
              {analysis?.result.policyType ? (
                <p className="mt-4 text-sm text-zinc-400">
                  Analyzed as{" "}
                  <span className="font-semibold text-zinc-200">{TYPE_LABELS[analysis.result.policyType]}</span>
                  {analysis.policyType === "auto"
                    ? " (auto-detected)"
                    : analysis.result.detectedPolicyType && analysis.result.detectedPolicyType !== analysis.result.policyType
                      ? ` (selected; the document looks like ${analysis.result.detectedPolicyType === "identity" ? "an" : "a"} ${TYPE_LABELS[analysis.result.detectedPolicyType].toLowerCase()})`
                      : " (selected)"}
                  {" · "}
                  {analysis.result.statementCount} statement{analysis.result.statementCount === 1 ? "" : "s"}
                </p>
              ) : null}
            </div>

            <div className="rounded-2xl border border-zinc-800 bg-zinc-900/80 p-5 shadow-xl shadow-zinc-950/40">
              <h2 className="mb-3 text-sm font-semibold uppercase tracking-[0.2em] text-zinc-500">Quick checks</h2>
              <ul className="space-y-2 text-sm text-zinc-400">
                <li>• Avoid wildcard Action and Resource values unless explicitly required.</li>
                <li>• Prefer scoped IAM actions and exact ARNs.</li>
                <li>• Limit iam:PassRole with iam:PassedToService and exact role ARNs.</li>
                <li>• Restrict who can assume a role with conditions such as sts:ExternalId or aws:PrincipalOrgID.</li>
              </ul>
            </div>
          </aside>
        </div>

        <div className="mt-6 rounded-xl border border-cyan-500/20 bg-cyan-500/5 p-4 text-sm leading-6 text-cyan-100">
          {ANALYSIS_SCOPE_NOTE}
        </div>

        <section className="mt-8 rounded-2xl border border-zinc-800 bg-zinc-900/80 p-5 shadow-xl shadow-zinc-950/40">
          <div className="mb-5 flex items-center justify-between gap-3">
            <h2 className="text-xl font-semibold text-white">Detailed findings</h2>
          </div>

          {isStale ? (
            <div
              role="status"
              className="mb-4 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-sm text-amber-200"
            >
              The policy or policy type changed after this analysis. These findings describe the previous version; click
              Analyze Policy to update them.
            </div>
          ) : null}

          {analysis === null ? (
            <div className="rounded-xl border border-dashed border-zinc-700 bg-zinc-950/40 p-6 text-sm text-zinc-500">
              Run the analyzer to review the policy findings.
            </div>
          ) : (
            <div className="space-y-6">
              {groups.map((group) => {
                const items = findings.filter((f) => f.severity === group.severity);
                if (items.length === 0) return null;
                return (
                  <div key={group.severity}>
                    <h3 className="mb-3 text-sm font-semibold uppercase tracking-[0.2em] text-zinc-500">
                      {group.label} ({items.length})
                    </h3>
                    <div className="grid gap-4">
                      {items.map((finding) => (
                        <FindingCard key={`${analysisKey}-${finding.id}`} finding={finding} analysis={analysis} />
                      ))}
                    </div>
                  </div>
                );
              })}

              {summary.WARNING + summary.CRITICAL === 0 ? (
                <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-4 text-sm text-emerald-200">
                  No warnings or critical findings. This does not mean the policy is safe; see the note above on what this
                  analyzer does not check.
                </div>
              ) : null}

              {passFindings.length > 0 ? (
                <details className="rounded-xl border border-zinc-800 bg-zinc-950/40 p-4">
                  <summary className="cursor-pointer text-sm font-semibold uppercase tracking-[0.2em] text-zinc-500">
                    Checks with no issue found ({passFindings.length})
                  </summary>
                  <div className="mt-4 grid gap-3">
                    {passFindings.map((finding) => (
                      <FindingCard key={`${analysisKey}-${finding.id}`} finding={finding} analysis={analysis} />
                    ))}
                  </div>
                </details>
              ) : null}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
