import { CorrectedSnippetStatus, ExplainFindingResult } from "@/app/lib/ai/explainShared";

// Shared "Explain with AI" UI, reused by every analyzer that adds this
// feature. It only renders; it never builds a request, calls fetch, or
// knows which analyzer it belongs to - that stays with each analyzer's
// own ClientComponent (see Kubernetes/Dockerfile's explainCheck/
// explainFinding). Keeping this component free of analyzer-specific
// conditionals is the point: whatever varies between analyzers (the
// endpoint, the request payload shape, the snippet label) is passed in
// as a prop or owned by the caller, never branched on in here.

export type ExplainUiState =
  | { status: "idle" }
  | { status: "loading" }
  | {
      status: "done";
      result: ExplainFindingResult;
      disclaimer: string;
      correctedYamlStatus: CorrectedSnippetStatus;
    }
  | { status: "error"; message: string }
  | { status: "unavailable" };

export type AiExplainPanelProps = {
  state: ExplainUiState;
  // e.g. "Suggested YAML" for Kubernetes, "Suggested Dockerfile snippet"
  // for Dockerfile - the only piece of copy that varies by analyzer.
  snippetLabel: string;
  // What is sent along with the finding, e.g. "the Dockerfile you pasted".
  sentContent: string;
  onExplain: () => void;
  onRetry: () => void;
  onCollapse: () => void;
};

export default function AiExplainPanel({
  state,
  snippetLabel,
  sentContent,
  onExplain,
  onRetry,
  onCollapse,
}: AiExplainPanelProps) {
  return (
    <div className="mt-4 border-t border-zinc-800 pt-4">
      {state.status === "idle" && (
        <>
          <button
            onClick={onExplain}
            className="rounded-lg border border-teal-700/60 px-3 py-1.5 text-xs font-medium text-teal-300 hover:border-teal-500 hover:text-teal-200"
          >
            Explain with AI
          </button>
          <p className="mt-2 text-xs text-zinc-500">
            Sends this finding and {sentContent} to an AI provider. Screening can miss credentials;
            don&apos;t use it with secrets.{" "}
            <a href="/privacy" className="underline hover:text-zinc-300">
              Details
            </a>
          </p>
        </>
      )}

      {state.status === "loading" && (
        <p className="text-xs text-zinc-500">Generating explanation…</p>
      )}

      {state.status === "unavailable" && (
        <p className="text-xs text-zinc-500">
          AI explanations aren&apos;t available on this deployment right now.
        </p>
      )}

      {state.status === "error" && (
        <div>
          <p className="text-xs text-red-400">{state.message}</p>

          <button
            onClick={onRetry}
            className="mt-2 rounded-lg border border-zinc-700 px-3 py-1.5 text-xs font-medium text-zinc-300 hover:border-zinc-500 hover:text-white"
          >
            Try again
          </button>
        </div>
      )}

      {state.status === "done" && (
        <div className="rounded-lg border border-teal-800/50 bg-teal-950/20 p-4">
          <p className="text-xs uppercase tracking-widest text-teal-400">AI explanation</p>

          <p className="mt-2 text-sm leading-6 text-zinc-300">{state.result.explanation}</p>

          <p className="mt-3 text-xs font-semibold text-zinc-400">Why it matters</p>
          <p className="mt-1 text-sm leading-6 text-zinc-300">{state.result.whyItMatters}</p>

          <p className="mt-3 text-xs font-semibold text-zinc-400">Potential impact</p>
          <p className="mt-1 text-sm leading-6 text-zinc-300">{state.result.potentialImpact}</p>

          <p className="mt-3 text-xs font-semibold text-zinc-400">Remediation</p>
          <p className="mt-1 text-sm leading-6 text-zinc-300">{state.result.remediation}</p>

          {state.correctedYamlStatus === "valid" && (
            <>
              <p className="mt-3 text-xs font-semibold text-zinc-400">{snippetLabel}</p>
              <p className="mt-1 text-xs text-zinc-500">
                Passed a basic syntax check. That is not a safety or correctness guarantee —
                review it before applying anything, even if it looks plausible.
              </p>
              <pre className="mt-1 overflow-x-auto rounded-md bg-zinc-950 p-3 text-xs text-zinc-300">
                {state.result.correctedYaml}
              </pre>
            </>
          )}

          {state.correctedYamlStatus === "invalid" && (
            <div className="mt-3 rounded-md border border-amber-700/50 bg-amber-950/20 p-3">
              <p className="text-xs font-semibold text-amber-400">Suggestion not shown</p>
              <p className="mt-1 text-xs text-amber-200/80">
                The AI proposed a change, but it did not pass a basic syntax check, so it
                isn&apos;t displayed here. Use the remediation notes above and edit it manually.
              </p>
            </div>
          )}

          <p className="mt-3 text-xs font-semibold text-zinc-400">Risks</p>
          <p className="mt-1 text-sm leading-6 text-zinc-300">{state.result.risks}</p>

          {state.result.assumptions.length > 0 && (
            <>
              <p className="mt-3 text-xs font-semibold text-zinc-400">Assumptions</p>
              <ul className="mt-1 list-disc pl-5 text-sm leading-6 text-zinc-300">
                {state.result.assumptions.map((assumption, assumptionIdx) => (
                  <li key={assumptionIdx}>{assumption}</li>
                ))}
              </ul>
            </>
          )}

          <p className="mt-4 text-xs italic text-zinc-500">{state.disclaimer}</p>

          <button
            onClick={onCollapse}
            className="mt-3 text-xs text-zinc-500 hover:text-zinc-300"
          >
            Collapse
          </button>
        </div>
      )}
    </div>
  );
}
