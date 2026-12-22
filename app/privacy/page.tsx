import type { Metadata } from "next";

import SiteFooter from "@/app/components/SiteFooter";
import SiteHeader from "@/app/components/SiteHeader";

// Change this together with the policy text below.
const LAST_UPDATED = "2026-12-22";

export const metadata: Metadata = {
  title: "Privacy Policy - OpsForge",
  description:
    "How OpsForge handles data: most tools process pasted configuration locally in your browser, no user accounts are required, and this policy explains what may be collected.",
};

export default function PrivacyPage() {
  return (
    <main className="min-h-screen bg-zinc-950 text-white">
      <SiteHeader />

      <div className="mx-auto max-w-4xl px-4 py-12 sm:px-6 lg:px-8">
        <div className="mb-8 rounded-2xl border border-zinc-800 bg-zinc-900/80 p-6">
          <h1 className="text-3xl font-bold text-white">Privacy Policy</h1>
          <p className="mt-3 text-zinc-400">Last updated: {LAST_UPDATED}</p>
        </div>

        <section className="rounded-2xl border border-zinc-800 bg-zinc-900/80 p-6">
          <h2 className="text-xl font-semibold text-white">Overview</h2>
          <p className="mt-3 text-zinc-400">
            OpsForge provides browser-based DevOps and SRE tools that help engineers validate
            configuration, troubleshoot incidents, and review CI/CD and infrastructure-as-code
            artifacts. This privacy policy describes how OpsForge handles data today.
          </p>
        </section>

        <section className="mt-6 rounded-2xl border border-zinc-800 bg-zinc-900/80 p-6">
          <h2 className="text-lg font-semibold text-white">Local processing</h2>
          <p className="mt-3 text-zinc-400">
            Many OpsForge tools perform static analysis locally in your browser. When you paste
            configuration into a tool, the analysis runs on your device in the browser&apos;s JavaScript
            environment and does not transmit your pasted content to a remote backend. The one exception
            is the optional &quot;Explain with AI&quot; action described below, which sends content when you
            click it.
          </p>
          <p className="mt-3 text-zinc-400">
            Please be aware that the site may still make standard network requests to load resources
            (fonts, scripts) and that hosting infrastructure may collect standard request logs. Do not
            assume absolute privacy of any content you paste; do not paste sensitive secrets in any
            public or shared environment.
          </p>
        </section>

        <section className="mt-6 rounded-2xl border border-zinc-800 bg-zinc-900/80 p-6">
          <h2 className="text-lg font-semibold text-white">AI-assisted explanations (opt-in)</h2>
          <p className="mt-3 text-zinc-400">
            Five analyzers include an optional &quot;Explain with AI&quot; action on individual
            findings. It only runs when you click it. The analysis itself always runs in your browser,
            whether or not you use this feature, and the other OpsForge tools do not have it. When you
            click it, the finding you clicked is sent through the OpsForge server to a third-party AI
            model provider to generate an explanation and suggested fix, together with:
          </p>
          <ul className="mt-3 list-disc pl-5 text-zinc-400">
            <li>
              Kubernetes Manifest Analyzer: the complete YAML of the one resource the finding belongs
              to, and its kind, name, and namespace. Other resources you pasted are not sent.
            </li>
            <li>Dockerfile Analyzer: the entire Dockerfile you pasted.</li>
            <li>Terraform Analyzer: the entire Terraform configuration you pasted.</li>
            <li>GitHub Actions Analyzer: the entire workflow YAML you pasted.</li>
            <li>
              AWS IAM Policy Analyzer: your browser sends the whole policy to the OpsForge server, which
              re-runs the analysis to find the finding. Only the policy statement(s) that finding cites
              (every statement, for a finding about the whole policy) and the policy&apos;s Version are sent
              on to the provider; other statements are not. Before that, 12-digit AWS account IDs are
              replaced by labels such as ACCOUNT_ID_1, and sts:ExternalId values by labels such as
              EXTERNAL_ID_1, in the statements and in the finding text. Nothing else in the policy is
              masked. This analyzer never calls AWS or reads anything from an AWS account.
            </li>
          </ul>
          <p className="mt-3 text-zinc-400">
            Before anything is sent to the provider, the OpsForge server checks it for text that looks
            like a credential and refuses the request if it finds any. This check recognizes known
            patterns only. It can miss credentials, it does not remove or mask credentials, and it is not
            a guarantee: a credential it does not recognize is sent to the provider with the rest of
            the content. Do not use this feature on files or content containing secrets or
            credentials.
          </p>
          <p className="mt-3 text-zinc-400">
            This feature calls Anthropic&apos;s commercial API. Per Anthropic&apos;s own published policy at
            the time of writing, data sent through that commercial API is not used to train its
            models by default, unless an organization has separately opted into a program such as
            Anthropic&apos;s Development Partner Program (OpsForge has not). That is Anthropic&apos;s policy,
            not an OpsForge guarantee, and policies can change &mdash; refer to{" "}
            <a
              href="https://privacy.claude.com/en/articles/7996885-how-do-you-use-personal-data-in-model-training"
              className="underline hover:text-zinc-300"
            >
              Anthropic&apos;s current data-training policy
            </a>{" "}
            for the authoritative, up-to-date statement. OpsForge itself does not log content sent
            for this feature, only request metadata (timing and success/failure).
          </p>
        </section>

        <section className="mt-6 rounded-2xl border border-zinc-800 bg-zinc-900/80 p-6">
          <h2 className="text-lg font-semibold text-white">No accounts</h2>
          <p className="mt-3 text-zinc-400">OpsForge currently does not require user accounts or sign-in.</p>
        </section>

        <section className="mt-6 rounded-2xl border border-zinc-800 bg-zinc-900/80 p-6">
          <h2 className="text-lg font-semibold text-white">What we may collect</h2>
          <ul className="mt-3 list-disc pl-5 text-zinc-400">
            <li>Standard web server logs (IP addresses, user-agent, request timestamps).</li>
            <li>Performance metrics or error reports if enabled in the future.</li>
            <li>Page-view statistics, through Vercel Web Analytics (see below).</li>
          </ul>
          <p className="mt-3 text-zinc-400">
            Every page of this site loads Vercel Web Analytics, which records page views automatically.
            According to{" "}
            <a
              href="https://vercel.com/docs/analytics/privacy-policy"
              className="underline hover:text-zinc-300"
            >
              Vercel&apos;s documentation
            </a>
            , a page view may include the time, page URL and filtered query parameters, referrer,
            approximate location, device type, operating system, and browser. Vercel states that it
            does this without third-party cookies and identifies visitors by a hash created from the
            request. OpsForge does not send custom events to it, and the content you paste into tools
            is not part of the page URL.
          </p>
          <p className="mt-3 text-zinc-400">
            OpsForge does not currently store pasted configuration or analysis input by design, but
            product features and hosting configurations may change over time. Any change to this
            behavior will be reflected in an updated privacy policy.
          </p>
        </section>

        <section className="mt-6 rounded-2xl border border-zinc-800 bg-zinc-900/80 p-6">
          <h2 className="text-lg font-semibold text-white">Third-party services and hosting</h2>
          <p className="mt-3 text-zinc-400">
            OpsForge may use standard hosting infrastructure and third-party services to serve the
            site. Those services may collect logs and performance data as part of normal hosting
            operations. This policy does not grant access to your infrastructure or private data.
          </p>
        </section>

        <section className="mt-6 rounded-2xl border border-zinc-800 bg-zinc-900/80 p-6">
          <h2 className="text-lg font-semibold text-white">Policy updates</h2>
          <p className="mt-3 text-zinc-400">
            This policy may be updated as the product evolves. The &quot;Last updated&quot; date at the top
            will indicate the most recent change.
          </p>
        </section>

        <div className="mt-8 text-sm text-zinc-500">
          <p>If you have privacy concerns, please contact the project via the Contact page.</p>
        </div>
      </div>

      <SiteFooter />
    </main>
  );
}
