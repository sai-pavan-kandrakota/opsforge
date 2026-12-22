import Link from "next/link";
import type { Metadata } from "next";

import SiteFooter from "@/app/components/SiteFooter";
import SiteHeader from "@/app/components/SiteHeader";

import ClientComponent from "./ClientComponent";

export const metadata: Metadata = {
  title: "AWS IAM Policy Analyzer | Least-Privilege & Wildcard Review",
  description:
    "Review AWS IAM identity, resource-based and role trust policies for wildcard and admin-equivalent access, privilege escalation paths, public or cross-account principals, and weak conditions. Runs in your browser."
};

export default function Page() {
  return (
    <main className="min-h-screen bg-zinc-950 text-white">
      <SiteHeader />

      <div className="mx-auto max-w-6xl px-4 py-8 md:px-6">
        <header className="mb-6">
          <p className="text-xs uppercase tracking-[0.25em] text-teal-300/80">IAM security</p>
          <h1 className="mt-3 text-3xl font-bold text-white md:text-4xl">AWS IAM Policy Analyzer</h1>
        </header>

        <div className="mb-8 rounded-xl border border-zinc-800 bg-zinc-900/60 p-5 text-sm text-zinc-400 md:text-base">
          <p>
            Use this AWS IAM policy analyzer to review identity-based, resource-based and role trust policies for the
            patterns that lead to overly broad access. Each finding names the statement and line it comes from, a
            severity and a confidence level, and how to narrow the permission. Analysis runs in your browser on the
            policy text alone: it does not call AWS and does not determine effective permissions, which also depend on
            every other policy, SCP and permissions boundary that applies. The optional &quot;Explain with AI&quot;
            action sends the finding and the policy statements it cites, with AWS account IDs and sts:ExternalId
            values masked, to an AI provider.
          </p>
        </div>

        <section className="mb-8 rounded-xl border border-zinc-800 bg-zinc-900/60 p-5">
          <h2 className="mb-4 text-sm font-semibold uppercase tracking-[0.2em] text-zinc-500">What it checks</h2>
          <ul className="grid gap-2 text-sm text-zinc-400 md:grid-cols-2">
            <li>• Policy JSON structure, duplicate keys, Version and element placement</li>
            <li>• Administrator-equivalent access, NotAction and NotResource</li>
            <li>• Service-wide and write wildcards, scoped by resource</li>
            <li>• Privilege escalation, including iam:PassRole paths</li>
            <li>• Credential, secret and data-exfiltration actions</li>
            <li>• Public, cross-account and broad resource-policy grants</li>
            <li>• Role trust policies, including GitHub Actions OIDC</li>
            <li>• Weak or bypassable Condition operators</li>
          </ul>
        </section>

        <ClientComponent />

        <section className="mt-8 rounded-xl border border-zinc-800 bg-zinc-900/60 p-5">
          <h2 className="mb-4 text-sm font-semibold uppercase tracking-[0.2em] text-zinc-500">Related tools</h2>
          <div className="flex flex-wrap gap-3">
            <Link href="/tools/terraform-analyzer" className="rounded-full border border-zinc-700 bg-zinc-800 px-3 py-2 text-sm text-zinc-300 transition hover:border-teal-500 hover:text-white">
              Terraform Analyzer
            </Link>
            <Link href="/tools/kubernetes-analyzer" className="rounded-full border border-zinc-700 bg-zinc-800 px-3 py-2 text-sm text-zinc-300 transition hover:border-teal-500 hover:text-white">
              Kubernetes Analyzer
            </Link>
            <Link href="/tools/github-actions-analyzer" className="rounded-full border border-zinc-700 bg-zinc-800 px-3 py-2 text-sm text-zinc-300 transition hover:border-teal-500 hover:text-white">
              GitHub Actions Analyzer
            </Link>
          </div>
        </section>
      </div>

      <SiteFooter />
    </main>
  );
}
