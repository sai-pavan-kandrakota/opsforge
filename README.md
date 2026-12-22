# OpsForge

[![CI](https://github.com/sai-pavan-kandrakota/opsforge/actions/workflows/ci.yml/badge.svg)](https://github.com/sai-pavan-kandrakota/opsforge/actions/workflows/ci.yml)

**Live demo: [opsforge-mu.vercel.app](https://opsforge-mu.vercel.app/)**

OpsForge is a browser-based toolkit of 12 DevOps and SRE tools — static
analyzers for Kubernetes manifests, Terraform, Dockerfiles, GitHub Actions
workflows, Helm charts, and AWS IAM policies, plus everyday utilities like a
CIDR calculator, JSON formatter, YAML validator, and cron generator. It's
built for engineers and SREs who want a fast, no-setup way to check
configuration for common production-readiness and security issues before it
ships: paste a file (or fill in a form), get results immediately, with no
account and no server round trip for the analysis itself.

## Try it online

No installation needed to evaluate it — open
**[opsforge-mu.vercel.app](https://opsforge-mu.vercel.app/)**, pick a tool,
and paste in a real manifest, Dockerfile, workflow, or policy to see it work.

## Why OpsForge

- **One place for checks you'd otherwise run with separate tools or ad-hoc
  scripts** — Kubernetes, Terraform, Dockerfile, GitHub Actions, Helm, and
  AWS IAM, all surfaced in a consistent pass/warning/critical format.
- **Nothing to install to try it** — every tool is a page in the browser;
  `npm install` is only needed if you want to run it locally or read/modify
  the source.
- **Processing happens client-side** — pasted configuration is analyzed in
  your browser's JavaScript, not sent to a backend for the analysis itself.
  The optional "Explain with AI" action is the exception
  (see [Privacy](#privacy) below for the full picture).
- **No account required** — paste and go.

## Tools

| Tool | Route |
|---|---|
| CIDR Calculator | `/tools/cidr-calculator` |
| JSON Formatter | `/tools/json-formatter` |
| Cron Generator | `/tools/cron-generator` |
| YAML Validator | `/tools/yaml-validator` |
| Kubernetes Generator | `/tools/kubernetes-generator` |
| Kubernetes Manifest Analyzer | `/tools/kubernetes-analyzer` |
| Dockerfile Analyzer | `/tools/dockerfile-analyzer` |
| GitHub Actions Analyzer | `/tools/github-actions-analyzer` |
| Terraform Analyzer | `/tools/terraform-analyzer` |
| Helm Analyzer | `/tools/helm-analyzer` |
| AWS IAM Policy Analyzer | `/tools/aws-iam-analyzer` |
| AI SRE Assistant | `/tools/ai-sre-assistant` |

## Key characteristics

- All 12 tools run their analysis/generation logic in the browser — pasted
  YAML, Terraform, Dockerfiles, GitHub Actions workflows, and IAM policies
  are parsed and checked client-side.
- No account or sign-in is currently required to use any tool.
- The analysis never sends the content you paste or type anywhere. The
  Kubernetes, Dockerfile, Terraform, GitHub Actions, and AWS IAM analyzers also
  have an optional "Explain with AI" action that, only when clicked, sends the
  finding and the related resource, file, or policy statements to an AI
  provider (Anthropic). Content that
  looks like it contains a credential is refused first, but that screening is
  pattern-based and can miss some, so do not use it on content with secrets.
- Results (findings, generated YAML, formatted output) are produced locally
  by the application in your browser session.

## AWS IAM Policy Analyzer

The IAM analyzer (`app/tools/aws-iam-analyzer/`) reviews one IAM policy
document as written. Its engine (`_engine/`) is a pure, deterministic function
of the policy text: it makes no AWS API calls, needs no credentials, and runs
in the browser.

**Policy types.** Identity-based, resource-based (for example S3 bucket or SQS
queue policies) and role trust policies. The type is auto-detected from the
statements (a document whose statements mostly have a Principal is resource-
based, or a trust policy when every Allow grants only `sts:AssumeRole*`-style
actions with no Resource) and can be set explicitly; some rules apply only to
one type.

**What it checks** (47 rule IDs in 13 families; each finding has a severity of
PASS, WARNING or CRITICAL, a confidence of high, medium or low, the statement
and line it comes from, and AWS documentation links):

| Family | Covers |
|---|---|
| `IAM-STRUCT` | JSON syntax, input limits, duplicate keys and Sids, Version, unknown or mis-cased elements, element placement for the policy type |
| `IAM-ADMIN` | `"*"` on `"*"`, Allow with `NotAction` or `NotResource` |
| `IAM-WILD` | Service-wide wildcards, wildcard patterns that reach write or permissions actions, scopable writes on `Resource "*"` |
| `IAM-PRIVESC` | Permission-changing and credential-creating IAM actions, `iam:PassRole` with compute, `sts:AssumeRole` on any role, code execution on existing compute |
| `IAM-DANGER` | Disabling logging or detection, changing who can access resources |
| `IAM-SENS` | Broad reads of secrets, parameters, keys and stored data |
| `IAM-EXCESS` | Write access across many services on every resource |
| `IAM-COND` | `ForAllValues` and `IfExists` pitfalls, condition values of `"*"` |
| `IAM-PUBLIC` | `Principal "*"` without a limiting condition, `NotPrincipal` |
| `IAM-XACCT` | Principals from other accounts, wildcards inside principal ARNs |
| `IAM-TRUST` | Trust in any principal or a whole account, web identity (including GitHub Actions OIDC) without audience or subject limits, SAML and service trust without conditions |
| `IAM-RESPOL` | Resource-based policies granting named principals broad write access or permissions management |
| `IAM-UNCLASS` | Allowed actions that are not in the analyzer's catalog |

Severity is contextual: it depends on the access level an action reaches
(list, read, tagging, write, permissions management), how broad the resource
scope is, whether a restrictive Condition applies, and, for resource and trust
policies, whose account the principal is in. Wildcards that reach only list
or read access are not reported as CRITICAL, with one exception: unrestricted
reads of secret material (secrets, parameters, keys) on every resource. An explicit, unconditional Deny that fully covers a
grant turns its finding into a PASS that names the Deny.

**Explain with AI.** Only when you click it on a WARNING or CRITICAL finding,
the browser sends the policy text, the finding's ID, and the selected policy
type to `/api/ai/explain-aws-iam-finding`. The server re-runs the analyzer and
uses only the finding it derives itself; nothing the browser says about the
finding is trusted. It then sends the provider:

- the finding's title, severity, description, recommendation, risk, rule ID
  and confidence;
- only the statements the finding cites (every statement for a finding about
  the whole policy) and the policy's `Version`, re-serialized from the parsed
  JSON. Other statements are not sent.

Before sending, 12-digit AWS account IDs are replaced by `ACCOUNT_ID_n` labels
and every `sts:ExternalId` value by `EXTERNAL_ID_n` labels, in the statements
and in the finding text. The same value always gets the same label. An
ExternalId value of 4 or more characters is replaced wherever it appears; a
shorter one wherever it appears as a whole token (so it can also mask an
unrelated identical token, such as `10` in the Version date). The masked text,
and the same text before masking, are then screened for credential-shaped
values, and the request is refused if either check finds one. That screening
is pattern-based: it can miss credentials it does not recognize, and it does
not mask them. Requests are limited to 20,480 characters of policy and 16,000
characters sent.

**What it does not do.** It does not determine effective AWS permissions. It
does not evaluate service control policies, resource control policies,
permissions boundaries, session policies, ACLs, or how several policies
combine, and it does not read anything from an AWS account. Its action catalog
is curated and incomplete: unknown actions are reported as unclassified, never
assumed safe. Findings support a review; they do not prove a policy safe or
unsafe.

**Known false positives.** Unclassified-action findings for real actions
missing from the catalog; the service-trust source-condition heuristic
(`IAM-TRUST-006`); a low-confidence WARNING for `iam:PassRole` on an exact role
without `iam:PassedToService`; `ec2:RunInstances` on `Resource "*"`
(`IAM-WILD-004`), which often cannot be scoped further in practice; GitHub OIDC
`sub` claims in custom formats; same-account write wildcards such as
`sqs:Send*` in resource policies (low-confidence WARNING).

**Known false negatives.** S3 ARNs carry no account ID, so cross-account S3
grants cannot be rated by account and are capped at WARNING, and explicit
read/write lists to other accounts are not rated; conditional Deny statements
are not credited; `NotAction` in resource policies is reported only by
`IAM-ADMIN-002`; the AWS default KMS key-policy statement is exempt; actions
missing from the catalog (for example `rds:DeleteDBInstance`) produce only an
unclassified finding; anything that depends on another policy.

## Getting started

```bash
npm install
npm run dev
```

Then open [http://localhost:3000](http://localhost:3000).

## Production build

```bash
npm run build
npm run start
```

## Validation

```bash
npx tsc --noEmit
npm run lint
npm run build
```

## Architecture

- **Next.js (App Router)** + **React** + **TypeScript** + **Tailwind CSS**.
- Each tool lives under `app/tools/<tool-name>/` as a `page.tsx` +
  `ClientComponent.tsx` pair: `page.tsx` is a server component that sets
  page-specific metadata and renders the shared layout; `ClientComponent.tsx`
  is a client component holding the tool's interactive state and logic.
- Shared layout pieces (`SiteHeader`, `SiteFooter`) live in
  `app/components/` and are reused across the homepage, every tool page, and
  the informational pages (About, Contact, Privacy, Terms).

## Project structure

```
app/
  components/
    SiteHeader.tsx
    SiteFooter.tsx
  tools/
    <tool-name>/
      page.tsx            # server component: metadata + layout
      ClientComponent.tsx  # client component: interactive tool logic
  about/
  contact/
  privacy/
  terms/
  page.tsx                # homepage: searchable tool catalog
  layout.tsx
  sitemap.ts
  robots.ts
```

## Privacy

Most OpsForge tools are static analyzers or generators that process the
input you provide entirely within your browser's JavaScript environment —
pasted configuration is not transmitted to a backend for analysis. The
optional "Explain with AI" action does send content to an AI provider when you
click it. Standard network requests still occur to load the site itself
(fonts, scripts, pages), and hosting infrastructure may keep standard
request logs. See the [Privacy Policy](/privacy) page in the app for the
current, authoritative description of data handling.
