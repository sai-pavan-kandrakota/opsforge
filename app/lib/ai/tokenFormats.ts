// Token shapes that are a credential wherever they appear. This covers common
// providers; it is not, and cannot be, a complete list.
const KNOWN_TOKENS: RegExp[] = [
  /(?:AKIA|ASIA)[0-9A-Z]{12,}/, // AWS access key id (long-term / temporary)
  /ghp_[A-Za-z0-9]+/, // GitHub personal access tokens
  /gh[ousr]_[A-Za-z0-9]{20,}/, // GitHub app/oauth tokens
  /github_pat_[A-Za-z0-9_]{20,}/,
  /(?<![A-Za-z0-9])gl(?:pat|dt|rt|ptt|cbt|ft|soat|agent|oas)-[A-Za-z0-9_-]{16,}/, // GitLab
  /xox[abeoprs](?:\.xox[bp])?-[A-Za-z0-9-]{10,}/, // Slack tokens
  /xapp-[A-Za-z0-9-]{20,}/, // Slack app-level tokens
  /sk-[A-Za-z0-9]{20,}/, // OpenAI-style secret keys
  /(?<![A-Za-z0-9])sk-(?:ant|proj|svcacct|admin|or-v1)-[A-Za-z0-9_-]{16,}/, // Anthropic, OpenAI project, OpenRouter
  /(?<![A-Za-z0-9])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}/, // Stripe secret / restricted keys
  /(?<![A-Za-z0-9])whsec_[A-Za-z0-9+/=]{20,}/, // Stripe webhook signing secrets
  /(?<![A-Za-z0-9])npm_[A-Za-z0-9]{30,}/,
  /(?<![A-Za-z0-9])hf_[A-Za-z0-9]{30,}/, // Hugging Face
  /(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/, // SendGrid
  /(?<![A-Za-z0-9])do[opr]_v1_[A-Za-z0-9]{32,}/, // DigitalOcean
  /AIza[0-9A-Za-z_-]{30,}/, // Google API keys
  /(?<![A-Za-z0-9])ya29\.[A-Za-z0-9_-]{20,}/, // Google OAuth access tokens
  /GOCSPX-[A-Za-z0-9_-]{20,}/, // Google OAuth client secrets
  /(?<![A-Za-z0-9/])1\/\/0[A-Za-z0-9_-]{30,}/, // Google OAuth refresh tokens
  /(?<![A-Za-z0-9])GOOG1E[A-Z0-9]{40,}/, // Google Cloud Storage HMAC
  /(?<![A-Za-z0-9])hv[sbr]\.[A-Za-z0-9_-]{20,}/, // HashiCorp Vault
  /(?<![A-Za-z0-9])[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{40,}/, // HCP Terraform
  /(?<![A-Za-z0-9_])sig=[A-Za-z0-9%+/_-]{20,}/i, // Azure SAS signatures
  /(?<![A-Za-z0-9])[A-Za-z0-9_~.-]{3}[78]Q~[A-Za-z0-9_~.-]{31,34}/, // Microsoft Entra client secrets
  /secret[_-]?id\\?["']?\s*[:=]\s*\\?["']?[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/i, // Vault AppRole
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/, // JWT

  // <prefix><random>, per vendor
  /(?<![A-Za-z0-9])dapi[0-9a-f]{32}/, // Databricks
  /(?<![A-Za-z0-9])pul-[0-9a-f]{40}/, // Pulumi
  /(?<![A-Za-z0-9])shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}/, // Shopify
  /(?<![A-Za-z0-9])glsa_[A-Za-z0-9]{32}_[0-9a-f]{8}/, // Grafana service accounts
  /(?<![A-Za-z0-9])glc_[A-Za-z0-9+/]{32,}/, // Grafana Cloud
  /(?<![A-Za-z0-9])dckr_(?:pat|oat)_[A-Za-z0-9_-]{20,}/, // Docker Hub
  /(?<![A-Za-z0-9])pypi-AgE[A-Za-z0-9_-]{40,}/,
  /(?<![A-Za-z0-9])ATATT3[A-Za-z0-9_=-]{40,}/, // Atlassian
  /AGE-SECRET-KEY-1[A-Z0-9]{50,}/,
  /(?<![A-Za-z0-9])tskey-[a-z]+-[A-Za-z0-9]{8,}/, // Tailscale
  /(?<![A-Za-z0-9])dp\.(?:pt|st|ct|sa|scim|audit)\.[A-Za-z0-9_.-]{30,}/, // Doppler
  /(?<![A-Za-z0-9])sbp_[0-9a-f]{40}/, // Supabase
  /(?<![A-Za-z0-9])gsk_[A-Za-z0-9]{40,}/, // Groq
  /(?<![A-Za-z0-9])r8_[A-Za-z0-9]{30,}/, // Replicate
  /(?<![A-Za-z0-9])NRAK-[A-Z0-9]{27}/, // New Relic
  /(?<![A-Za-z0-9])PMAK-[0-9a-f]{24}-[0-9a-f]{34}/, // Postman
  /(?<![A-Za-z0-9])lin_(?:api|oauth)_[A-Za-z0-9]{32,}/, // Linear
  /(?<![A-Za-z0-9])(?:ntn|secret)_[A-Za-z0-9]{43}(?![A-Za-z0-9])/, // Notion
  /(?<![A-Za-z0-9])pat[A-Za-z0-9]{14}\.[0-9a-f]{64}/, // Airtable
  /(?<![A-Za-z0-9])fig[du]_[A-Za-z0-9_-]{40,}/, // Figma
  /(?<![A-Za-z0-9])oy2[a-z0-9]{43}(?![a-z0-9])/, // NuGet
  /(?<![A-Za-z0-9])rubygems_[0-9a-f]{48}/,
  /(?<![A-Za-z0-9])sntry[su]_[A-Za-z0-9+/=_-]{40,}/, // Sentry
  /(?<![A-Za-z0-9])pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_.-]{32,}/, // PlanetScale
  /(?<![A-Za-z0-9])fm[12][ar]?_[A-Za-z0-9+/=_-]{60,}/, // Fly.io
  /(?<![A-Za-z0-9])nf[pcou]_[A-Za-z0-9]{36}/, // Netlify
  /(?<![A-Za-z0-9])CCI(?:PAT|PRJ)_[A-Za-z0-9]{20,}_[0-9a-f]{40}/, // CircleCI
  /(?<![A-Za-z0-9])bk[au]a_[0-9a-f]{40}/, // Buildkite
  /(?<![A-Za-z0-9])xkeysib-[0-9a-f]{64}-[A-Za-z0-9]{16}/, // Brevo
  /(?<![A-Za-z0-9])EZ[AT]K[A-Za-z0-9]{54}/, // EasyPost
  /(?<![A-Za-z0-9])pplx-[A-Za-z0-9]{40,}/, // Perplexity
  /(?<![A-Za-z0-9])xai-[A-Za-z0-9]{70,}/,
  /(?<![A-Za-z0-9])ABSK[A-Za-z0-9+/=]{60,}/, // Amazon Bedrock
  /(?<![A-Za-z0-9])v1\.0-[0-9a-f]{24}-[0-9a-f]{100,}/, // Cloudflare
  /(?<!\d)\d{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])/, // Telegram bots

  // Webhook URLs: whoever has one can post with it.
  /hooks\.slack(?:-gov)?\.com\/(?:services|workflows|triggers)\/[A-Za-z0-9_/-]{16,}/,
  /discord(?:app)?\.com\/api\/(?:v\d+\/)?webhooks\/\d{5,}\/[A-Za-z0-9_-]{10,}/,
  /api\.telegram\.org\/(?:file\/)?bot\d{5,}:[A-Za-z0-9_-]{10,}/,
  /(?:\.webhook\.office\.com|outlook\.office(?:365)?\.com)\/webhook(?:b2)?\/[^\s"'$<{]{0,120}\/IncomingWebhook\/[A-Za-z0-9-]{10,}/, // Teams
  /hooks\.zapier\.com\/hooks\/catch\/\d+\/[A-Za-z0-9]{5,}/,

  // Private keys, also base64-encoded: LS0tLS1CRUdJTi is "-----BEGIN ". A
  // certificate starts the same way and is not secret.
  /BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY/,
  /LS0tLS1CRUdJTi(?:BSU0EgUF|BQUklW|BFQyBQUk|BPUEVOU1NI|BFTkNSWVBURUQg|BEU0EgUF)/,
  /PuTTY-User-Key-File-\d/,

  // Password hashes, which can be cracked: bcrypt, and crypt(3) formats.
  /\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{50,}/,
  /\$(?:apr1|y|[1567])\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,32}\$[./A-Za-z0-9]{22,}/,
];

// Shapes that plain hashes and ids have too, so that the vendor has to be
// mentioned somewhere in the same text.
const VENDOR_TOKENS: { token: RegExp; vendor: RegExp }[] = [
  { token: /(?<![A-Za-z0-9])key-[0-9a-f]{32}(?![0-9a-f])/, vendor: /mailgun/i },
  { token: /(?<![A-Za-z0-9])[0-9a-f]{32}-us\d{1,2}(?!\d)/, vendor: /mailchimp|mandrill/i },
  { token: /(?<![A-Za-z0-9])SK[0-9a-f]{32}(?![0-9a-f])/, vendor: /twilio/i },
  { token: /(?<![A-Za-z0-9])EAAA[A-Za-z0-9_-]{56,}/, vendor: /square/i },
  { token: /(?<![A-Za-z0-9])[MNO][A-Za-z\d_-]{22,27}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,}/, vendor: /discord|\bbot\b/i },
];

export function containsKnownToken(text: string): boolean {
  return (
    KNOWN_TOKENS.some((pattern) => pattern.test(text)) ||
    VENDOR_TOKENS.some(({ token, vendor }) => token.test(text) && vendor.test(text))
  );
}
