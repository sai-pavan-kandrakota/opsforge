// Made-up values with the shape of real provider tokens, for tests only. They
// are assembled at run time so that no file in the repository contains a
// string that secret scanners (rightly) react to.
const body = "a1B2".repeat(16);

export const TOKEN_SAMPLES: [provider: string, token: string][] = [
  ["Stripe live key", `sk_${"live"}_${body.slice(0, 24)}`],
  ["Stripe restricted key", `rk_${"live"}_${body.slice(0, 24)}`],
  ["GitLab personal access token", `${"glpat"}-${body.slice(0, 20)}`],
  ["npm token", `${"npm"}_${body.slice(0, 36)}`],
  ["Hugging Face token", `${"hf"}_${body.slice(0, 34)}`],
  ["SendGrid key", `SG.${body.slice(0, 22)}.${body.slice(0, 43)}`],
  ["Slack webhook", `https://hooks.${"slack"}.com/services/T0A1B2C3D/B0A1B2C3D/${body.slice(0, 24)}`],
  ["Slack app token", `${"xapp"}-1-A0A1B2C3D-1234567890-${body.slice(0, 40)}`],
  ["DigitalOcean token", `${"dop"}_v1_${"a1b2".repeat(16)}`],
  ["Google OAuth access token", `${"ya29"}.${body}`],
  ["Google OAuth client secret", `${"GOCSPX"}-${body.slice(0, 28)}`],
  ["Vault token", `${"hvs"}.${body.slice(0, 24)}`],
  ["Azure SAS", `https://acct.blob.core.windows.net/c?sv=2022-11-02&${"sig"}=${body.slice(0, 43)}%3D`],
];
