import { describe, expect, it } from "vitest";

import { ContentFormat, scanForSecrets, scanRequestForSecrets } from "./redact";
import { TOKEN_SAMPLES } from "./tokenSamples.testdata";
import { findHardcodedSecrets as findInDockerfile } from "@/app/tools/dockerfile-analyzer/hardcodedSecrets";
import { findHardcodedSecrets as findInWorkflow } from "@/app/tools/github-actions-analyzer/hardcodedSecrets";
import { findHardcodedSecrets as findInTerraform } from "@/app/tools/terraform-analyzer/hardcodedSecrets";

const lines = (...parts: string[]) => parts.join("\n");
const FAKE_GITHUB_TOKEN = `ghp_${"a1B2".repeat(8)}`;

const ALL_FORMATS: ContentFormat[] = ["terraform", "kubernetes", "dockerfile", "github-actions", "text"];

function expectStatus(text: string, format: ContentFormat, status: string) {
  expect(scanForSecrets(text, format).status, `${format}: ${text}`).toBe(status);
}

describe("credential shapes blocked in every format", () => {
  it.each([
    ["YAML password", "password: hunter2"],
    ["prefixed YAML password", "DB_PASSWORD: hunter2"],
    ["quoted YAML password", 'password: "hunter2"'],
    ["very short password", "password: abc"],
    ["AWS secret name", "AWS_SECRET_ACCESS_KEY: value"],
    ["CLI flag", "--password hunter2"],
    ["CLI flag with =", "--api-key=hunter2"],
    ["quoted value on the line after =", 'db_password =\n  "hunter2"'],
    ["$-prefixed literal in a spaced assignment", 'password = "$ecret123"'],
    ["fallback default hidden in a reference", "password: ${DB_PASSWORD:-hunter2}"],
    ["literal glued to a reference", "DB_PASSWORD: ${PREFIX}hunter2"],
    ["Anthropic key", `x: sk-ant-api03-${"aB3_".repeat(10)}`],
    ["OpenAI project key", `x: sk-proj-${"aB3-".repeat(10)}`],
    ["temporary AWS key id", "x: ASIAABCDEFGHIJKLMNOP"],
    ["JWT", "x: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop"],
    ["encrypted private key", "x: -----BEGIN ENCRYPTED PRIVATE KEY-----"],
    ["database URL", "x: postgres://app:hunter2@db:5432/app"],
    ["database URL without a user", "x: redis://:hunter2@cache:6379"],
  ])("%s", (_label, text) => {
    for (const format of ALL_FORMATS) expectStatus(text, format, "secret_detected");
  });
});

describe("provider token formats", () => {
  it.each(TOKEN_SAMPLES)("blocks a %s under an unremarkable name in every format", (_provider, token) => {
    for (const format of ALL_FORMATS) expectStatus(`x: ${token}`, format, "secret_detected");
  });

  it.each([
    "npm_config_registry", "npm_package_version", "hf_hub_download", "sk-learn", "glpat", "SG.1", "design=abc",
    "https://hooks.slack.com/", "config=aaaaaaaaaaaaaaaaaaaaaaaa", "task-runner-for-the-production-cluster",
  ])("does not mistake %s for one", (text) => {
    for (const format of ALL_FORMATS) expectStatus(`x: ${text}`, format, "clean");
  });
});

describe("credential names with a suffix", () => {
  const NAMES = ["DB_PASSWORD_PROD", "PASSWORD_1", "API_KEY_STAGING", "TOKEN_V2", "SECRET_KEY_BASE", "STRIPE_KEY", "GITHUB_PAT", "SSH_KEY"];
  const SHAPES: [ContentFormat, (name: string, value: string) => string][] = [
    ["kubernetes", (name, value) => `env:\n  - name: ${name}\n    value: ${value}`],
    ["kubernetes", (name, value) => `${name}: ${value}`],
    ["dockerfile", (name, value) => `FROM alpine\nENV ${name}=${value}`],
    ["dockerfile", (name, value) => `FROM alpine\nENV ${name} ${value}`],
    ["terraform", (name, value) => `${name} = "${value}"`],
    ["github-actions", (name, value) => `env:\n  ${name}: ${value}`],
    ["github-actions", (name, value) => `run: export ${name}=${value}`],
  ];

  it.each(NAMES)("blocks a literal in %s, and allows a reference", (name) => {
    for (const [format, shape] of SHAPES) {
      expectStatus(shape(name, "hunter2"), format, "secret_detected");
      expectStatus(shape(name, "${SOMETHING}"), format, "clean");
    }
  });

  it.each([
    ["PASSWORD_FILE", "/etc/app/password"], ["TOKEN_TTL", "3600"], ["secretName", "db-credentials"],
    ["TOKEN_URL", "https://auth.example.com/token"], ["existingSecret", "db-credentials"],
  ])("allows the metadata key %s", (name, value) => {
    for (const [format, shape] of SHAPES) expectStatus(shape(name, value), format, "clean");
  });

  it("allows an SSH public key", () => {
    expectStatus(`ssh_key = "ssh-ed25519 ${"AAAAC3Nz".repeat(8)} me@example"`, "terraform", "clean");
  });
});

describe("references only count where they mean something", () => {
  const manifest = (value: string) => `env:\n  - name: DB_PASSWORD\n    value: "${value}"`;

  it.each([
    ["backticks in ENV", "dockerfile", 'ENV PASSWORD="`hunter2`"'],
    ["$() in ENV", "dockerfile", 'ENV PASSWORD="$(hunter2)"'],
    ["$() in ARG", "dockerfile", "ARG PASSWORD=$(hunter2)"],
    ["$() in legacy ENV", "dockerfile", "ENV PASSWORD $(hunter2)"],
    ["backticks on a continued ENV line", "dockerfile", "ENV A=1 \\\n  PASSWORD=`hunter2`"],
    ["backticks in a manifest", "kubernetes", manifest("`hunter2`")],
    ["$() in a manifest", "kubernetes", manifest("$(hunter2)")],
    ["$() in a ConfigMap file", "kubernetes", "kind: ConfigMap\ndata:\n  app.yaml: |\n    password: $(hunter2)"],
    ["backticks in workflow env", "github-actions", 'env:\n  PASSWORD: "`hunter2`"'],
    ["$() in workflow env", "github-actions", "env:\n  PASSWORD: $(hunter2)"],
    ["$() in a workflow input", "github-actions", "with:\n  password: $(cat pw)"],
    ["backticks in a YAML heredoc", "terraform", "x = <<EOF\npassword: `hunter2`\nEOF"],
    ["backticks in Terraform", "terraform", 'password = "`hunter2`"'],
    ["template braces around a literal", "kubernetes", 'password: "{{hunter2}}"'],
    ["template braces around symbols", "dockerfile", 'ENV PASSWORD="{{p@ssword!}}"'],
    ["replacement text in ${X/a/b}", "dockerfile", "RUN PASSWORD=${X/a/hunter2} y"],
    ["here-string in a substitution", "dockerfile", "RUN PASSWORD=$(cat <<<hunter2) y"],
  ] as [string, ContentFormat, string][])("blocks %s", (_label, format, text) => {
    expectStatus(text, format, "secret_detected");
  });

  it.each([
    ["$() in RUN", "dockerfile", "FROM a\nRUN PASSWORD=$(cat /run/secrets/pw) ./x"],
    ["backticks in RUN", "dockerfile", "FROM a\nRUN PASSWORD=`cat /run/secrets/pw` ./x"],
    ["$() in RUN right after ENV", "dockerfile", "ENV A=1\nRUN PASSWORD=$(cat /run/secrets/pw) ./x"],
    ["variables in ENV", "dockerfile", "ARG token\nENV PASSWORD=$token"],
    ["$() in run", "github-actions", "run: |\n  PASSWORD=$(./fetch)\n  TOKEN=`./mint`"],
    ["YAML printed by a script", "github-actions", 'run: |\n  echo "password: $(./fetch)" > x.yaml'],
    ["$() in container args", "kubernetes", 'command: ["sh", "-c", "PASSWORD=$(cat /pw) exec app"]'],
    ["$() in a ConfigMap script", "kubernetes", "kind: ConfigMap\ndata:\n  init.sh: |\n    PASSWORD=$(cat /pw)"],
    ["Kubernetes variable", "kubernetes", manifest("$(OTHER_PASSWORD)")],
    ["Helm template", "kubernetes", 'password: "{{ .Values.db.password }}"'],
    ["Jinja template", "kubernetes", 'password: "{{ db_password }}"'],
    ["Terraform interpolation", "terraform", 'password = "${random_password.db.result}"'],
    ["shell user data", "terraform", "user_data = <<EOF\n#!/bin/sh\nPASSWORD=$(cat /pw)\nEOF"],
  ] as [string, ContentFormat, string][])("allows %s", (_label, format, text) => {
    expectStatus(text, format, "clean");
  });

  it("limits the BuildKit id= form to --secret", () => {
    expectStatus("password: id=hunter2", "kubernetes", "secret_detected");
    expectStatus("run: docker build --secret id=npmrc,src=.npmrc .", "github-actions", "clean");
    expectStatus("run: docker build --secret=id=npmrc .", "github-actions", "clean");
  });
});

describe("credential maps", () => {
  it.each([
    ["passwords", "kubernetes", "passwords:\n  admin: hunter2"],
    ["account-like names", "kubernetes", "passwords:\n  user: hunter2"],
    ["second entry", "github-actions", "tokens:\n  ci: ${{ secrets.A }}\n  cd: hunter2"],
    ["deeper nesting", "kubernetes", "secrets:\n  prod:\n    db: hunter2"],
    ["list of entries", "kubernetes", "passwords:\n  - name: admin\n    value: hunter2"],
    ["plain list", "kubernetes", "apiKeys:\n  - hunter2"],
    ["credentials", "kubernetes", "credentials:\n  admin: hunter2"],
    ["map inside a ConfigMap file", "kubernetes", "kind: ConfigMap\ndata:\n  app.yaml: |\n    passwords:\n      admin: hunter2"],
    ["flow map inside a ConfigMap file", "kubernetes", "kind: ConfigMap\ndata:\n  app.yaml: |\n    x: { passwords: { admin: hunter2 } }"],
    ["nested Secret data", "kubernetes", "kind: Secret\ndata:\n  a: { b: aHVudGVyMg== }"],
    ["space before the colon", "terraform", 'x = { password : "hunter2" }'],
    ["quoted key, space before the colon", "terraform", 'x = {\n  "password" : "hunter2"\n}'],
    ["spaces everywhere", "terraform", 'x = { a = 1 , password   :   "hunter2" }'],
    ["nested inline maps", "terraform", 'x = { db : { prod : { password : "hunter2" } } }'],
    ["parenthesized key", "terraform", 'x = { ("password") = "hunter2" }'],
    ["Terraform map", "terraform", 'passwords = { admin = "hunter2" }'],
    ["Terraform map with colons", "terraform", 'passwords = {\n  "admin" : "hunter2"\n}'],
    ["nested Terraform map", "terraform", 'passwords = {\n  prod = {\n    admin = "hunter2"\n  }\n}'],
    ["Terraform list of objects", "terraform", 'tokens = [{ name = "ci", value = "hunter2" }]'],
    ["Terraform map default", "terraform", 'variable "passwords" {\n  default = { admin = "hunter2" }\n}'],
    ["YAML in a heredoc", "terraform", "x = <<EOF\npasswords:\n  admin: hunter2\nEOF"],
    ["JSON in a heredoc", "terraform", 'x = <<EOF\n{"passwords": {"admin": "hunter2"}}\nEOF'],
    ["commented-out map", "kubernetes", "# passwords:\n#   admin: hunter2\nkind: Pod"],
    ["Terraform block", "terraform", 'credentials {\n  admin = "hunter2"\n}'],
    ["JSON in ENV", "dockerfile", `ENV PASSWORDS='{"admin":"hunter2"}'`],
  ] as [string, ContentFormat, string][])("blocks %s (%s)", (_label, format, text) => {
    expectStatus(text, format, "secret_detected");
  });

  it.each([
    ["ordinary map", "kubernetes", "users:\n  admin: alice\nsettings:\n  theme: dark"],
    ["references", "kubernetes", "passwords:\n  admin: ${ADMIN}\n  user: op://vault/user/password"],
    ["container credentials", "github-actions", "container:\n  credentials:\n    username: app\n    password: ${{ secrets.X }}"],
    ["reusable workflow secrets", "github-actions",
      "on:\n  workflow_call:\n    secrets:\n      access-token:\n        description: 'A token from the caller'\n        required: true"],
    ["inherited secrets", "github-actions", "jobs:\n  a:\n    secrets: inherit"],
    ["build-push secrets input", "github-actions", "with:\n  secrets: |\n    npm_token=${{ secrets.NPM }}\n    id=x,src=y"],
    ["vault-action secrets input", "github-actions", "with:\n  secrets: |\n    secret/data/ci/aws accessKey | AWS_ID ;\n    secret/data/ci token | T"],
    ["ServiceAccount secrets", "kubernetes", "kind: ServiceAccount\nsecrets:\n- name: default-token\nimagePullSecrets:\n- name: regcred"],
    ["secret volume", "kubernetes", "volumes:\n  - name: v\n    secret:\n      secretName: tls\n      defaultMode: 420\n      items:\n        - key: password\n          path: pw"],
    ["projected token", "kubernetes", "serviceAccountToken:\n  path: token\n  audience: vault\n  expirationSeconds: 3600"],
    ["ExternalSecret", "kubernetes",
      "kind: ExternalSecret\nspec:\n  data:\n    - secretKey: password\n      remoteRef:\n        key: prod/db\n        property: password"],
    ["cert-manager private key settings", "kubernetes", "privateKey:\n  algorithm: RSA\n  size: 2048\n  rotationPolicy: Always"],
    ["CRD schema", "kubernetes", "properties:\n  password:\n    type: string\n    description: The password to use"],
    ["ECS secrets", "terraform", 'secrets = [{ name = "DB_PASSWORD", valueFrom = aws_ssm_parameter.db.arn }]'],
    ["Terraform block with account details", "terraform", 'credentials {\n  username = "app"\n  password = var.p\n}'],
    ["IMDSv2 setting", "terraform", 'metadata_options {\n  http_tokens = "required"\n}'],
    ["rendered checksum annotation", "kubernetes", `annotations:\n  checksum/secret: ${"9f86d081".repeat(8)}`],
    ["ternary", "terraform", 'x = var.a ? var.password : "none"'],
    ["multi-line ternary", "terraform", 'x = (var.a ?\n  local.password : "none")'],
    ["Terraform map of references", "terraform", "passwords = {\n  admin = var.admin\n  app   = random_password.app.result\n}"],
    ["Terraform secret settings", "terraform", 'secret = {\n  name   = "prod/db"\n  labels = { team = "core" }\n}'],
  ] as [string, ContentFormat, string][])("allows %s (%s)", (_label, format, text) => {
    expectStatus(text, format, "clean");
  });

  it("does not let secretKey through outside an ExternalSecret entry", () => {
    expectStatus("minio:\n  secretKey: hunter2", "kubernetes", "secret_detected");
    expectStatus(
      "kind: ExternalSecret\nspec:\n  data:\n    - secretKey: a\n      remoteRef: { key: b }\n    - secretKey: hunter2",
      "kubernetes", "secret_detected"
    );
  });
});

describe("references and empty values allowed in every format", () => {
  it.each([
    ["Actions expression", "password: ${{ secrets.DB_PASSWORD }}"],
    ["Terraform interpolation", "password: ${var.db_password}"],
    ["environment variable", "password: ${DB_PASSWORD}"],
    ["empty string", 'password: ""'],
    ["null", "password: null"],
    ["secret manager path", "secret: projects/p/secrets/db"],
    ["1Password reference", "DB_PASSWORD: op://vault/db/password"],
    ["URL with a referenced password", "url: postgres://app:${DB_PASSWORD}@db/app"],
    ["URL with a port and no credentials", "url: https://registry.example.com:5000/app"],
  ])("%s", (_label, text) => {
    for (const format of ALL_FORMATS) {
      // Bare "key: value" lines are not valid HCL, but must still be judged
      // on the value rather than blocked for appearing in a .tf file.
      expectStatus(text, format, "clean");
    }
  });
});

describe("Kubernetes", () => {
  const container = (...env: string[]) =>
    lines("kind: Pod", "spec:", "  containers:", "    - name: app", "      env:", ...env.map((l) => `        ${l}`));

  it.each([
    ["env name/value", container("- name: DB_PASSWORD", "  value: hunter2")],
    ["env value/name order", container("- value: hunter2", "  name: DB_PASSWORD")],
    ["env value as a block scalar", container("- name: DB_PASSWORD", "  value: |-", "    hunter2")],
    ["env literal beside a reference", container("- name: DB_PASSWORD", "  value: $(PREFIX)hunter2")],
    ["env connection string", container("- name: DATABASE_URL", "  value: mysql://a:hunter2@db/x")],
    ["lower-case $-prefixed literal", container("- name: DB_PASSWORD", "  value: $ecret123")],
    ["literal elsewhere next to a safe secretKeyRef", container(
      "- name: API_TOKEN", "  valueFrom:", "    secretKeyRef: { name: api, key: token }",
      "- name: DB_PASSWORD", "  value: hunter2")],
    ["args list", lines("kind: Pod", "args:", "  - --password", "  - hunter2")],
    ["args in flow style", lines("kind: Pod", 'args: ["--password", "hunter2"]')],
    ["Secret stringData under an ordinary key", lines("kind: Secret", "stringData:", "  config: hunter2")],
    ["Secret data under an ordinary key", lines("kind: Secret", "data:", "  config: aHVudGVyMg==")],
    ["Secret inside a List", lines("kind: List", "items:", "  - kind: Secret", "    data: { a: aHVudGVyMg== }")],
    ["Secret in a last-applied annotation", lines(
      "kind: ConfigMap", "metadata:", "  annotations:",
      `    last: '{"kind":"Secret","data":{"config":"aHVudGVyMg=="}}'`)],
    ["ConfigMap properties file", lines("kind: ConfigMap", "data:", "  app.properties: |", "    spring.datasource.password = hunter2")],
    ["camelCase key", lines("kind: X", "spec:", "  adminPassword: hunter2")],
  ])("blocks %s", (_label, text) => {
    expectStatus(text, "kubernetes", "secret_detected");
  });

  it.each([
    ["secretKeyRef", container("- name: DB_PASSWORD", "  valueFrom:", "    secretKeyRef:", "      name: db", "      key: password")],
    ["secretKeyRef for the AWS secret", container(
      "- name: AWS_SECRET_ACCESS_KEY", "  valueFrom:", "    secretKeyRef:", "      name: aws", "      key: AWS_SECRET_ACCESS_KEY")],
    ["dependent env var", container("- name: DB_PASSWORD", "  value: $(OTHER)")],
    ["Secret without values", lines("kind: Secret", "type: Opaque", "metadata:", "  name: db")],
    ["secret volume and imagePullSecrets", lines(
      "kind: Pod", "spec:", "  automountServiceAccountToken: false", "  imagePullSecrets:", "    - name: regcred",
      "  volumes:", "    - name: tls", "      secret:", "        secretName: tls-cert")],
    ["Ingress glob path", lines("kind: Ingress", "path: /*")],
    ["args with a referenced flag value", lines("kind: Pod", 'args: ["--password", "$(DB_PASSWORD)", "--verbose"]')],
  ])("allows %s", (_label, text) => {
    expectStatus(text, "kubernetes", "clean");
  });

  it("fails closed on YAML it cannot parse", () => {
    expectStatus("kind: Pod\nspec: [unclosed", "kubernetes", "scan_incomplete");
  });
});

describe("Dockerfile", () => {
  it.each([
    ["ENV =", "ENV DB_PASSWORD=hunter2"],
    ["ENV with whitespace", "ENV DB_PASSWORD hunter2"],
    ["ENV on a continued line", "ENV NODE_ENV=production \\\n    DB_PASSWORD=hunter2"],
    ["ARG default", "ARG API_TOKEN=hunter2"],
    ["ENV fallback default", "ENV DB_PASSWORD=${DB_PASSWORD:-hunter2}"],
    ["RUN export", "RUN export DB_PASSWORD=hunter2 && ./migrate"],
    ["RUN flag", "RUN ./migrate --password hunter2"],
    ["RUN flag on a continued line", "RUN ./migrate --password \\\n  hunter2"],
    ["exec-form flag", 'CMD ["migrate", "--password", "hunter2"]'],
    ["docker login -p", "RUN docker login -u app -p hunter2 registry.example.com"],
    ["piped password", "RUN echo hunter2 | docker login -u app --password-stdin"],
    ["chpasswd", "RUN echo 'root:hunter2' | chpasswd"],
    ["curl -u", "RUN curl -u app:hunter2 https://example.com"],
    ["authorization header", 'RUN curl -H "Authorization: Bearer hunter2" https://example.com'],
    ["literal inside command substitution", "RUN TOKEN=$(login --password hunter2) ./x"],
    ["echoed literal", 'RUN DB_PASSWORD="$(echo hunter2)" ./migrate'],
    ["netrc line", "RUN echo machine x login app password abc1 > ~/.netrc"],
    ["npm auth token", "RUN npm config set //registry.example.com/:_authToken hunter2"],
    ["heredoc body", "RUN <<EOF\nexport DB_PASSWORD=hunter2\nEOF"],
    ["credential after a glob", "RUN rm -rf /var/lib/apt/lists/*\nENV DB_PASSWORD=hunter2"],
  ])("blocks %s", (_label, text) => {
    expectStatus(`FROM alpine\n${text}`, "dockerfile", "secret_detected");
  });

  it.each([
    ["apt cleanup glob", "RUN apt-get update && rm -rf /var/lib/apt/lists/*"],
    ["COPY glob", "COPY dist/* /app/"],
    ["ARG without a value", "ARG API_TOKEN\nARG AWS_SECRET_ACCESS_KEY"],
    ["empty ARG", "ARG API_TOKEN=\nARG OTHER_TOKEN=\"\""],
    ["ENV from ARG", 'ENV API_TOKEN=$API_TOKEN DB_PASSWORD="${DB_PASSWORD}"'],
    ["BuildKit secret", "RUN --mount=type=secret,id=aws_secret_access_key NPM_TOKEN=$(cat /run/secrets/npm) npm ci"],
    ["password file path", "ENV POSTGRES_PASSWORD_FILE=/run/secrets/db"],
    ["header with a reference", 'RUN curl -H "Authorization: Bearer $TOKEN" https://example.com'],
    ["login with a reference", "RUN docker login -u app -p $PASS && mkdir -p /app/data"],
    ["comment with an apostrophe", "RUN npm ci # don't cache\n# it's fine"],
    ["heredoc", "RUN <<EOF\necho it's fine\nEOF"],
  ])("allows %s", (_label, text) => {
    expectStatus(`FROM alpine\n${text}`, "dockerfile", "clean");
  });

  it.each([
    ["quote", 'RUN echo "unterminated'],
    ["heredoc", "RUN cat <<EOF\nno end"],
  ])("fails closed on an unterminated %s", (_label, text) => {
    expectStatus(`FROM alpine\n${text}`, "dockerfile", "scan_incomplete");
  });
});

describe("GitHub Actions", () => {
  const run = (...script: string[]) =>
    lines("jobs:", "  a:", "    steps:", "      - run: |", ...script.map((l) => `          ${l}`));

  it.each([
    ["flag in run", run("deploy --password hunter2")],
    ["export in run", run("export DB_PASSWORD=hunter2")],
    ["folded run", lines("run: >-", "  deploy", "  --password", "  hunter2")],
    ["token as an expression fallback", `T: \${{ secrets.X || '${FAKE_GITHUB_TOKEN}' }}`],
    ["token as the whole expression", `T: \${{ '${FAKE_GITHUB_TOKEN}' }}`],
    ["token pasted as a secret name", `T: \${{ secrets.${FAKE_GITHUB_TOKEN} }}`],
    ["token after a string containing }}", `T: \${{ format('}}', '${FAKE_GITHUB_TOKEN}') }}`],
    ["short literal fallback", "DB_PASSWORD: ${{ secrets.A || 'hunter2' }}"],
    ["literal passed to format()", "DB_PASSWORD: ${{ format('{0}', 'hunter2') }}"],
    ["here-string token", run("gh auth login --with-token <<< hunter2")],
    ["literal fallback in a shell assignment", run('password="${{ secrets.X || \'hunter2\' }}"')],
    ["literal glued to an expression", "DB_PASSWORD: ${{ vars.PREFIX }}hunter2"],
    ["AWS name with a literal suffix", run("AWS_SECRET_ACCESS_KEY=${{ secrets.A }}x deploy")],
    ["hyphenated action input", "with:\n  api-key: hunter2"],
    ["flow mapping", "env: { NODE_ENV: test, API_TOKEN: hunter2 }"],
    ["value on the next line", "env:\n  DB_PASSWORD:\n    hunter2"],
    ["commented-out credential", "name: x\n# DB_PASSWORD: hunter2"],
    ["credential after a path glob", "paths: ['src/**']\nenv:\n  DB_PASSWORD: hunter2"],
  ])("blocks %s", (_label, text) => {
    expectStatus(text, "github-actions", "secret_detected");
  });

  it.each([
    ["quoted shell reference", run('login --password="${{ secrets.X }}"', 'password="${{ secrets.X }}"')],
    ["vars reference", "API_TOKEN: ${{ vars.X }}"],
    ["same-named AWS env", "AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}"],
    ["AWS reference fallback", "AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY || secrets.B }}"],
    ["comparison literal", "TOKEN: ${{ github.ref == 'refs/heads/main' && secrets.A || secrets.B }}"],
    ["OIDC permission", "permissions:\n  id-token: write # required for OIDC"],
    ["path globs", "on:\n  push:\n    paths:\n      - src/**\n      - 'docs/**'"],
    ["step output", run('echo "token=$(./mint)" >> "$GITHUB_OUTPUT"', 'echo "token=$T" >> "$GITHUB_OUTPUT"')],
    ["shell test", run('if [ -z "$API_TOKEN" ]; then exit 1; fi', 'if [ "$API_TOKEN" = "x" ]; then exit 1; fi')],
    ["docker login action", "with:\n  username: app\n  password: ${{ secrets.GITHUB_TOKEN }}"],
    ["password-stdin", run('echo "${{ secrets.X }}" | docker login -u app --password-stdin')],
  ])("allows %s", (_label, text) => {
    expectStatus(text, "github-actions", "clean");
  });

  it("fails closed on YAML it cannot parse", () => {
    expectStatus("jobs: [unclosed", "github-actions", "scan_incomplete");
  });
});

describe("Terraform", () => {
  it.each([
    ["quoted map key", 'tags = {\n  "password" = "hunter2"\n}'],
    ["object with colons", 'x = { password: "hunter2" }'],
    ["unquoted assignment in a heredoc", "user_data = <<-EOF\n  export DB_PASSWORD=hunter2\nEOF"],
    ["spaced assignment in a heredoc", "x = <<EOF\npassword = hunter2\nEOF"],
    ["YAML in a heredoc", "x = <<EOF\npassword: hunter2\nEOF"],
    ["JSON in a heredoc", 'x = <<EOF\n{"password": "hunter2"}\nEOF'],
    ["heredoc as the credential", "password = <<EOF\nhunter2\nEOF"],
    ["command string", 'command = "deploy --password hunter2"'],
    ["escaped assignment in a string", 'command = "export DB_PASSWORD=\\"hunter2\\""'],
    ["unquoted literal", "password = hunter2"],
    ["function argument", 'password = coalesce(var.db_password, "hunter2")'],
    ["conditional branch", 'password = var.x != "" ? var.x : "hunter2"'],
    ["literal inside an interpolation", 'password = "${var.x != "" ? var.x : "hunter2"}"'],
    ["short generated suffix", 'password = "${var.env}-hunter2"'],
    ["letters-only suffix", 'password = "${var.env}hunter"'],
    ["AWS name with a mixed string", 'AWS_SECRET_ACCESS_KEY = "${var.x}abc"'],
    ["variable default without sensitive", 'variable "db_password" {\n  default = "hunter2"\n}'],
    ["list of passwords", 'passwords = ["hunter2"]'],
    ["secret_string", 'secret_string = "hunter2"'],
    ["container env pair", 'environment = [{ name = "DB_PASSWORD", value = "hunter2" }]'],
    ["SSM parameter", 'resource "aws_ssm_parameter" "p" {\n  name  = "/app/password"\n  type  = "SecureString"\n  value = "hunter2"\n}'],
    ["URL", 'url = "postgres://app:hunter2@db/x"'],
  ])("blocks %s", (_label, text) => {
    expectStatus(text, "terraform", "secret_detected");
  });

  it.each([
    ["variable", "db_password = var.db_password"],
    ["AWS secret from a variable", "AWS_SECRET_ACCESS_KEY = var.aws_secret"],
    ["AWS-named variable", 'variable "aws_secret_access_key" {\n  sensitive = true\n}\nsecret_key = var.aws_secret_access_key'],
    ["interpolation", 'password = "${var.db_password}"'],
    ["indexed data source", 'password = jsondecode(data.aws_secretsmanager_secret_version.db.secret_string)["password"]'],
    ["conditional between references", 'password = var.x == "prod" ? var.password : null'],
    ["file()", 'private_key = file("~/.ssh/id_rsa")'],
    ["lookup key", 'password = lookup(var.settings, "password")'],
    ["secret path", 'secret = "projects/p/secrets/db"'],
    ["secret ARN", 'secret = "arn:aws:secretsmanager:us-east-1:123456789012:secret:db"'],
    ["null and empty defaults", 'variable "db_password" {\n  default = null\n}\nvariable "api_token" {\n  default = ""\n}'],
    ["auth scheme beside a reference", 'token = "Bearer ${var.token}"'],
    ["heredoc reference", 'x = <<EOF\nexport DB_PASSWORD="${var.db_password}"\nEOF'],
    ["container env pair", 'environment = [{ name = "DB_PASSWORD", value = var.db_password }]'],
    ["commented-out reference", "# password = var.db_password"],
    ["boolean", "manage_master_user_password = true"],
    ["glob inside a string", 'resources = ["arn:aws:s3:::bucket/*"]'],
  ])("allows %s", (_label, text) => {
    expectStatus(text, "terraform", "clean");
  });

  it.each([
    ["block comment", "/* never closed"],
    ["heredoc", "x = <<EOF\nnever closed"],
  ])("still fails closed on an unterminated %s", (_label, text) => {
    expectStatus(text, "terraform", "scan_incomplete");
  });

  it("does not let the glob handling for other formats leak into Terraform", () => {
    expectStatus("x = 1\npath /*", "terraform", "scan_incomplete");
    expectStatus("FROM alpine\nCOPY a/* /b", "dockerfile", "clean");
  });
});

describe("scanRequestForSecrets", () => {
  it("also covers the metadata that is sent next to the content", () => {
    expect(scanRequestForSecrets("kubernetes", "kind: Pod", ["title", undefined, "password: hunter2"], [])).toEqual({
      status: "secret_detected",
    });
    expect(scanRequestForSecrets("kubernetes", "kind: Pod", ["title", undefined], [])).toEqual({
      status: "clean",
    });
  });
});

describe("cost on adversarial input", () => {
  // The fastest of three attempts: a busy machine can slow down any one of
  // them, but input that is expensive to scan slows down all three.
  function expectFast(scan: () => void, label: string) {
    let fastest = Infinity;
    for (let attempt = 0; attempt < 3 && fastest >= 1000; attempt += 1) {
      const startedAt = performance.now();
      scan();
      fastest = Math.min(fastest, performance.now() - startedAt);
    }
    expect(fastest, label).toBeLessThan(1000);
  }

  it("stays fast on repetitive input at the size limit", () => {
    const units = ["echo a | ", "x=\\\n", "password is ", "${{ ", "${", "$(", "a-", "a_", "password=${a:-", "name: token\n", "://a:", "--token ", "'", "[", "- ",
      "name=token value=$A ", "name: token value: $A ", "tokens={", "tokens={a=x.y,", "tokens:\n ", "- tokens:\n", "password : ",
      "{{", "`", "password token ", "# password=", "<<A ", "<password>", "echo a > ", "token_ttl=1h", "password: [\"", "ENV A=`\n", "\\\"token\\\":", "A", "secret", "sig=", "xapp-",
      "${token:-", "password=$(echo ", "{{ token | default 1 }}", "${{ a.token || 1 }}", "? a.token : ", "coalesce(a.token,", "lookup(a,"];
    for (const unit of units) {
      const text = unit.repeat(Math.floor(8000 / unit.length));
      for (const format of ALL_FORMATS) {
        expectFast(() => scanForSecrets(text, format), `${format}: ${unit}`);
      }
    }
  }, 60_000);

  // The analyzers' own rules run on the server too, as part of the routes.
  it("stays fast in the analyzers' hardcoded-secret rules", () => {
    for (const unit of ["secret", "password=", "token='a", "variable \"token\" {", "token ", "secret = ", "\"", "a_", "token: \""]) {
      const text = unit.repeat(Math.floor(8000 / unit.length));
      for (const find of [findInDockerfile, findInTerraform, findInWorkflow]) {
        expectFast(() => find(text), `${find.name}: ${unit}`);
      }
    }
  }, 60_000);
});
