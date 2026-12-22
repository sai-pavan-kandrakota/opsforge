// Every input here once reached the AI provider in an independent audit. Each
// goes through the real route of its format. `fetch` is always mocked.
import { NextRequest } from "next/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { findHardcodedSecrets as findInDockerfile } from "@/app/tools/dockerfile-analyzer/hardcodedSecrets";
import { findHardcodedSecrets as findInWorkflow } from "@/app/tools/github-actions-analyzer/hardcodedSecrets";
import { findHardcodedSecrets as findInTerraform } from "@/app/tools/terraform-analyzer/hardcodedSecrets";

import { POST as explainDockerfile } from "./explain-dockerfile-finding/route";
import { POST as explainWorkflow } from "./explain-github-actions-finding/route";
import { POST as explainKubernetes } from "./explain-kubernetes-finding/route";
import { POST as explainTerraform } from "./explain-terraform-finding/route";

const finding = { title: "Example finding", severity: "warning", description: "Something to review." };
const S = "hunter2hunter2";
const BCRYPT = "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW";

const routes = {
  kubernetes: {
    post: explainKubernetes,
    body: (content: string) => ({
      finding, resourceKind: "Pod", resourceName: "api", resourceNamespace: "default", resourceYaml: content,
    }),
  },
  dockerfile: { post: explainDockerfile, body: (content: string) => ({ finding, dockerfileText: content }) },
  terraform: { post: explainTerraform, body: (content: string) => ({ finding, terraformText: content }) },
  "github-actions": { post: explainWorkflow, body: (content: string) => ({ finding, workflowYaml: content }) },
};
type Format = keyof typeof routes;
const FORMATS = Object.keys(routes) as Format[];

// The same key and value, written the usual way for each format.
const assign: Record<Format, (key: string, value: string) => string> = {
  kubernetes: (key, value) => `kind: Pod\nenv:\n  - name: ${key}\n    value: '${value}'`,
  dockerfile: (key, value) => `FROM alpine\nENV ${key}='${value}'`,
  terraform: (key, value) => `resource "a" "b" {\n  ${key} = "${value}"\n}`,
  "github-actions": (key, value) => `on: push\nenv:\n  ${key}: "${value}"`,
};
const run = (script: string) =>
  `on: push\njobs:\n  a:\n    steps:\n      - run: |\n${script.replace(/^/gm, "          ")}`;

const fetchMock = vi.fn();
const originalFetch = global.fetch;
const logged: unknown[][] = [];
let client = 0;

beforeEach(() => {
  vi.stubEnv("ANTHROPIC_API_KEY", "fake-key-for-tests");
  vi.stubEnv("AI_EXPLAIN_MODEL", "test-model");
  logged.length = 0;
  for (const method of ["log", "info", "warn", "error", "debug"] as const) {
    vi.spyOn(console, method).mockImplementation((...args) => void logged.push(args));
  }
  for (const stream of [process.stdout, process.stderr]) {
    vi.spyOn(stream, "write").mockImplementation((chunk) => Boolean(logged.push([String(chunk)])));
  }
  fetchMock.mockReset().mockImplementation(async () => new Response("{}", { status: 500 }));
  global.fetch = fetchMock;
});

afterEach(() => {
  global.fetch = originalFetch;
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

async function send(format: Format, content: string) {
  client += 1;
  const { post, body } = routes[format];
  const response = await post(
    new NextRequest("http://localhost/api/ai", {
      method: "POST",
      headers: { "x-forwarded-for": `reproduction-${client}` },
      body: JSON.stringify(body(content)),
    })
  );
  return { status: response.status, text: await response.text() };
}

async function expectBlocked(format: Format, content: string) {
  const { status, text } = await send(format, content);
  const label = `${format}: ${content}`;
  expect(fetchMock, label).toHaveBeenCalledTimes(0);
  expect(status, label).toBe(400);
  expect(text, label).toContain("credential-shaped");
  expect(text + JSON.stringify(logged), label).not.toMatch(/hunter2|hun\.ter2|R9h|Sup3r|horse|4829103847|ecret123|ssw0rd/);
}

async function expectSent(format: Format, content: string) {
  fetchMock.mockClear();
  await send(format, content);
  expect(fetchMock, `${format}: ${content}`).toHaveBeenCalled();
}

describe("credential names the key rules did not know", () => {
  const NAMES = [
    "DBPASS", "MYSQL_ROOTPASS", "userpass", "dbpwd", "keypass", "storepass", "AUTH", "AUTH_HEADER", "BEARER", "JWT",
    "CREDS", "DB_CREDS", "KEY", "HMAC", "LICENSE", "PSW", "SLACK_WEBHOOK", "CONNECTION_STRING", "DSN", "COOKIE", "PIN",
    "JIRA_KEY", "OKTA_KEY", "MAPS_KEY", "credz", "SVC_ACCOUNT", "AUTHORIZATION", "DBPASS_PROD",
  ];
  it.each(NAMES)("blocks %s in every format", async (name) => {
    for (const format of FORMATS) await expectBlocked(format, assign[format](name, S));
  });
});

describe("names that only describe a credential", () => {
  const NAMES = [
    "password_hash", "password_file", "existing_secret", "token_ttl", "secret_id", "token_id", "secret_name",
    "password_version", "secret_label", "password_hint", "token_issuer", "secret_reference", "password_digest",
    "token_fingerprint", "api_key_id", "secret_path", "max_tokens", "http_tokens",
  ];
  it.each(NAMES)("blocks a credential under %s", async (name) => {
    for (const value of [S, BCRYPT, "Sup3rSecretValue!"]) {
      for (const format of FORMATS) {
        await expectBlocked(format, assign[format](name, value));
        await expectBlocked(format, assign[format](name.toUpperCase(), value));
      }
      await expectBlocked("terraform", `variable "${name}" {\n  default = "${value}"\n}`);
    }
  });

  it.each([
    ["GOOGLE_APPLICATION_CREDENTIALS", "/secrets/key.json"], ["token_ttl", "3600"], ["TOKEN_TTL", "1h30m"], ["password_length", "24"], ["PASSWORD_FILE", "/run/secrets/db"],
    ["secret_name", "prod/db/password"], ["existing_secret", "postgres-credentials"], ["http_tokens", "required"],
    ["max_tokens", "4096"], ["token_url", "https://auth.example.com/oauth/token"], ["token_type", "Bearer"],
    ["password_version", "AWSCURRENT"], ["password_hint", "The usual place for shared accounts"], ["AUTH", "none"],
    ["secret_arn", "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-a1B2c3"], ["auth_header", "X-Auth-Token"],
    ["password_hash_algorithm", "sha256"], ["CACHE_KEY", "v1-node-modules"], ["token_issuer", "https://auth.example.com"],
  ])("still sends %s = %s", async (name, value) => {
    for (const format of FORMATS) await expectSent(format, assign[format](name, value));
  });
});

describe("maps and lists of credentials", () => {
  it.each<[Format, string]>([
    ["terraform", `passwords = { "admin user" = "${S}" }`],
    ["terraform", `passwords = { "a@b.c" = "${S}" }`],
    ["terraform", `passwords = { (var.x) = "${S}" }`],
    ["terraform", `passwords = { for k in var.x : k => "${S}" }`],
    ["terraform", `passwords = { name = "${S}" }`],
    ["terraform", `x = <<EOF\n{"tokens": ["${S}"]}\nEOF`],
    ["dockerfile", `FROM alpine\nENV C='{"tokens": ["${S}"]}'`],
    ["terraform", `variable "x" {\n  sensitive = true\n  default = { a = "${S}" }\n}`],
    ["terraform", `variable "x" {\n  sensitive = true\n  default = ["${S}"]\n}`],
    ["kubernetes", `kind: Pod\npasswords:\n  type: ${S}`],
    ["kubernetes", `kind: Pod\npasswords:\n  name: ${S}`],
    ["kubernetes", `kind: Pod\nsecrets:\n  location: ${S}`],
    ["kubernetes", `kind: SecretList\nitems:\n  - data:\n      x: aHVudGVyMg==`],
  ])("blocks (%s) %s", expectBlocked);
});

describe("Terraform expressions and blocks", () => {
  it.each([
    `password = replace(var.x, "a", "${S}")`,
    `password = join("${S}", ["", ""])`,
    `password = "${S}" == "" ? null : var.x`,
    `password = file("${S}")`,
    `password /* c */ = "${S}"`,
    `password = /* c */ "${S}"`,
    `password = # c\n  "${S}"`,
    `output "password" {\n  value = "${S}"\n}`,
    `resource "aws_ssm_parameter" "x" {\n  type  = "SecureString"\n  name  = "/app/x"\n  value = "${S}"\n}`,
    `resource "kubernetes_secret" "x" {\n  data = {\n    config = "${S}"\n  }\n}`,
    `x = <<EOF\npassword: |\n  \${X}\n  ${S}\nEOF`,
    `variable "dbpass" {\n  default = "${S}"\n}`,
  ])("blocks %s", (content) => expectBlocked("terraform", content));
});

describe("command lines, headers, and files", () => {
  it.each<[Format, string]>([
    ...[
      `keytool -storepass ${S}`, `git clone https://${S}@github.com/a/b`, `curl -H 'Authorization: ${S}' https://x`,
      `curl -H 'Authorization: ApiKey ${S}' https://x`, `curl --oauth2-bearer ${S} https://x`, `az login -u x -p ${S}`,
      `useradd -p ${S} bob`, `htpasswd -b f admin ${S}`, `openssl x -passin pass:${S}`, `PASSWORD+=${S}`,
      `PASSWORDS[0]=${S} ./x`, `PASSWORDS[admin]=${S} ./x`, `redis-server --requirepass ${S}`, `echo ${S} > password.txt`,
    ].flatMap((command): [Format, string][] => [
      ["dockerfile", `FROM alpine\nRUN ${command}`],
      ["github-actions", run(command)],
    ]),
    ["dockerfile", `FROM alpine\nCMD ["redis-cli","-a","${S}"]`],
    ["kubernetes", `kind: Pod\ncommand: [redis-cli]\nargs: ["-a", "${S}"]`],
    ["kubernetes", `kind: Pod\nargs: ["--requirepass", "${S}"]`],
    ["kubernetes", `kind: Pod\nhttpHeaders:\n  - name: Authorization\n    value: Bearer ${S}`],
    ["kubernetes", `kind: ConfigMap\ndata:\n  nginx.conf: |\n    proxy_set_header Authorization "Bearer ${S}";`],
    ["kubernetes", `kind: ConfigMap\ndata:\n  redis.conf: |\n    requirepass ${S}`],
    ["kubernetes", `kind: ConfigMap\ndata:\n  app.ini: |\n    [db]\n    password ${S}`],
    ["kubernetes", `kind: ConfigMap\ndata:\n  a.xml: <password>${S}</password>`],
    ["kubernetes", `kind: ConfigMap\ndata:\n  a.xml: <add key="DbPassword" value="${S}" />`],
    ["kubernetes", `kind: ConfigMap\ndata:\n  pgpass: localhost:5432:db:user:${S}`],
    ["kubernetes", `kind: ConfigMap\ndata:\n  password.txt: ${S}`],
    ["kubernetes", `kind: ConfigMap\ndata:\n  wp.php: |\n    define('DB_PASSWORD', '${S}');`],
    ["kubernetes", `kind: ConfigMap\ndata:\n  a.sql: |\n    CREATE USER app IDENTIFIED BY '${S}';`],
    ["kubernetes", `kind: ConfigMap\ndata:\n  a.sql: |\n    ALTER USER app WITH PASSWORD '${S}';`],
    ["kubernetes", `kind: ConfigMap\ndata:\n  users.acl: |\n    user app on >${S} ~* +@all`],
    ["terraform", `resource "helm_release" "x" {\n  set_sensitive {\n    name  = "a.b"\n    value = "${S}"\n  }\n}`],
    ["github-actions", run(`[Environment]::SetEnvironmentVariable('PASSWORD','${S}')`)],
    ["github-actions", run(`ConvertTo-SecureString '${S}' -AsPlainText -Force`)],
    ["github-actions", run(`cat <<EOF | docker login --password-stdin\n${S}\nEOF`)],
    ["github-actions", run(`echo "PASSWORD<<EOF" >> $GITHUB_ENV\necho "${S}" >> $GITHUB_ENV\necho EOF >> $GITHUB_ENV`)],
    ["github-actions", run(`echo "::add-mask::${S}"`)],
    ...[
      `mongosh -u a -p ${S}`, `sqlcmd -S x -U sa -P ${S}`, `twine upload -u a -p ${S} dist/app.whl`, `zip -P ${S} a b`,
      `rabbitmqctl add_user a ${S}`, `vault login ${S}`, `snyk auth ${S}`, `dotnet nuget push x -k ${S}`,
      `smbpasswd -s a <<< "${S}"`, `echo "${S}" | sudo -S ls`, `conan user -p ${S} a`,
      `aws ssm put-parameter --name /a/b --value ${S} --type SecureString`,
    ].map((command): [Format, string] => ["github-actions", run(command)]),
    ["kubernetes", `kind: ConfigMap\ndata:\n  a.xml: |\n    <property name="password">${S}</property>`],
    ["kubernetes", `kind: ConfigMap\ndata:\n  a.java: |\n    config.setPassword("${S}");`],
    ["kubernetes", `kind: ConfigMap\ndata:\n  ldap.conf: |\n    bindpw ${S}`],
    ["kubernetes", `kind: SealedSecret\nspec:\n  template:\n    stringData:\n      x: ${S}`],
    ["terraform", `password = trimspace(<<EOF\n${S}\nEOF\n)`],
    ["terraform", `resource "vault_kv_secret_v2" "x" {\n  data_json = jsonencode({ foo = "${S}" })\n}`],
    ["terraform", `resource "vault_generic_secret" "x" {\n  data_json = <<EOT\n{"foo": "${S}"}\nEOT\n}`],
  ])("blocks (%s) %s", expectBlocked);

  it.each<[Format, string]>([
    ["github-actions", run("aws ecr get-login-password | docker login --username AWS --password-stdin 1234.dkr.ecr.us-east-1.amazonaws.com")],
    ["github-actions", run('curl -H "Authorization: Bearer $TOKEN" https://example.com')],
    ["github-actions", run("docker run -u node -p 8080:80 app\nsudo -u app mkdir -p data\npsql -U app -p 5432\nvault login -method=oidc\nvault login $TOKEN")],
    ["terraform", 'resource "vault_generic_secret" "x" {\n  data_json = <<EOT\n{"foo": "${var.foo}"}\nEOT\n}'],
    ["terraform", 'resource "vault_kv_secret_v2" "x" {\n  data_json = jsonencode({ foo = var.foo })\n}'],
    ["kubernetes", 'kind: ConfigMap\ndata:\n  a.py: |\n    connect(get_secret("prod/token"))'],
    ["github-actions", run("git clone https://${TOKEN}@github.com/a/b && git clone ssh://git@github.com/a/b")],
    ["github-actions", run('echo "::add-mask::$TOKEN"\necho "$TOKEN" > token.txt')],
    ["kubernetes", "kind: ConfigMap\ndata:\n  nginx.conf: |\n    proxy_pass http://app:8080;\n    proxy_set_header Authorization $http_authorization;"],
  ])("still sends (%s) %s", expectSent);
});

describe("GitHub Actions expressions", () => {
  const env = (expression: string) => `on: push\nenv:\n  PASSWORD: \${{ ${expression} }}`;
  it.each([
    `join('${S}', '')`, `secrets.A || 'it''s${S}'`, `case(inputs.a, '${S}', secrets.B)`, S, `'${S}' == '' && 'x' || secrets.A`,
    `fromJSON('{"prod":"${S}"}')[inputs.env]`, `secrets.A || '${S}'`,
  ])("blocks %s", (expression) => expectBlocked("github-actions", env(expression)));

  it.each([
    "secrets.DB_PASSWORD", "secrets[format('{0}_PASSWORD', inputs.env)]", "github.ref == 'refs/heads/main' && secrets.A || secrets.B",
    "contains(github.ref, 'release') && secrets.A || secrets.B", "steps.vault.outputs.password",
  ])("still sends %s", (expression) => expectSent("github-actions", env(expression)));
});

// Docker runs nothing in ENV, ARG, or LABEL, so $(...) and `...` there are
// literal text, however much they look like a command. In RUN they are run.
describe("command substitution in ENV and RUN", () => {
  const SUBSTITUTIONS = ["$(cat /run/secrets/token)", "`cat /run/secrets/token`", "$(vault print token)"];

  it.each(SUBSTITUTIONS)("blocks %s in ENV, ARG, and LABEL", async (value) => {
    for (const instruction of ["ENV", "ARG", "LABEL", "ONBUILD ENV"]) {
      await expectBlocked("dockerfile", `FROM alpine\n${instruction} TOKEN=${value}`);
      await expectBlocked("dockerfile", `FROM alpine\n${instruction} TOKEN="${value}"`);
    }
    await expectBlocked("dockerfile", `FROM alpine\nENV TOKEN ${value}`);
    await expectBlocked("dockerfile", `FROM alpine\nENV A=1 \\\n\n  TOKEN=${value}`);
    await expectBlocked("dockerfile", `FROM alpine\nENV A=1 \\\n# comment\n  TOKEN=${value}`);
  });

  it.each(SUBSTITUTIONS)("sends %s in RUN", async (value) => {
    await expectSent("dockerfile", `FROM alpine\nRUN export TOKEN="${value}" && ./build`);
  });

  it("blocks one in a file written with COPY <<EOF, which is not run either", async () => {
    await expectBlocked("dockerfile", "FROM alpine\nCOPY <<EOF /app/.env\nTOKEN=$(cat /run/secrets/token)\nEOF");
    await expectSent("dockerfile", "FROM alpine\nCOPY <<EOF /app/.env\nTOKEN=$TOKEN\nEOF\nRUN TOKEN=$(cat /run/secrets/token) ./x");
  });

  it("blocks a disguised value after a continued, empty line", () =>
    expectBlocked("dockerfile", "FROM alpine\nENV A=1 \\\n\n PASSWORD=$(hun.ter2)"));
});

const configMap = (content: string) => `kind: ConfigMap\ndata:\n  application.yml: |\n${content.replace(/^/gm, "    ")}`;
const PIN = "4829103847";

describe("fallbacks inside references", () => {
  it.each<[Format, string]>([
    ["kubernetes", configMap(`spring:\n  datasource:\n    password: \${DB_PASSWORD:${S}}`)],
    ["kubernetes", configMap(`spring.datasource.password=\${DB_PASSWORD:${S}}`)],
    ["kubernetes", configMap(`password: \${db.password:${S}}`)],
    ["kubernetes", configMap(`password: \${env:X:-${S}}`)],
    ["kubernetes", configMap(`password: \${env:X, '${S}'}`)],
    ["kubernetes", configMap(`password: \${A:\${B:${S}}}`)],
    ["kubernetes", configMap(`password: \${DB_PASSWORD:${PIN}}`)],
    ["kubernetes", `kind: Pod\nenv:\n  - name: DB_PASSWORD\n    value: "\${DB_PASSWORD:${S}}"`],
    ["github-actions", `on: push\nenv:\n  DB_PASSWORD: \${DB_PASSWORD:${S}}`],
    ["dockerfile", `FROM alpine\nENV DB_PASSWORD='\${DB:${S}}'`],
    ["terraform", `x = <<EOF\npassword: $\${DB_PASSWORD:${S}}\nEOF`],
    ["terraform", `password = coalesce(var.password, ${PIN})`],
    ["terraform", `password = var.p != null ? var.p : ${PIN}`],
    ["terraform", `password = "\${coalesce(var.password, ${PIN})}"`],
    ["terraform", `password = tostring(${PIN})`],
    ["github-actions", `on: push\nenv:\n  DB_PASSWORD: \${{ secrets.X || ${PIN} }}`],
    ["kubernetes", configMap(`password: {{ .Values.dbPassword | default ${PIN} }}`)],
    // Only the key says that this is a credential.
    ["kubernetes", configMap(`password: {{ .Values.db | default "${S}" }}`)],
    ["kubernetes", configMap(`password: {{ .Values.db | default ${PIN} }}`)],
    ["kubernetes", configMap(`password: {{ default ${PIN} .Values.dbPassword }}`)],
    ["kubernetes", configMap(`password: {{ .Values.dbPassword | default "${S}" }}`)],
    ["kubernetes", configMap(`password: {{ db_password | default('${S}') }}`)],
  ])("blocks (%s) %s", expectBlocked);

  it.each<[Format, string]>([
    ["github-actions", `on: push\nenv:\n  APP_VALUE: \${{ secrets.DB_PASSWORD || '${S}' }}`],
    ["github-actions", `on: push\nenv:\n  APP_VALUE: \${{ secrets['DB_PASSWORD'] || '${S}' }}`],
    ["github-actions", `on: push\nenv:\n  APP_VALUE: \${{ secrets.DB_PASSWORD || ${PIN} }}`],
    ["github-actions", run(`./deploy \${{ secrets.DB_PASSWORD || '${S}' }}`)],
    ["github-actions", run(`./deploy \${DB_PASSWORD:-${S}}`)],
    ["github-actions", run(`./deploy \${DB_PASSWORD-"${S}"}`)],
    ["dockerfile", `FROM alpine\nCMD ./run "\${DB_PASSWORD:-${S}}"`],
    ["dockerfile", `FROM alpine\nRUN ./run \${DB_PASSWORD:+${S}}`],
    ["kubernetes", `kind: Pod\nenv:\n  - name: APP_VALUE\n    value: \${DB_PASSWORD:-${S}}`],
    ["kubernetes", configMap(`app_value: {{ .Values.dbPassword | default "${S}" }}`)],
    ["kubernetes", configMap(`app_value: {{ .Values.dbPassword | default ${PIN} }}`)],
    ["terraform", `app_value = coalesce(var.db_password, "${S}")`],
    ["terraform", `app_value = coalesce(var.db_password, ${PIN})`],
    ["terraform", `app_value = try(var.db_password, "${S}")`],
    ["terraform", `app_value = lookup(var.settings, "db_password", "${S}")`],
    ["terraform", `app_value = var.db_password != null ? var.db_password : "${S}"`],
    ["github-actions", `on: push\nenv:\n  APP_VALUE: \${{ secrets.DB_PASSWORD == '' && '${S}' || secrets.DB_PASSWORD }}`],
    ["terraform", `app_value = var.db_password != null ? (var.db_password) : "${S}"`],
    ["terraform", `app_value = compact([var.db_password, "${S}"])[0]`],
    ["terraform", `app_value = var.db_password == "" ? "${S}" : var.db_password`],
  ])("blocks one for a credential under a plain name (%s) %s", expectBlocked);

  it.each<[Format, string]>([
    ["kubernetes", configMap("password: ${DB_PASSWORD}\nother:\n  password: ${db.password:}\n  token: ${env:TOKEN}")],
    ["kubernetes", configMap("password: {{ .Values.dbPassword }}\ntoken: {{ randAlphaNum 32 | quote }}")],
    ["kubernetes", configMap('password: {{ .Values.dbPassword | default "" }}\nport: {{ .Values.port | default 8080 }}')],
    ["github-actions", run('./x ${DB_PASSWORD:?message} "${TOKEN:-}" ${TOKEN:+--token "$TOKEN"} ${TOKEN_TTL:-3600} ${LOG_LEVEL:-debug1234}')],
    ["github-actions", run('[ -z "${TOKEN:+x}" ] && ./x ${TOKEN:-$OTHER_TOKEN} ${SSH_KEY:-$HOME/.ssh/id_rsa} "${TOKEN#Bearer }" "${TOKEN:0:8}"')],
    ["github-actions", "on: push\nenv:\n  A: ${{ secrets.X }}\n  B: ${{ secrets.TOKEN != '' && 'deploy-it' || 'skip-it' }}\n  C: ${{ secrets.AWS_REGION || 'us-east-1' }}"],
    ["github-actions", "on: push\nenv:\n  A: ${{ secrets.A_TOKEN || github.token }}\n  B: ${{ inputs.retries || 3 }}\n  C: ${{ format('Bearer {0}', secrets.TOKEN || secrets.OTHER) }}"],
    ["terraform", 'password = coalesce(var.password, random_password.db[0].result)\nport = coalesce(var.port, 5432)'],
    ["terraform", "password = substr(random_password.db.result, 0, 16)\nsecret = [for k, v in var.secrets : v][0]"],
    ["terraform", "x = <<EOF\nTOKEN=$(aws ecr get-login-password)\nEOF"],
    ["kubernetes", configMap('secretName: {{ .Values.existingSecret | default (printf "%s-secret" .Release.Name) }}')],
    ["terraform", "secret_string = jsonencode({\n  username = var.user # the login\n  password = var.password\n  port     = 5432\n})"],
    ["terraform", 'x = var.password != "" ? "with-auth" : "no-auth"\ny = try(var.db_password, null)'],
  ])("still sends (%s) %s", expectSent);
});

describe("output of command substitutions", () => {
  it.each([
    `DB_PASSWORD=$(cat /run/secrets/db || echo ${S})`,
    `DB_PASSWORD="$(cat /run/secrets/db 2>/dev/null || echo '${S}')"`,
    `DB_PASSWORD=$(true; printf '%s' ${S})`,
    `DB_PASSWORD=$(if x; then y; else echo ${S}; fi)`,
    `DB_PASSWORD=$(echo ${S} 2>/dev/null)`,
    `DB_PASSWORD=\`echo ${S}\``,
    `DB_PASSWORD=\`cat /run/secrets/db || echo ${S}\``,
    `DB_PASSWORD=$(/bin/echo ${S})`,
    `DB_PASSWORD=$(python -c 'print("${S}")')`,
    `DB_PASSWORD=$(base64 -d <<< ${S})`,
  ])("blocks %s", async (command) => {
    await expectBlocked("github-actions", run(command));
    await expectBlocked("dockerfile", `FROM alpine\nRUN ${command} ./x`);
  });

  it.each([
    "DB_PASSWORD=$(cat /run/secrets/db)",
    "DB_PASSWORD=`cat /run/secrets/db`",
    'DB_PASSWORD=$(cat /run/secrets/db || echo "")',
    "DB_PASSWORD=$(cat /run/secrets/db || echo $FALLBACK)",
    "DB_PASSWORD=$(cat /run/secrets/db || { echo 'could not read it' >&2; exit 1; })",
    "DB_PASSWORD=$(aws secretsmanager get-secret-value --secret-id prod/db --query SecretString --output text | jq -r .password)",
    "DB_PASSWORD=$(echo $ENCODED | base64 -d)",
  ])("still sends %s", async (command) => {
    await expectSent("github-actions", run(command));
    await expectSent("dockerfile", `FROM alpine\nRUN ${command} ./x`);
  });
});

describe("escaped dollar signs and wrapped values", () => {
  it.each([
    "ENV PASSWORD=\\$ecret123!", 'ENV PASSWORD="\\$ecret123!"', "ENV PASSWORD \\$ecret123!", "ARG PASSWORD=\\$ecret123",
    "ENV PASSWORD=\\${ecret123}", "ENV A=1 PASSWORD=\\$ecret123", "RUN PASSWORD=\\$ecret123! ./x",
  ])("blocks the literal %s", (instruction) => expectBlocked("dockerfile", `FROM alpine\n${instruction}`));

  // Unescaped, or after an escaped backslash, it is a variable.
  it.each(["ENV PASSWORD=$db_password", 'ENV PASSWORD="${db_password}"', "ENV PASSWORD=\\\\$db_password", 'RUN sh -c "PASSWORD=\\$PASSWORD ./x"'])(
    "still sends the variable %s", (instruction) => expectSent("dockerfile", `FROM alpine\n${instruction}`));

  it.each(["${P@ssw0rd2024!}", "${P@ssword!}", "${P#ssw0rd2024}", "${2024P@ssw0rd}"])("blocks %s", async (value) => {
    for (const format of FORMATS) await expectBlocked(format, assign[format]("DB_PASSWORD", value));
  });
});

describe("every pair on a line, and values behind comments", () => {
  it.each<[Format, string]>([
    ["dockerfile", `FROM alpine\nRUN echo token type: basic, the password ${S}`],
    ["dockerfile", `FROM alpine\nRUN ./x token $TOKEN password ${S}`],
    ["terraform", `dbpass = # comment\n  "${S}"`],
    ["terraform", `passwd /* comment */ = "${S}"`],
    ["terraform", `dbpass = /* one\n  two */ "${S}"`],
  ])("blocks (%s) %s", expectBlocked);
});

// What the analyzers flag and the routes still send: each value is syntax or
// metadata rather than a credential, and a credential in its place is refused.
describe("exceptions to what the analyzers report", () => {
  const flagged: Record<string, (text: string) => unknown[]> = {
    dockerfile: findInDockerfile, terraform: findInTerraform, "github-actions": findInWorkflow,
  };
  it.each<[string, Format, string, string]>([
    ["a reference", "github-actions", "env:\n  GITHUB_TOKEN: ${{ github.token }}", `env:\n  GITHUB_TOKEN: \${{ github.token || '${S}' }}`],
    ["a reference", "terraform", 'password = "op://prod/db/password"', `password = "op://${S}/x"`],
    ["a reference", "terraform", "password = coalesce(var.a, var.b)", `password = coalesce(var.a, "${S}")`],
    ["a comparison", "terraform", "count = var.db_password == null ? 1 : 0", `count = var.db_password == "${S}" ? 1 : 0`],
    ["metadata", "terraform", 'token_ttl = "3600"', `token_ttl = "${S}"`],
    ["metadata", "dockerfile", "FROM alpine\nENV SECRET_NAME=prod-database", `FROM alpine\nENV SECRET_NAME=${S}`],
    ["a permission", "github-actions", 'permissions:\n  id-token: "write"', `permissions:\n  id-token: "${S}"`],
    ["a file name", "dockerfile", "FROM alpine\nCOPY credentials /root/.aws/", `FROM alpine\nCOPY credentials ${S}`],
    ["an image tag", "dockerfile", "FROM registry/token:1.2.3-alpine", `FROM alpine\nRUN ./x token:${S}`],
    ["a variable that is read", "dockerfile", "FROM alpine\nRUN ./x $TOKEN https://example.com", `FROM alpine\nRUN ./x $TOKEN ${S}`],
    ["the next assignment", "dockerfile", "FROM alpine\nRUN ./x token OUTPUT=build/out", `FROM alpine\nRUN ./x token OUTPUT=${S}`],
    ["a BuildKit id", "dockerfile", "FROM alpine\nRUN --mount=type=secret,id=token ./install", `FROM alpine\nRUN ./x token ${S}`],
    ["the next flag", "dockerfile", "FROM alpine\nRUN ./x --reset-password --verbose", `FROM alpine\nRUN ./x --reset-password ${S}`],
  ])("%s (%s): sends %s", async (_why, format, safe, unsafe) => {
    expect(flagged[format](safe).length, safe).toBeGreaterThan(0);
    await expectSent(format, safe);
    fetchMock.mockClear();
    logged.length = 0;
    await expectBlocked(format, unsafe);
  });
});

describe("logs when the provider fails", () => {
  const content: Record<Format, string> = {
    kubernetes: "kind: Pod\nmetadata:\n  name: marker-content", dockerfile: "FROM marker-content",
    terraform: 'name = "marker-content"', "github-actions": "on: push\nname: marker-content",
  };
  it.each(FORMATS)("holds nothing of a %s request", async (format) => {
    const failures = [
      async () => new Response("marker-content", { status: 500 }),
      async () => new Response("marker-content", { status: 200 }),
      async () => { throw new Error("marker-content"); },
    ];
    for (const failure of failures) {
      fetchMock.mockReset().mockImplementation(failure);
      const { status, text } = await send(format, content[format]);
      expect(fetchMock).toHaveBeenCalled();
      expect(status).toBe(502);
      expect(logged.length).toBeGreaterThan(0);
      expect(text + logged.flat().map((entry) => (typeof entry === "string" ? entry : JSON.stringify(entry))).join()).not.toContain("marker-content");
      expect(JSON.stringify(logged)).not.toContain(finding.description);
    }
  });
});

describe("references that stay supported", () => {
  it.each<[Format, string]>([
    ["terraform", "password = var.db_password"],
    ["terraform", "password = random_password.db.result"],
    ["terraform", 'password = data.aws_secretsmanager_secret_version.db.secret_string'],
    ["terraform", 'password = file("${path.module}/password.txt")'],
    ["terraform", 'password = var.env == "prod" ? var.a : var.b'],
    ["terraform", 'output "password" {\n  value     = random_password.db.result\n  sensitive = true\n}'],
    ["terraform", 'resource "aws_secretsmanager_secret_version" "db" {\n  secret_id     = aws_secretsmanager_secret.db.id\n  secret_string = random_password.db.result\n}'],
    ["kubernetes", "kind: Pod\nenv:\n  - name: DB_PASSWORD\n    valueFrom:\n      secretKeyRef:\n        name: db\n        key: password"],
    ["dockerfile", 'FROM alpine\nARG TOKEN\nENV TOKEN="${TOKEN}"\nRUN --mount=type=secret,id=token TOKEN=$(cat /run/secrets/token) ./x'],
    ["github-actions", "on: push\npermissions:\n  id-token: write\nenv:\n  GITHUB_TOKEN: ${{ github.token }}\n  TOKEN: ${{ secrets.TOKEN }}"],
  ])("sends (%s) %s", expectSent);
});
