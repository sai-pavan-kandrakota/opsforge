// Ways to write a credential down other than a plain KEY=value, each with
// harmless counterparts that have to be sent. All through the real routes.
import { describe, it } from "vitest";

import {
  CREDENTIALS,
  expectAccepted,
  expectRefused,
  Format,
  FORMATS,
  mockProvider,
  withContent,
} from "./routeHarness.testdata";

mockProvider();

const indent = (text: string, by: number) => text.replace(/^(?=.)/gm, " ".repeat(by));
const configMap = (text: string) => `kind: ConfigMap\ndata:\n  app.conf: |\n${indent(text, 4)}`;
const script = (text: string) => `on: push\njobs:\n  a:\n    steps:\n      - run: |\n${indent(text, 10)}`;
// Text in some other language, where each format would have it.
const EMBED: Record<Format, (text: string) => string> = {
  kubernetes: configMap,
  dockerfile: (text) => `FROM alpine\nRUN <<EOF\n${text}\nEOF`,
  terraform: (text) => `resource "a" "b" {\n  user_data = <<EOF\n${text}\nEOF\n}`,
  "github-actions": script,
};

// "@@" in a template stands for the credential.
async function refuses(format: Format, template: string, credentials = CREDENTIALS) {
  for (const credential of credentials) {
    await expectRefused(format, withContent(format, template.replaceAll("@@", () => credential)), credential);
  }
}
const refusesEverywhere = async (text: string) => {
  for (const format of FORMATS) await refuses(format, EMBED[format](text));
};
const sendsEverywhere = async (text: string) => {
  for (const format of FORMATS) await expectAccepted(format, EMBED[format](text));
};

describe("credentials stated in a sentence", () => {
  it.each([
    "# The admin password is @@", "# Password for the admin user is @@.", "# DB_PASSWORD was changed to @@",
    "# the api key is `@@` (rotate)", "# password (prod) = @@", "# admin password @@", "# Default password: @@",
    "# creds: admin/@@", "# use @@ as the admin password", "# @@ is the root password", "echo 'Your password is @@'",
    "// the access token -> @@", '# the password must be "@@"', "# my password's @@",
  ])("refuses %s", refusesEverywhere);

  it.each<[Format, string]>([
    ["terraform", 'variable "x" {\n  description = "DB password, currently @@"\n}'],
    ["kubernetes", "kind: Pod\nmetadata:\n  annotations:\n    note: The admin password is @@"],
    ["dockerfile", 'FROM alpine\nLABEL note="default password is @@"'],
    ["github-actions", "on: push\nenv:\n  NOTE: the token is @@"],
  ])("refuses it in a value (%s) %s", (format, template) => refuses(format, template));

  it.each(["# password: see @@", "# token: stored in vault, or use @@", "# password: from @@"])(
    "refuses one among directions to it: %s",
    async (text) => {
      for (const format of FORMATS) await refuses(format, EMBED[format](text), ["xK9mPq2vLw8zRt", "Winter2026!"]);
    }
  );

  it("refuses a readable one that ends the sentence", async () => {
    const text = "# The admin password is @@";
    for (const format of FORMATS) await refuses(format, EMBED[format](text), ["monkey-dragon", "swordfish"]);
  });

  it.each([
    "# The admin password is read from Vault", "# The password is required", "# token is valid for 3600 seconds",
    "# the credential's identifier", "# the secret is stored in AWS Secrets Manager", "# password must be at least 12 characters",
    "# password must be 8-32 characters", "# The API key is optional.", "# password is SHA256 hashed",
    "# the token is base64-encoded", "# DB_PASSWORD is set to $DB_PASSWORD", "# The password is in /run/secrets/db",
    "# secrets: see docs/secrets.md", "# the password is <password>", "# The token type is JWT",
    "# login via oauth2/google", "# api key v2 is deprecated",
  ])("sends %s", sendsEverywhere);
});

describe("credentials in program code", () => {
  it.each([
    "$config['password'] = '@@';", "$cfg['db']['password'] = '@@';", 'os.environ["DB_PASSWORD"] = "@@"',
    "process.env['DB_PASSWORD'] = '@@';", "config[:password] = '@@'", "const p = process.env.DB_PASSWORD || '@@';",
    "const p = process.env['DB_PASSWORD'] ?? '@@';", "p = os.getenv('DB_PASSWORD') or '@@'",
    "$p = getenv('DB_PASSWORD') ?: '@@';", "p = os.environ['DB_PASSWORD'] if 'DB_PASSWORD' in os.environ else '@@'",
    "p = process.env.DB_PASSWORD ? process.env.DB_PASSWORD : '@@'",
    'p = Optional.ofNullable(System.getenv("DB_PASSWORD")).orElse("@@");',
    'let p = env::var("DB_PASSWORD").unwrap_or_else(|_| "@@".into());', "p = ENV.fetch('DB_PASSWORD') { '@@' }",
  ])("refuses %s", refusesEverywhere);

  // The value is code, as in the safe cases below, but holds the credential.
  it.each([
    "password = config.get('password', '@@')", "password = os.environ.get('DB_PASSWORD', default='@@')",
    "password = str('@@')", "token = getToken('@@')", "token = base64.b64decode('@@')",
    "password = process.env.DB_PASSWORD || '@@'", "password = settings['@@']",
  ])("refuses %s", async (text) => {
    for (const format of FORMATS) await refuses(format, EMBED[format](text), ["xK9mPq2vLw8zRt", "Winter2026!"]);
  });

  it.each([
    "DB_PASSWORD = os.environ['DB_PASSWORD']", "DB_PASSWORD = os.environ.get('DB_PASSWORD', '')",
    'password = os.getenv("DB_PASSWORD") or None', "const token = process.env.API_TOKEN;",
    "const token = process.env.API_TOKEN ?? '';", "const token = await getToken(user);",
    "password = request.form['password']", "token := newToken()", 'String password = System.getenv("DB_PASSWORD");',
    "$config['password'] = getenv('DB_PASSWORD');", "password = settings.DB_PASSWORD",
    'password = getpass.getpass("Enter your password: ")', "const name = process.env.APP_NAME || 'example-app1';",
    "fetch(url, { credentials: init.credentials ?? 'same-origin' })",
  ])("sends %s", sendsEverywhere);
});

describe("connection strings without a scheme", () => {
  const GO = "app:@@@tcp(db:3306)/app";
  it.each<[Format, string]>([
    ["kubernetes", `kind: Pod\nenv:\n  - name: DATABASE_URL\n    value: "${GO}"`],
    ["dockerfile", `FROM alpine\nENV DATABASE_URL="${GO}"`],
    ["terraform", `database_url = "${GO}"`],
    ["github-actions", `on: push\nenv:\n  DATABASE_URL: ${GO}`],
  ])("refuses (%s) %s", (format, template) => refuses(format, template));

  it.each([
    "app:@@@unix(/tmp/mysql.sock)/db", "url=jdbc:oracle:thin:app/@@@db:1521/x", "url=jdbc:oracle:oci:app/@@@db",
  ])("refuses %s", refusesEverywhere);

  it.each([
    'dsn="app:${DB_PASSWORD}@tcp(db:3306)/app"', "dsn = fmt.Sprintf('%s:%s@tcp(%s)/%s', user, pass, host, name)",
    "url=jdbc:oracle:thin:@//db:1521/x", "url=jdbc:oracle:thin:app/${DB_PASSWORD}@db:1521/x",
    "url = 'postgres://%s:%s@%s/app'",
  ])("sends %s", sendsEverywhere);
});

describe("webhooks and token formats", () => {
  const id = (length: number) => "xK9mPq2vLw8zRtYb4NcJ7hGfDs3aQeW6uTiO1".repeat(4).slice(0, length);
  const hex = (length: number) =>
    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".repeat(3).slice(0, length);
  const pem = (type: string) => Buffer.from(`-----BEGIN ${type}-----\n${id(60)}`).toString("base64");

  it.each([
    ["Discord webhook", "https://discord.com/api/webhooks/112233445566778899/", id(68)],
    ["Telegram bot URL", "https://api.telegram.org/bot123456789:", `AA${id(33)}`],
    ["Telegram token", "123456789:", `AA${id(33)}`],
    ["Teams webhook", "https://acme.webhook.office.com/webhookb2/11111111-2222-3333-4444-555555555555/IncomingWebhook/", hex(32)],
    ["Databricks token", "", `dapi${hex(32)}`],
    ["Grafana token", "", `glsa_${id(32)}_${hex(8)}`],
    ["Docker Hub token", "", `dckr_pat_${id(27)}`],
    ["PyPI token", "", `pypi-AgEIcHlwaS5vcmc${id(60)}`],
    ["Shopify token", "", `shpat_${hex(32)}`],
    ["Atlassian token", "", `ATATT3xFfGF0${id(60)}`],
    ["HCP Terraform token", "", `${id(14)}.atlasv1.${id(60)}`],
    ["Microsoft Entra secret", "", `abc8Q~${id(34)}`],
    ["bcrypt hash", "users: admin:", `$2y$05$${id(53)}`],
    ["base64 RSA key", "", pem("RSA PRIVATE KEY")],
    ["base64 PKCS8 key", "", pem("PRIVATE KEY")],
    ["base64 EC key", "", pem("EC PRIVATE KEY")],
    ["base64 OpenSSH key", "", pem("OPENSSH PRIVATE KEY")],
    ["Mailgun key next to its name", "mailgun ", `key-${hex(32)}`],
    ["Twilio key next to its name", "twilio ", `SK${hex(32)}`],
  ])("refuses a %s", async (_name, prefix, token) => {
    for (const format of FORMATS) await refuses(format, EMBED[format](`./notify '${prefix}@@'`), [token]);
  });

  it.each([
    "curl https://discord.com/api/webhooks/$WEBHOOK_ID/$WEBHOOK_TOKEN",
    "curl https://api.telegram.org/bot$BOT_TOKEN/sendMessage", "see https://discord.com/api/webhooks",
    `cache key-${hex(32)}`, `image@sha256:${hex(64)}`, `commit ${hex(40)}`, pem("CERTIFICATE"),
  ])("sends %s", sendsEverywhere);
});

describe("more than one candidate on a line, and values on the next", () => {
  it.each([
    "<server><id>a</id><password>@@</password></server>", "<password>\n  @@\n</password>",
    "<ns:password type='x'>@@</ns:password>", "<Password><![CDATA[@@]]></Password>",
    '<property name="user">a</property><property name="password">@@</property>',
    "<property>\n  <name>db.password</name>\n  <value>@@</value>\n</property>",
    'c.setUser("a"); c.setPassword("@@");', "echo a > user.txt; echo @@ > password.txt",
    "echo hi; echo @@ | docker login --password-stdin",
  ])("refuses %s", refusesEverywhere);

  it.each([
    "<server><id>a</id><password>${env.PW}</password></server>", "<password>\n  ${db.password}\n</password>",
    'c.setUser("a"); c.setPassword(password);', "<username>app</username><password></password>",
    "# run with -e DB_PASSWORD=<password>",
  ])("sends %s", sendsEverywhere);
});

describe("continued lines", () => {
  it.each<[Format, string]>([
    ["dockerfile", "FROM alpine\nENV DB_PASSWORD=\\\n@@"],
    ["dockerfile", "FROM alpine\nENV A=1 \\\n  DB_PASSWORD=\\\n@@"],
    ["dockerfile", 'FROM alpine\nENV DB_PASSWORD="\\\n@@"'],
    ["dockerfile", "FROM alpine\nENV DB_PASSWORD=\\\n# a comment\n@@"],
    ["dockerfile", "FROM alpine\nENV DB_PASS\\\nWORD=@@"],
    ["dockerfile", "FROM alpine\nRUN ./x --password=\\\n@@"],
    ["dockerfile", "# escape=`\nFROM alpine\nENV DB_PASSWORD=`\n@@"],
    ["github-actions", script("DB_PASSWORD=\\\n@@ ./x")],
    ["github-actions", script("./x --token=\\\n@@")],
    ["terraform", EMBED.terraform("DB_PASSWORD=\\\n@@ ./x")],
    ["kubernetes", configMap("DB_PASSWORD=\\\n@@ ./x")],
  ])("refuses (%s) %s", (format, template) => refuses(format, template));

  it.each<[Format, string]>([
    ["dockerfile", "FROM alpine\nENV DB_PASSWORD=\\\n$PW"],
    ["dockerfile", "FROM alpine\nRUN TOKEN= \\\n  ./x"],
    ["dockerfile", 'FROM alpine\nRUN ./x --password "$PW" \\\n  --verbose'],
    ["github-actions", script("./x --token=\\\n$TOKEN \\\n  --region us-east-1")],
  ])("sends (%s) %s", expectAccepted);
});

describe("commands that take a credential", () => {
  it.each([
    "vault kv put secret/app value=@@", "vault kv patch secret/app a=$A key=@@", "vault write secret/app foo=@@",
    "echo @@ | gh secret set FOO", "gh secret set FOO <<< @@", "gh secret set FOO --body @@",
    "kubectl create secret generic a --from-literal=a=$A --from-literal=b=@@",
    "kubectl create secret generic a --from-literal config=@@", "mysql -u root -p@@ app", "mysqldump -p@@ app",
    "ldapsearch -x -D cn=admin -w @@", "aws configure set aws_session_token @@", "set -gx DB_PASSWORD @@",
    "jq -n --arg password @@ '{}'", "ngrok config add-authtoken @@", "consul kv put app/password @@",
    "mysqladmin -u root password @@", 'echo -e "@@\\n@@" | passwd root', "redis-cli CONFIG SET requirepass @@",
    "redis-cli AUTH @@", "fly secrets set A=$A FOO=@@", "sed -i 's/DB_PASSWORD_PLACEHOLDER/@@/' x",
    "./x /password:@@", "openssl enc -aes-256-cbc -k @@", "7z x -p@@ a.7z", "git config --global user.password @@",
    "poetry config http-basic.x user @@", "sqlplus app/@@@db",
  ])("refuses %s", async (command) => {
    const credentials = ["xK9mPq2vLw8zRt", "Winter2026!", "monkey-dragon"];
    await refuses("github-actions", script(command), credentials);
    await refuses("dockerfile", `FROM alpine\nRUN ${command}`, credentials);
    await refuses("terraform", EMBED.terraform(command), credentials);
  });

  it.each([
    "vault kv put secret/app value=$VALUE username=app", "vault write auth/approle/role/x token_ttl=1h policies=default",
    'echo "$X" | gh secret set FOO', "gh secret set FOO < token.txt", "gh secret list",
    'kubectl create secret generic a --from-literal=a="$A" --from-file=b=b.txt', 'mysql -u root -p"$PW" app',
    "mysql -u root -P 3306 app", 'ldapsearch -x -D cn=admin -w "$PW"', "aws configure set region us-east-1",
    "set -euxo pipefail", "jq -r --arg token \"$TOKEN\" '.x'", "passwd -l app", "echo y | cryptsetup isLuks x",
    "sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin no/' x",
    "sed -i 's/^#PasswordAuthentication yes/PasswordAuthentication no/' x",
    'sed -i "s/DB_PASSWORD_PLACEHOLDER/$DB_PASSWORD/" x', "docker run -v /secret:ro -v /token:/token app",
    'openssl enc -aes-256-cbc -k "$KEY"',
  ])("sends %s", sendsEverywhere);
});

describe("comparisons and generated secrets", () => {
  it.each([
    'if [ "$TOKEN" = "@@" ]; then x; fi', "if [[ $TOKEN == @@ ]]; then x; fi", 'test "${TOKEN:-}" = @@ && x',
    "if password == '@@': x()", "if (req.headers['x-api-key'] !== '@@') x();", 'if ("@@".equals(password)) {}',
    'if (password.equals("@@")) {}', "if hmac.compare_digest(token, '@@'): x()", 'case "$TOKEN" in "@@") x;; esac',
  ])("refuses %s", refusesEverywhere);

  it.each<[Format, string]>([
    ["github-actions", "on: push\njobs:\n  a:\n    if: ${{ inputs.token == '@@' }}"],
    ["terraform", 'x = "@@" == var.db_password ? 1 : 0'],
    ["terraform", 'x = nonsensitive(var.db_password) == "@@"'],
    ["kubernetes", "kind: Kustomization\nsecretGenerator:\n  - name: x\n    literals:\n      - config=@@"],
    ["kubernetes", "kind: Kustomization\nsecretGenerator:\n  - name: x\n    literals: [user=app, 'key=@@']"],
  ])("refuses (%s) %s", (format, template) => refuses(format, template));

  it.each([
    'if [ "$TOKEN" = "" ] || [ -z "$TOKEN" ]; then x; fi', "if [[ $TOKEN == null || $TOKEN == ghp_* ]]; then x; fi",
    "if token == other_token: x()", 'if (typeof token === "string") {}', '[ "$PASSWORD" = "$PASSWORD_CONFIRM" ]',
    "if (event.key === 'Escape') x();", "if grant_type == 'password': x()",
  ])("sends %s", sendsEverywhere);

  it.each<[Format, string]>([
    ["kubernetes", "kind: Kustomization\nsecretGenerator:\n  - name: x\n    literals:\n      - username=app\n      - config=$(CONFIG)\n    files: [tls.crt]"],
    ["terraform", 'x = var.auth_type == "basic" ? 1 : 0'],
    ["github-actions", "on: push\njobs:\n  a:\n    if: ${{ secrets.TOKEN != '' && inputs.token == 'default' }}"],
  ])("sends (%s) %s", expectAccepted);
});

// Each of these is found by one rule only, so that losing it is noticed.
describe("rules that nothing else backs up", () => {
  const FAR = `note: '${"a ".repeat(130)}'`;
  it.each<[string, Format, string]>([
    ["gh secret set --body", "github-actions", script("gh secret set FOO --body @@")],
    ["gh secret set -b", "dockerfile", "FROM alpine\nRUN gh secret set FOO -b @@"],
    ["kubectl --from-literal", "github-actions", script("kubectl create secret generic a --from-literal=config=@@")],
    ["mysql -p", "github-actions", script("mysql -h db -p@@ app")],
    [".pgpass", "kubernetes", "kind: ConfigMap\ndata:\n  hosts: |\n    db.internal:5432:app:app:@@"],
    [".pgpass, second entry", "dockerfile", "FROM alpine\nRUN printf '%s' 'a:5432:b:c:$X d:5432:e:f:@@' > hosts"],
    ["a flag in a YAML list", "kubernetes", "kind: Pod\nargs:\n  - --db-password # the login\n  - '@@'"],
    ["a flag in any YAML list", "kubernetes", "kind: Values\nextraArgs:\n  - --db-password # the login\n  - '@@'"],
    ["a flag before a comment", "github-actions", "on: push\nenv:\n  x:\n    - --token\n    # the bot's\n    - '@@'"],
    ["npm set", "github-actions", script("npm set _authToken @@ --global")],
    ["a bare comparison, as reported", "dockerfile", "FROM alpine\nRUN awk token==@@"],
    ["an aliased flag", "kubernetes", "kind: Pod\nx: &flag --db-password\nargs: [*flag, '@@']"],
    ["a value far from its name", "kubernetes", configMap(`- name: DB_PASSWORD\n  ${FAR}\n  value: @@`)],
    ["a name far from its value", "terraform", EMBED.terraform(`- value: @@\n  ${FAR}\n  name: DB_PASSWORD`)],
  ])("%s (%s)", (_rule, format, template) => refuses(format, template));
});

describe("safe configuration that used to be refused", () => {
  const SEALED = `AgBy3i4OJSWK+PiTySYZZA9rO43cGDEq8hTgkWqLz${"4kRtYb".repeat(20)}==`;
  const annotation = (value: string) =>
    `kind: Ingress\nmetadata:\n  annotations:\n    nginx.ingress.kubernetes.io/auth-type: basic\n    nginx.ingress.kubernetes.io/auth-secret: ${value}`;
  const sealed = (entry: string) => `kind: SealedSecret\nspec:\n  encryptedData:\n    ${entry}`;

  it.each<[string, Format, string, string]>([
    ["SealedSecret", "kubernetes", sealed(`password: ${SEALED}\n    token: "${SEALED}"`), sealed("password: @@")],
    [
      "SealedSecret template", "kubernetes",
      sealed(`password: ${SEALED}\n  template:\n    metadata:\n      name: db`),
      sealed(`a: ${SEALED}\n  template:\n    stringData:\n      x: @@`),
    ],
    ["nginx auth-secret", "kubernetes", annotation("basic-auth"), annotation("@@")],
    [
      "Cognito units", "terraform",
      'resource "aws_cognito_user_pool_client" "x" {\n  access_token_validity = 60\n  token_validity_units {\n    access_token = "minutes"\n    refresh_token = "days"\n  }\n}',
      'resource "a" "x" {\n  token_validity_units {\n    access_token = "@@"\n  }\n}',
    ],
    ["Cognito units on one line", "terraform", 'token_validity_units { access_token = "minutes" }', 'access_token = "@@"'],
    [
      "kubernetes_secret with a user name", "terraform",
      'resource "kubernetes_secret" "x" {\n  data = {\n    username = "app"\n    password = var.db_password\n  }\n}',
      'resource "kubernetes_secret" "x" {\n  data = {\n    username = "app"\n    config = "@@"\n  }\n}',
    ],
    [
      "Rails' dummy key", "dockerfile",
      "FROM rails\nRUN SECRET_KEY_BASE_DUMMY=1 ./bin/rails assets:precompile",
      "FROM rails\nRUN SECRET_KEY_BASE_DUMMY=@@ ./bin/rails assets:precompile",
    ],
    [
      "URL in a heredoc", "terraform",
      EMBED.terraform("TOKEN=$(curl -s -X PUT http://169.254.169.254/latest/api/token)\ncurl -H \"X-aws-ec2-metadata-token: $TOKEN\" http://169.254.169.254/"),
      EMBED.terraform("TOKEN=$(curl -s http://x || echo @@)"),
    ],
    [
      "commands in a heredoc", "terraform",
      EMBED.terraform("curl -fsSL https://get.docker.com | sh # install\nexport DB_PASSWORD=$(aws ssm get-parameter --name /app/db --query Parameter.Value)"),
      EMBED.terraform("curl https://x # a comment\nexport DB_PASSWORD=@@"),
    ],
    [
      "Terraform lookups", "terraform",
      'password = jsondecode(data.aws_secretsmanager_secret_version.db.secret_string)["password"]\nsecret_arn = aws_secretsmanager_secret.db.arn',
      'password = jsondecode("@@")["password"]',
    ],
  ])("sends %s, but not a credential in its place", async (_name, format, safe, unsafe) => {
    await expectAccepted(format, safe);
    await refuses(format, unsafe);
  });
});
