import { describe, expect, it } from "vitest";

import { describeEntry, describeKey, isCredentialKey } from "./credentialKeys";

describe("isCredentialKey", () => {
  it.each([
    // A credential word followed by an environment, number, version, or
    // anything else that does not make it metadata.
    "DB_PASSWORD_PROD", "PASSWORD_1", "DB_PASSWORD2", "API_KEY_STAGING", "API_KEY_2", "TOKEN_V2", "SECRET_KEY_BASE",
    "AUTH_TOKEN_DEV", "CLIENT_SECRET_OLD", "db_password_main", "dbPasswordProd", "db-password-prod", "DB_PASSWORD_ACME",
    // Names whose credential word is "key", "pat", "pass", "auth"
    "STRIPE_KEY", "GITHUB_PAT", "SSH_KEY", "APP_KEY", "NPM_AUTH", "_auth", "DB_PASS", "DB_PASS_PROD", "MYSQL_PWD",
    "JWT_KEY", "encryptionKey", "apikey", "myapikey", "ACCESS_KEY_ID", "AWS_ACCESS_KEY_ID_PROD", "AccountKey",
    // Already covered before
    "password", "PassWord", "dbpassword", "passphrase", "token", "my-secret", "credentials", "AWS_SECRET_ACCESS_KEY",
    "secret_string", "secretKey", "tokens", "secrets", "credentials_json",
    // Written together or abbreviated, and hashes, which can be cracked
    "DBPASS", "MYSQL_ROOTPASS", "userpass", "dbpwd", "keypass", "storepass", "requirepass", "CREDS", "DB_CREDS", "password_hash",
    "PASSWORD_DIGEST",
  ])("recognizes %s", (key) => {
    expect(isCredentialKey(key)).toBe(true);
  });

  it.each([
    "PASSWORD_FILE", "PASSWORD_FILE_PROD", "TOKEN_TTL", "secretName", "secretKeyRef", "clientSecretRef", "secretRef",
    "TOKEN_URL", "tokenExpirationSeconds", "password_length", "minimum_password_length", "token_type",
    "SECRET_ARN", "secret_id", "api_key_header", "private_key_path", "API_KEY_ID", "kms_master_key_id",
    "existingSecret", "imagePullSecrets", "http_tokens", "checksum/secret", "agent-inject-secret-config", "secretStore", "max_tokens",
    "master_user_secret_kms_key_id", "password_rotation_days", "credentialName", "bearerTokenFile", "secrets.yaml",
    // Contain the letters, not the word
    "tokenizer", "secretary", "passwordless", "secretsmanager", "tokenreviews", "compass", "bypass",
    // Ordinary keys
    "cache_key", "topologyKey", "public_key", "ssh_public_key", "sort_key", "key", "keyspace", "pass_rate", "PWD",
    "description", "name", "username",
  ])("does not recognize %s", (key) => {
    expect(isCredentialKey(key)).toBe(false);
  });

  it("is fast on a very long name", () => {
    const startedAt = performance.now();
    for (const unit of ["A", "Aa", "a1", "secret", "key", "_"]) isCredentialKey(unit.repeat(8000));
    expect(performance.now() - startedAt).toBeLessThan(500);
  });
});

describe("credential maps", () => {
  it("treats account details as harmless only where they belong", () => {
    expect(describeKey("passwords")?.map).toBe("strict");
    expect(describeKey("credentials")?.map).toBe("mixed");
    expect(describeKey("labels")).toBeNull();

    expect(describeEntry("username", "mixed")).not.toBeNull();
    expect(describeEntry("user", "strict")).toBeNull();
    expect(describeEntry("admin", "mixed")).toBeNull();
    expect(describeEntry("operator", "strict")).toBeNull();
    expect(describeEntry("description", "strict")).not.toBeNull();
    expect(describeEntry("password", "mixed")).toBeNull();
  });
});
