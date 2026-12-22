import type { RotationProviderDescriptor, RotationProviderOption } from './types.js';

/**
 * The rotation template catalog (docs/feature/10-more-rotation-providers.md): one descriptor per
 * executor, served by `GET /rotation/providers`. Kept in this package so the server and the
 * Gateway's vendored copy carry the same list; a test checks that every registered executor has
 * exactly one descriptor here.
 */

// Relative: the docs are served under /docs on the same origin as the app (self-hosted too).
const DOCS = '/docs/integrations/rotation-providers/';

const opt = (
  name: string,
  description: string,
  extra: Partial<Omit<RotationProviderOption, 'name' | 'description'>> = {}
): RotationProviderOption => ({ name, description, required: false, secret: false, ...extra });

const role = (what = 'Role') => opt('role', `${what} to rotate (default: the username in the connection string).`);
const adminConn = opt(
  'adminConnString',
  'Connect with these credentials instead of the value being rotated (e.g. a superuser).',
  { secret: true }
);
const newPassword = opt('newPassword', 'Use this password instead of a random one (one-off rotations only).', {
  secret: true,
  adHocOnly: true,
});

const jsonSchema = (required: string[], optional: string[] = []): Record<string, unknown> => ({
  type: 'object',
  required,
  properties: Object.fromEntries([...required, ...optional].map(f => [f, { type: 'string' }])),
});

const base = {
  supportsExecute: true,
  gatewayCapable: true,
  minIntervalMinutes: 60,
} as const;

export const ROTATION_PROVIDER_DESCRIPTORS: RotationProviderDescriptor[] = [
  {
    ...base,
    name: 'postgres',
    displayName: 'PostgreSQL (single role)',
    category: 'database',
    description: "Changes a role's password in place with ALTER ROLE ... WITH PASSWORD. Hard cutover.",
    valueFormat: { kind: 'connection-string', example: 'postgres://app:password@db.example.com:5432/app' },
    options: [role(), adminConn, newPassword],
    previousCredential: 'cutover',
    supportsRetire: false,
    docsUrl: `${DOCS}#postgres`,
  },
  {
    ...base,
    name: 'postgres-dual-role',
    displayName: 'PostgreSQL (two alternating roles)',
    category: 'database',
    description:
      'Zero-downtime PostgreSQL rotation: two roles with identical grants (app_a/app_b) take turns ' +
      'being the live login. Retire sets the outgoing role NOLOGIN.',
    valueFormat: { kind: 'connection-string', example: 'postgres://app_a:password@db.example.com:5432/app' },
    options: [
      opt('role', 'Live role (default: the username in the connection string).'),
      opt('roleA', 'First role of the pair, when the roles are not named <name>_a/<name>_b.'),
      opt('roleB', 'Second role of the pair (required with roleA).'),
      opt('createMissingRole', '"true" to create the counterpart role on the first rotation.'),
      adminConn,
      newPassword,
    ],
    previousCredential: 'retained',
    supportsRetire: true,
    docsUrl: `${DOCS}#postgres-dual-role`,
  },
  {
    ...base,
    name: 'mysql',
    displayName: 'MySQL',
    category: 'database',
    description:
      'ALTER USER ... RETAIN CURRENT PASSWORD (MySQL 8.0.14+ with APPLICATION_PASSWORD_ADMIN); ' +
      'falls back to a cutover otherwise. Retire runs DISCARD OLD PASSWORD.',
    valueFormat: { kind: 'connection-string', example: 'mysql://app:password@db.example.com:3306/app' },
    options: [role('User'), opt('host', "The account's host part (default %)."), adminConn, newPassword],
    previousCredential: 'depends',
    supportsRetire: true,
    docsUrl: `${DOCS}#mysql`,
  },
  {
    ...base,
    name: 'redis',
    displayName: 'Redis (ACL user)',
    category: 'database',
    description: 'Adds a new password with ACL SETUSER (Redis 6+); retire removes the old one.',
    valueFormat: { kind: 'connection-string', example: 'rediss://app:password@redis.example.com:6379' },
    options: [role('ACL user'), adminConn, newPassword],
    previousCredential: 'retained',
    supportsRetire: true,
    docsUrl: `${DOCS}#redis`,
  },
  {
    ...base,
    name: 'sqlserver',
    displayName: 'Microsoft SQL Server',
    category: 'database',
    description: "Changes a login's password with ALTER LOGIN. Hard cutover.",
    valueFormat: { kind: 'connection-string', example: 'mssql://app:password@sql.example.com:1433/app' },
    options: [
      role('Login'),
      adminConn,
      newPassword,
      opt('encrypt', '"false" to disable TLS (default true).'),
      opt('trustServerCertificate', '"true" to skip certificate validation (self-signed targets).'),
    ],
    previousCredential: 'cutover',
    supportsRetire: false,
    docsUrl: `${DOCS}#sqlserver`,
  },
  {
    ...base,
    name: 'mongodb-atlas',
    displayName: 'MongoDB Atlas database user',
    category: 'database',
    description: "Changes an Atlas database user's password through the Atlas Admin API. Hard cutover.",
    valueFormat: { kind: 'connection-string', example: 'mongodb+srv://app:password@cluster0.example.mongodb.net/app' },
    options: [
      opt('groupId', 'Atlas project id.', { required: true }),
      opt('apiPublicKey', 'Atlas API key pair, public half.', { required: true }),
      opt('apiPrivateKey', 'Atlas API key pair, private half.', { required: true, secret: true }),
      opt('username', 'Database user (default: the username in the connection string).'),
      opt('databaseName', 'Auth database (default admin).'),
      newPassword,
    ],
    previousCredential: 'cutover',
    supportsRetire: false,
    docsUrl: `${DOCS}#mongodb-atlas`,
  },
  {
    ...base,
    name: 'aws-iam',
    displayName: 'AWS IAM access key',
    category: 'cloud-iam',
    description: 'Creates and verifies a new access key; retire deletes the old one. Self-service.',
    valueFormat: {
      kind: 'json',
      jsonSchema: jsonSchema(['accessKeyId', 'secretAccessKey']),
      example: '{"accessKeyId":"AKIA...","secretAccessKey":"..."}',
    },
    options: [opt('region', 'Region for the IAM calls (default us-east-1).')],
    previousCredential: 'retained',
    supportsRetire: true,
    docsUrl: `${DOCS}#aws-iam`,
  },
  {
    ...base,
    name: 'gcp-service-account',
    displayName: 'GCP service account key',
    category: 'cloud-iam',
    description: 'Creates and verifies a new service account key; retire deletes the old one. Self-service.',
    valueFormat: { kind: 'json', example: '{"type":"service_account","project_id":"...","private_key_id":"...", ...}' },
    options: [],
    previousCredential: 'retained',
    supportsRetire: true,
    docsUrl: `${DOCS}#gcp-service-account`,
  },
  {
    ...base,
    name: 'azure-service-principal',
    displayName: 'Azure service principal secret',
    category: 'cloud-iam',
    description: 'Adds a client secret with Microsoft Graph addPassword; retire removes the old one.',
    valueFormat: {
      kind: 'json',
      jsonSchema: jsonSchema(['tenantId', 'clientId', 'clientSecret', 'objectId']),
      example: '{"tenantId":"...","clientId":"...","clientSecret":"...","objectId":"..."}',
    },
    options: [
      opt('name', 'Display name for the new secret.'),
      opt('previousKeyId', 'keyId of the secret to remove (required for retire).', { retireOnly: true }),
    ],
    previousCredential: 'retained',
    supportsRetire: true,
    docsUrl: `${DOCS}#azure-service-principal`,
  },
  {
    ...base,
    name: 'generic-webhook',
    displayName: 'Generic webhook',
    category: 'custom',
    description: 'POSTs a signed new value to your endpoint, which applies it to the target system.',
    valueFormat: { kind: 'raw', example: 'any value' },
    options: [
      opt('endpoint', 'Your HTTPS endpoint.', { required: true }),
      opt('secret', 'HMAC secret signing the request (x-vaultic-signature).', { secret: true }),
      opt('newValue', 'Use this value instead of a random one (one-off rotations only).', {
        secret: true,
        adHocOnly: true,
      }),
    ],
    previousCredential: 'depends',
    supportsRetire: true,
    docsUrl: `${DOCS}#generic-webhook`,
  },
  {
    ...base,
    name: 'cloudflare',
    displayName: 'Cloudflare API token',
    category: 'saas-api-key',
    description: "Rolls an API token's value in place. Hard cutover.",
    valueFormat: {
      kind: 'json',
      jsonSchema: jsonSchema(['tokenId', 'value']),
      example: '{"tokenId":"...","value":"..."}',
    },
    options: [],
    previousCredential: 'cutover',
    supportsRetire: false,
    docsUrl: `${DOCS}#cloudflare`,
  },
  {
    ...base,
    name: 'gitlab',
    displayName: 'GitLab personal access token',
    category: 'source-control',
    description: 'Rotates a PAT with /personal_access_tokens/self/rotate. Hard cutover.',
    valueFormat: { kind: 'raw', example: 'glpat-...' },
    options: [
      opt('gitlabUrl', 'GitLab base URL (default https://gitlab.com).'),
      opt('expiresAt', 'Expiry of the new token (YYYY-MM-DD).', { adHocOnly: true }),
    ],
    previousCredential: 'cutover',
    supportsRetire: false,
    docsUrl: `${DOCS}#gitlab`,
  },
  {
    ...base,
    name: 'github-app-installation-token',
    displayName: 'GitHub App installation token',
    category: 'source-control',
    description:
      'Issues a GitHub App installation access token (valid one hour) signed with the app private ' +
      'key. Schedule it every 15–55 minutes; retire revokes the previous token early.',
    valueFormat: { kind: 'raw', example: 'ghs_...' },
    options: [
      opt('appId', 'GitHub App client ID or app ID (JWT issuer).', { required: true }),
      opt('installationId', 'Installation id (numeric).', { required: true }),
      opt('privateKeyPem', "The app's private key (PEM).", { required: true, secret: true }),
      opt('repositories', 'Comma-separated repository names to scope the token to.'),
      opt('permissions', 'JSON object of permissions, e.g. {"contents":"read"}.'),
      opt('apiUrl', 'GitHub Enterprise Server API URL (default https://api.github.com).'),
    ],
    previousCredential: 'retained',
    supportsRetire: true,
    minIntervalMinutes: 15,
    maxIntervalMinutes: 55,
    credentialLifetimeMinutes: 60,
    docsUrl: `${DOCS}#github-app-installation-token`,
  },
  {
    ...base,
    name: 'sendgrid',
    displayName: 'SendGrid API key',
    category: 'saas-api-key',
    description: 'Creates and verifies a new API key; retire deletes the old one. Self-service.',
    valueFormat: {
      kind: 'json',
      jsonSchema: jsonSchema(['apiKeyId', 'apiKey']),
      example: '{"apiKeyId":"...","apiKey":"SG...."}',
    },
    options: [opt('name', 'Name of the new key.')],
    previousCredential: 'retained',
    supportsRetire: true,
    docsUrl: `${DOCS}#sendgrid`,
  },
  {
    ...base,
    name: 'twilio',
    displayName: 'Twilio API key',
    category: 'saas-api-key',
    description: 'Creates and verifies a new API key; retire deletes the old one. Self-service.',
    valueFormat: {
      kind: 'json',
      jsonSchema: jsonSchema(['accountSid', 'apiKeySid', 'apiKeySecret']),
      example: '{"accountSid":"AC...","apiKeySid":"SK...","apiKeySecret":"..."}',
    },
    options: [opt('name', 'Friendly name of the new key.')],
    previousCredential: 'retained',
    supportsRetire: true,
    docsUrl: `${DOCS}#twilio`,
  },
  {
    ...base,
    name: 'openai-project-key',
    displayName: 'OpenAI project API key',
    category: 'saas-api-key',
    description:
      'Creates a project service account (its API key is returned once) with an admin key; retire ' +
      'deletes the previous service account.',
    valueFormat: {
      kind: 'json',
      jsonSchema: jsonSchema(['projectId', 'apiKey'], ['serviceAccountId']),
      example: '{"projectId":"proj_...","serviceAccountId":"svc_acct_...","apiKey":"sk-..."}',
    },
    options: [
      opt('adminKey', 'OpenAI organization admin key.', { required: true, secret: true }),
      opt('projectId', 'Project id, only when the current value is a bare key.'),
      opt('name', 'Name of the new service account.'),
      opt('expiresInSeconds', 'Expiry of the new key in seconds (max 31536000).'),
    ],
    previousCredential: 'retained',
    supportsRetire: true,
    docsUrl: `${DOCS}#openai-project-key`,
  },
  {
    ...base,
    name: 'anthropic-api-key',
    displayName: 'Anthropic API key (retire only)',
    category: 'saas-api-key',
    description:
      "Anthropic's Admin API cannot create keys. Rotate the value by hand with a key made in the " +
      'Console, then retire sets the previous key inactive.',
    valueFormat: {
      kind: 'json',
      jsonSchema: jsonSchema(['apiKeyId', 'apiKey']),
      example: '{"apiKeyId":"apikey_...","apiKey":"sk-ant-..."}',
    },
    options: [opt('adminKey', 'Anthropic Admin API key (sk-ant-admin...).', { required: true, secret: true })],
    previousCredential: 'none',
    supportsExecute: false,
    supportsRetire: true,
    docsUrl: `${DOCS}#anthropic-api-key`,
  },
  {
    ...base,
    name: 'openrouter-api-key',
    displayName: 'OpenRouter API key',
    category: 'saas-api-key',
    description: 'Creates a new key with a management key; retire deletes the old one.',
    valueFormat: {
      kind: 'json',
      jsonSchema: jsonSchema(['hash', 'key']),
      example: '{"hash":"<64-hex>","key":"sk-or-v1-..."}',
    },
    options: [
      opt('managementKey', 'OpenRouter management API key.', { required: true, secret: true }),
      opt('name', 'Name of the new key.'),
      opt('limit', 'Credit limit of the new key, in USD.'),
    ],
    previousCredential: 'retained',
    supportsRetire: true,
    docsUrl: `${DOCS}#openrouter-api-key`,
  },
  {
    ...base,
    name: 'datadog-api-key',
    displayName: 'Datadog API key',
    category: 'saas-api-key',
    description: 'Creates and verifies a new API key with an access token; retire deletes the old one.',
    valueFormat: {
      kind: 'json',
      jsonSchema: jsonSchema(['apiKeyId', 'apiKey']),
      example: '{"apiKeyId":"...","apiKey":"..."}',
    },
    options: [
      opt('accessToken', 'Personal or service access token with api_keys_write and api_keys_delete.', {
        required: true,
        secret: true,
      }),
      opt('site', 'Datadog site, e.g. datadoghq.eu (default datadoghq.com).'),
      opt('name', 'Name of the new key.'),
    ],
    previousCredential: 'retained',
    supportsRetire: true,
    docsUrl: `${DOCS}#datadog-api-key`,
  },
  {
    ...base,
    name: 'okta-client-secret',
    displayName: 'Okta OAuth client secret',
    category: 'identity',
    description:
      'Generates a second client secret for an Okta app (two can be active); retire deactivates and ' +
      'deletes the old one.',
    valueFormat: {
      kind: 'json',
      jsonSchema: jsonSchema(['clientId', 'clientSecret'], ['secretId']),
      example: '{"clientId":"0oa...","clientSecret":"...","secretId":"ocs..."}',
    },
    options: [
      opt('oktaDomain', 'Okta org URL, e.g. https://example.okta.com.', { required: true }),
      opt('appId', 'Okta app id.', { required: true }),
      opt('apiToken', 'Okta API token (SSWS).', { required: true, secret: true }),
    ],
    previousCredential: 'retained',
    supportsRetire: true,
    docsUrl: `${DOCS}#okta-client-secret`,
  },
  {
    ...base,
    name: 'npm',
    displayName: 'npm access token',
    category: 'registry',
    description: 'Creates a new registry token; retire revokes the old one.',
    valueFormat: {
      kind: 'json',
      jsonSchema: jsonSchema(['tokenKey', 'token']),
      example: '{"tokenKey":"...","token":"npm_..."}',
    },
    options: [
      opt('password', 'Account password (the registry re-confirms it).', { required: true, secret: true }),
      opt('readonly', '"true" for a read-only token.'),
      opt('registry', 'Registry URL (default registry.npmjs.org).'),
    ],
    previousCredential: 'retained',
    supportsRetire: true,
    docsUrl: `${DOCS}#npm`,
  },
  {
    ...base,
    name: 'docker-hub',
    displayName: 'Docker Hub access token',
    category: 'registry',
    description: 'Creates a new personal access token; retire deletes the old one.',
    valueFormat: {
      kind: 'json',
      jsonSchema: jsonSchema(['username', 'tokenUuid', 'token']),
      example: '{"username":"...","tokenUuid":"...","token":"dckr_pat_..."}',
    },
    options: [opt('label', 'Label of the new token.')],
    previousCredential: 'retained',
    supportsRetire: true,
    docsUrl: `${DOCS}#docker-hub`,
  },
];
