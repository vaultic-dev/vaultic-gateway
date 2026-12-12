import { BadRequest } from '../lib/errors.js';
import { apiCall, type ApiResult } from './api.js';
import {
  leaseExternalName,
  type DynamicSecretBaseInput,
  type DynamicSecretCreateInput,
  type DynamicSecretCreateResult,
  type DynamicSecretProvider,
  type DynamicSecretRenewInput,
  type DynamicSecretRevokeInput,
  type DynamicSecretSummary,
} from './types.js';

/**
 * Declarative provider: the admin describes the target's REST API as JSON and Vaultic replays
 * it. No code, no deploy — the way to support any system that has an HTTP API for creating and
 * deleting credentials.
 *
 *   settings = {
 *     create: { method, url, headers?, body?, okStatuses?, extract: { externalId?, value, expiresAt?, revocationData? } },
 *     revoke: { method, url, headers?, body?, okStatuses? },
 *     renew?: { ... }, test?: { ... }
 *   }
 *
 * Templates use `{{name}}`: `root.<field>` (root credential, never returned to callers),
 * `key`, `lease.id|name|ttlSeconds|expiresAt` (create), `externalId`, `revocationData` (revoke),
 * `externalId`, `newExpiresAt` (renew). In a URL, substituted values are percent-encoded and the
 * scheme+host must be literal; in headers CR/LF is refused; in JSON bodies values are placed
 * inside strings, so they can't change the body's structure. `extract` values are JSON paths
 * (`$.data.secret`) or literals/templates that may not reference `root.*`.
 */

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] as const;
type Method = (typeof METHODS)[number];
const PLACEHOLDER = /\{\{\s*([A-Za-z0-9_.]+)\s*\}\}/g;
const ROOT_VAR = /^root\.[A-Za-z0-9_]{1,40}$/;
const HEADER_NAME = /^[A-Za-z0-9-]{1,64}$/;
const FORBIDDEN_HEADERS = new Set(['host', 'content-length', 'connection', 'transfer-encoding']);
const PATH_REGEX = /^\$((\.[A-Za-z0-9_-]+|\[\d{1,4}\])+)$/;
const MAX_BODY_BYTES = 20_000;

type StepName = 'create' | 'renew' | 'revoke' | 'test';
const STEP_VARS: Record<StepName, string[]> = {
  create: ['key', 'lease.id', 'lease.name', 'lease.ttlSeconds', 'lease.expiresAt'],
  renew: ['key', 'externalId', 'newExpiresAt'],
  revoke: ['key', 'externalId', 'revocationData'],
  test: ['key'],
};

export type Extract = {
  externalId?: string;
  value?: Record<string, string>;
  expiresAt?: string;
  revocationData?: string;
};
export type Step = {
  method: Method;
  url: string;
  headers: Record<string, string>;
  body?: unknown;
  okStatuses?: number[];
  extract?: Extract;
};
export type HttpTemplateSettings = Partial<Record<StepName, Step>> & { create: Step; revoke: Step };

type Ctx = Record<string, string | number | undefined>;

function placeholders(s: string): string[] {
  return [...s.matchAll(PLACEHOLDER)].map(m => m[1]);
}

function assertVars(where: string, template: string, step: StepName, allowRoot: boolean): void {
  for (const v of placeholders(template)) {
    if (ROOT_VAR.test(v)) {
      if (!allowRoot) throw BadRequest(`${where}: {{${v}}} is not allowed here — root credentials are never returned to callers.`);
    } else if (!STEP_VARS[step].includes(v)) {
      throw BadRequest(`${where}: unknown placeholder {{${v}}}; ${step} accepts ${STEP_VARS[step].join(', ')}, root.<field>.`);
    }
  }
}

function walkStrings(v: unknown, fn: (s: string) => void, depth = 0): void {
  if (depth > 8) throw BadRequest('settings body is nested too deeply.');
  if (typeof v === 'string') fn(v);
  else if (Array.isArray(v)) v.forEach(x => walkStrings(x, fn, depth + 1));
  else if (v && typeof v === 'object') Object.values(v).forEach(x => walkStrings(x, fn, depth + 1));
}

function validateStep(name: StepName, raw: unknown): Step {
  const where = `settings.${name}`;
  const r = (raw ?? {}) as Record<string, unknown>;
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) throw BadRequest(`${where} must be an object.`);
  const method = (typeof r.method === 'string' ? r.method.toUpperCase() : '') as Method;
  if (!METHODS.includes(method)) throw BadRequest(`${where}.method must be one of ${METHODS.join(', ')}.`);

  if (typeof r.url !== 'string') throw BadRequest(`${where}.url is required.`);
  const m = /^(https?:\/\/)([^/?#]+)/.exec(r.url);
  if (!m || m[2].includes('{{') || m[2].includes('@')) {
    throw BadRequest(`${where}.url must start with a literal http(s)://host — placeholders are only allowed after the host.`);
  }
  assertVars(`${where}.url`, r.url, name, true);

  const headers: Record<string, string> = {};
  for (const [h, v] of Object.entries((r.headers ?? {}) as Record<string, unknown>)) {
    if (!HEADER_NAME.test(h) || FORBIDDEN_HEADERS.has(h.toLowerCase())) throw BadRequest(`${where}.headers: "${h}" is not allowed.`);
    if (typeof v !== 'string') throw BadRequest(`${where}.headers.${h} must be a string.`);
    assertVars(`${where}.headers.${h}`, v, name, true);
    headers[h] = v;
  }

  let body: unknown;
  if (r.body !== undefined) {
    if (method === 'GET') throw BadRequest(`${where}.body is not allowed with GET.`);
    if (JSON.stringify(r.body).length > MAX_BODY_BYTES) throw BadRequest(`${where}.body is too large.`);
    walkStrings(r.body, s => assertVars(`${where}.body`, s, name, true));
    body = r.body;
  }

  let okStatuses: number[] | undefined;
  if (r.okStatuses !== undefined) {
    if (!Array.isArray(r.okStatuses) || r.okStatuses.length === 0 || r.okStatuses.some(s => !Number.isInteger(s) || s < 100 || s > 599)) {
      throw BadRequest(`${where}.okStatuses must be a list of HTTP status codes.`);
    }
    okStatuses = r.okStatuses as number[];
  }

  let extract: Extract | undefined;
  if (name === 'create') {
    const e = (r.extract ?? {}) as Record<string, unknown>;
    extract = {};
    const pathOnly = (k: 'externalId' | 'expiresAt' | 'revocationData') => {
      if (e[k] === undefined) return;
      if (typeof e[k] !== 'string' || !PATH_REGEX.test(e[k] as string)) throw BadRequest(`${where}.extract.${k} must be a JSON path like $.data.id.`);
      extract![k] = e[k] as string;
    };
    pathOnly('externalId');
    pathOnly('expiresAt');
    pathOnly('revocationData');
    const value = e.value as Record<string, unknown> | undefined;
    if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length === 0 || Object.keys(value).length > 30) {
      throw BadRequest(`${where}.extract.value must map 1-30 output fields to JSON paths or templates.`);
    }
    extract.value = {};
    for (const [k, v] of Object.entries(value)) {
      if (!/^[A-Za-z0-9_]{1,60}$/.test(k)) throw BadRequest(`${where}.extract.value field "${k}" is invalid.`);
      if (typeof v !== 'string' || !v) throw BadRequest(`${where}.extract.value.${k} must be a non-empty string.`);
      if (v.startsWith('$') && !PATH_REGEX.test(v)) throw BadRequest(`${where}.extract.value.${k} is not a valid JSON path.`);
      if (!v.startsWith('$')) assertVars(`${where}.extract.value.${k}`, v, name, false);
      extract.value[k] = v;
    }
  } else if (r.extract !== undefined) {
    throw BadRequest(`${where}.extract is only valid on create.`);
  }

  return { method, url: r.url, headers, body, okStatuses, extract };
}

function renderString(template: string, ctx: Ctx, mode: 'raw' | 'url' | 'header'): string {
  return template.replace(PLACEHOLDER, (_m, name: string) => {
    const v = ctx[name];
    if (v === undefined || v === '') throw BadRequest(`Placeholder {{${name}}} has no value.`);
    const s = String(v);
    if (mode === 'header' && /[\r\n]/.test(s)) throw BadRequest(`Placeholder {{${name}}} contains a line break.`);
    return mode === 'url' ? encodeURIComponent(s) : s;
  });
}

function renderBody(v: unknown, ctx: Ctx): unknown {
  if (typeof v === 'string') {
    // a lone {{lease.ttlSeconds}} becomes a JSON number, for APIs that want one
    if (/^\{\{\s*lease\.ttlSeconds\s*\}\}$/.test(v) && typeof ctx['lease.ttlSeconds'] === 'number') return ctx['lease.ttlSeconds'];
    return renderString(v, ctx, 'raw');
  }
  if (Array.isArray(v)) return v.map(x => renderBody(x, ctx));
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, renderBody(x, ctx)]));
  return v;
}

function getPath(obj: unknown, path: string): unknown {
  let cur: unknown = obj;
  for (const m of path.slice(1).matchAll(/\.([A-Za-z0-9_-]+)|\[(\d+)\]/g)) {
    if (cur === null || typeof cur !== 'object') return undefined;
    cur = m[1] !== undefined ? (cur as Record<string, unknown>)[m[1]] : (cur as unknown[])[Number(m[2])];
  }
  return cur;
}

function scrub(text: string, input: DynamicSecretBaseInput): string {
  let out = text;
  for (const secret of Object.values(input.rootCredential)) {
    if (secret.length >= 4) out = out.split(secret).join('***');
  }
  return out.slice(0, 200);
}

function describe(res: ApiResult, input: DynamicSecretBaseInput): string {
  const b = res.body as Record<string, unknown> | string | null;
  let msg: unknown = typeof b === 'string' ? b : (b?.message ?? (b?.error as Record<string, unknown> | string | undefined));
  if (msg && typeof msg === 'object') msg = (msg as Record<string, unknown>).message;
  return `HTTP ${res.status}${typeof msg === 'string' && msg ? ` — ${scrub(msg, input)}` : ''}`;
}

async function run(
  input: DynamicSecretBaseInput,
  name: StepName,
  step: Step,
  ctx: Ctx
): Promise<ApiResult> {
  const label = `${name} request for "${input.key}"`;
  const full: Ctx = { key: input.key, ...ctx };
  for (const [k, v] of Object.entries(input.rootCredential)) full[`root.${k}`] = v;

  const m = /^(https?:\/\/[^/?#]+)(.*)$/s.exec(step.url)!;
  let url: string;
  const headers: Record<string, string> = {};
  let body: string | undefined;
  try {
    url = m[1] + renderString(m[2], full, 'url');
    for (const [h, v] of Object.entries(step.headers)) headers[h] = renderString(v, full, 'header');
    if (step.body !== undefined) {
      body = JSON.stringify(renderBody(step.body, full));
      if (!Object.keys(headers).some(h => h.toLowerCase() === 'content-type')) headers['content-type'] = 'application/json';
    }
  } catch (e) {
    throw BadRequest(`${label} could not be built: ${e instanceof Error ? scrub(e.message, input) : String(e)}`);
  }

  let res: ApiResult;
  try {
    res = await apiCall(label, url, { method: step.method, headers, body, guardHost: true });
  } catch (e) {
    throw BadRequest(scrub(e instanceof Error ? e.message : String(e), input));
  }
  const accepted = step.okStatuses ? step.okStatuses.includes(res.status) : res.ok;
  if (!accepted) throw BadRequest(`${label} failed: ${describe(res, input)}`);
  return res;
}

function asString(v: unknown): string | undefined {
  if (typeof v === 'string') return v || undefined;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  return undefined;
}

export const httpTemplateDynamicProvider: DynamicSecretProvider = {
  name: 'http-template',
  minTtlSeconds: 60,
  maxTtlSeconds: 365 * 24 * 3600,
  supportsRenew: settings => Boolean((settings as Partial<HttpTemplateSettings>).renew),

  validateSettings(raw: unknown): HttpTemplateSettings {
    const r = (raw ?? {}) as Record<string, unknown>;
    const out: Partial<HttpTemplateSettings> = {};
    for (const name of ['create', 'revoke'] as const) out[name] = validateStep(name, r[name]);
    for (const name of ['renew', 'test'] as const) if (r[name] !== undefined) out[name] = validateStep(name, r[name]);
    return out as HttpTemplateSettings;
  },

  validateRootCredential(raw: unknown) {
    const r = (raw ?? {}) as Record<string, unknown>;
    const entries = Object.entries(r);
    if (entries.length === 0 || entries.length > 10) throw BadRequest('Root credential must have 1-10 fields, e.g. { "apiToken": "..." }.');
    const out: Record<string, string> = {};
    for (const [k, v] of entries) {
      if (!/^[A-Za-z0-9_]{1,40}$/.test(k) || typeof v !== 'string' || !v) {
        throw BadRequest(`Root credential field "${k}" must be a non-empty string with a name of letters, digits or _.`);
      }
      out[k] = v;
    }
    return out;
  },

  async validateRoot(input: DynamicSecretBaseInput): Promise<DynamicSecretSummary> {
    const s = input.settings as unknown as HttpTemplateSettings;
    if (!s.test) return { summary: 'Settings are valid. No "test" step defined, so the API was not called.' };
    const res = await run(input, 'test', s.test, {});
    return { summary: `Test request succeeded (HTTP ${res.status})` };
  },

  async create(input: DynamicSecretCreateInput): Promise<DynamicSecretCreateResult> {
    const s = input.settings as unknown as HttpTemplateSettings;
    const name = leaseExternalName(input.key, input.leaseId);
    const leaseCtx: Ctx = {
      'lease.id': input.leaseId,
      'lease.name': name,
      'lease.ttlSeconds': input.ttlSeconds,
      'lease.expiresAt': input.expiresAt,
    };
    const res = await run(input, 'create', s.create, leaseCtx);
    const ex = s.create.extract!;
    const label = `create response for "${input.key}"`;

    const value: Record<string, string> = {};
    for (const [field, spec] of Object.entries(ex.value!)) {
      const v = spec.startsWith('$') ? asString(getPath(res.body, spec)) : renderString(spec, leaseCtx, 'raw');
      if (v === undefined) throw BadRequest(`The ${label} has no string at ${spec} (for value.${field}).`);
      value[field] = v;
    }
    let externalId = name;
    if (ex.externalId) {
      const v = asString(getPath(res.body, ex.externalId));
      if (!v || v.length > 512) throw BadRequest(`The ${label} has no usable id at ${ex.externalId}.`);
      externalId = v;
    }
    let expiresAt: string | undefined;
    if (ex.expiresAt) {
      const v = getPath(res.body, ex.expiresAt);
      const t = typeof v === 'number' ? (v < 1e11 ? v * 1000 : v) : Date.parse(String(v));
      if (!Number.isFinite(t)) throw BadRequest(`The ${label} has no valid date at ${ex.expiresAt}.`);
      expiresAt = new Date(t).toISOString();
    }
    let revocationData: string | undefined;
    if (ex.revocationData) {
      const v = getPath(res.body, ex.revocationData);
      revocationData = v === undefined ? undefined : typeof v === 'string' ? v : JSON.stringify(v);
    }
    return { externalId, value, revocationData, expiresAt };
  },

  async renew(input: DynamicSecretRenewInput): Promise<DynamicSecretSummary> {
    const s = input.settings as unknown as HttpTemplateSettings;
    if (!s.renew) throw BadRequest('This dynamic secret has no "renew" step; request a new lease instead.');
    await run(input, 'renew', s.renew, { externalId: input.externalId, newExpiresAt: input.newExpiresAt });
    return { summary: `Renewed "${input.externalId}" until ${input.newExpiresAt}` };
  },

  async revoke(input: DynamicSecretRevokeInput): Promise<DynamicSecretSummary> {
    const s = input.settings as unknown as HttpTemplateSettings;
    await run(input, 'revoke', s.revoke, { externalId: input.externalId, revocationData: input.revocationData });
    return { summary: `Revoked "${input.externalId}"` };
  },
};
