import { readFileSync } from 'node:fs';
import { createHash, timingSafeEqual } from 'node:crypto';
import { fetchDocument } from './fetch.js';

const catalogue = JSON.parse(readFileSync(new URL('../data/trust/rulebook-policies.v1.json', import.meta.url), 'utf8'));
const CATEGORY_ROLES = Object.freeze({ 'ITB-QES-approval': 'pid-provider', PID: 'pid-provider', QEAA: 'qeaa-provider', 'PuB-EAA': 'pub-eaa-provider', 'non-qualified-EAA': 'eaa-provider' });
const CATEGORY_VALUES = new Map([
  ['PID', 'PID'], ['QEAA', 'QEAA'], ['PuB-EAA', 'PuB-EAA'], ['PUB-EAA', 'PuB-EAA'], ['Pub-EAA', 'PuB-EAA'], ['PubEAA', 'PuB-EAA'],
  ['EAA', 'non-qualified-EAA'], ['non-qualified-EAA', 'non-qualified-EAA'],
  ['urn:etsi:esi:eaa:eu:qualified', 'QEAA'], ['urn:etsi:esi:eaa:eu:pub', 'PuB-EAA'], ['eaa:eu:non-qualified', 'non-qualified-EAA'],
]);
const CATEGORY_PATHS = [['category'], ['attestation_legal_category'], ['claimsByNamespace', 'org.etsi.01947201.010101', 'category']];

function fail(code, message) {
  const error = new Error(message);
  error.code = code;
  throw error;
}

function assertHttps(value) {
  let url;
  try { url = new URL(value); } catch { fail('VCT_METADATA_INVALID', 'VCT metadata location must be an HTTPS URL'); }
  if (url.protocol !== 'https:' || url.username || url.password || url.hash) fail('VCT_METADATA_INVALID', 'VCT metadata location must be an HTTPS URL without credentials or fragment');
}

function checkIntegrity(bytes, expected) {
  const match = typeof expected === 'string' && /^(sha256|sha384|sha512)-([A-Za-z0-9+/_-]+={0,2})$/.exec(expected);
  if (!match) fail('VCT_INTEGRITY_INVALID', 'Invalid or unsupported VCT integrity value');
  const actual = createHash(match[1]).update(bytes).digest();
  const wanted = Buffer.from(match[2], 'base64');
  if (wanted.length !== actual.length || !timingSafeEqual(wanted, actual)) fail('VCT_INTEGRITY_MISMATCH', 'VCT metadata integrity check failed');
}

function resolveCategory(policy, payload) {
  const paths = [...CATEGORY_PATHS, ...(policy.categoryPaths || [])];
  const values = paths.map((path) => path.reduce((value, key) => value?.[key], payload)).filter((value) => value !== undefined);
  const categories = values.map((value) => CATEGORY_VALUES.get(value));
  if (categories.some((value) => !value) || new Set(categories).size > 1) fail('RULEBOOK_CATEGORY_MISMATCH', 'Unknown or conflicting legal category claims');
  const category = categories[0] || policy.fixedCategory;
  if (!category) fail('RULEBOOK_CATEGORY_MISSING', 'This rulebook requires an instance legal category');
  if (!policy.categories.includes(category) || (policy.fixedCategory && policy.fixedCategory !== category)) fail('RULEBOOK_CATEGORY_MISMATCH', 'Credential category is not permitted by the local rulebook policy');
  return category;
}

function indexPolicies(policies) {
  if (policies.schemaVersion !== 1 || !policies.policySetVersion || !Array.isArray(policies.policies)) throw new Error('Unsupported rulebook policy catalogue');
  const byType = new Map();
  for (const policy of policies.policies) {
    validatePolicy(policy);
    for (const type of policy.types) {
      if (typeof type !== 'string' || byType.has(type)) throw new Error('Invalid or duplicate local rulebook type');
      byType.set(type, policy);
    }
  }
  return byType;
}

function validatePolicy(policy) {
  if (!policy.id || !policy.version || !Array.isArray(policy.types) || !policy.categories?.length) throw new Error('Invalid local rulebook policy');
  for (const category of policy.categories) {
    const mechanisms = category === 'non-qualified-EAA' ? ['rulebook-anchor-unavailable', 'vct-jwks'] : ['trusted-list'];
    if (!CATEGORY_ROLES[category] || !mechanisms.includes(policy.trustMechanisms?.[category])) throw new Error('Unsupported local rulebook trust mechanism');
    if (policy.trustMechanisms[category] === 'vct-jwks'
      && (!Array.isArray(policy.verifierJwks?.metadataPath) || !policy.verifierJwks.metadataPath.length
        || policy.verifierJwks.metadataPath.some((part) => typeof part !== 'string' || !part)
        || policy.verifierJwks.twoParty !== true)) throw new Error('Invalid JWKS rulebook policy');
  }
  if (policy.fixedCategory && !policy.categories.includes(policy.fixedCategory)) throw new Error('Invalid fixed rulebook category');
  if (!['store-unchecked', undefined].includes(policy.walletNonQualified)) throw new Error('Unsupported wallet rulebook policy');
}

function resolution(policy, payload, chain, policySetVersion) {
  const legalCategory = resolveCategory(policy, payload);
  return {
    policy: { id: policy.id, version: policy.version, policySetVersion, source: policy.source },
    legalCategory, role: CATEGORY_ROLES[legalCategory],
    mechanism: policy.trustMechanisms[legalCategory],
    walletStoreUnchecked: legalCategory === 'non-qualified-EAA' && policy.walletNonQualified === 'store-unchecked',
    chain,
    ...(policy.verifierJwks ? { verifierJwks: structuredClone(policy.verifierJwks) } : {}),
  };
}

async function retrieveMetadata(type, fetchMetadata) {
  let bytes;
  try { bytes = Buffer.from(await fetchMetadata(type)); }
  catch { fail('VCT_METADATA_UNAVAILABLE', 'VCT metadata could not be retrieved'); }
  if (bytes.length > 256_000) fail('VCT_METADATA_INVALID', 'VCT metadata exceeds size limit');
  let document;
  try { document = JSON.parse(bytes.toString('utf8')); } catch { fail('VCT_METADATA_INVALID', 'VCT metadata is not JSON'); }
  if (!document || Array.isArray(document) || document.vct !== type) fail('VCT_METADATA_INVALID', 'VCT metadata does not identify the requested type');
  return { bytes, document };
}

function credentialType({ format, vct, doctype }) {
  return format === 'mso_mdoc' ? doctype : vct || doctype;
}

class RulebookResolver {
  constructor({ policies, fetchMetadata, maxDepth, cacheTtlMs, maxCacheEntries, now }) {
    this.policySetVersion = policies.policySetVersion;
    this.byType = indexPolicies(structuredClone(policies));
    this.fetchMetadata = fetchMetadata;
    this.maxDepth = maxDepth;
    this.cacheTtlMs = cacheTtlMs;
    this.maxCacheEntries = maxCacheEntries;
    this.now = now;
    this.cache = new Map();
  }

  async metadata(type, integrity) {
    assertHttps(type);
    const cached = this.cache.get(type);
    const entry = cached?.expiresAt > this.now() ? cached : await retrieveMetadata(type, this.fetchMetadata);
    if (integrity !== undefined) checkIntegrity(entry.bytes, integrity);
    if (entry !== cached) {
      entry.expiresAt = this.now() + this.cacheTtlMs;
      if (this.cache.size >= this.maxCacheEntries) this.cache.delete(this.cache.keys().next().value);
      this.cache.set(type, entry);
    }
    return entry.document;
  }

  local(input = {}) {
    const type = credentialType(input);
    const policy = this.byType.get(type);
    return policy ? resolution(policy, input.payload || {}, [type], this.policySetVersion) : null;
  }

  async resolve(input = {}) {
    let type = credentialType(input);
    if (!type) return null;
    const payload = input.payload || {};
    let integrity = payload['vct#integrity'];
    const chain = [];
    for (let depth = 0; depth < this.maxDepth; depth += 1) {
      if (chain.includes(type)) fail('VCT_INHERITANCE_CYCLE', 'Cyclic VCT inheritance');
      chain.push(type);
      const policy = this.byType.get(type);
      if (policy) {
        if (integrity !== undefined) await this.metadata(type, integrity);
        return resolution(policy, payload, chain, this.policySetVersion);
      }
      // A doctype or opaque legacy type cannot be dereferenced.
      if (input.format === 'mso_mdoc' || !input.vct || !/^https?:/.test(type)) return null;
      const document = await this.metadata(type, integrity);
      if (document.extends == null) return null;
      validateParent(document);
      type = document.extends;
      integrity = document['extends#integrity'];
    }
    fail('VCT_INHERITANCE_DEPTH', 'VCT inheritance exceeds depth limit');
  }
}

function validateParent(document) {
  if (typeof document.extends !== 'string') fail('VCT_METADATA_INVALID', 'VCT extends must be a URL');
  if (!document['extends#integrity']) fail('VCT_INTEGRITY_REQUIRED', 'VCT extends requires parent integrity');
  assertHttps(document.extends);
}

export function createRulebookResolver({ policies = catalogue, fetchMetadata = async (url) => (await fetchDocument(url, { maxBytes: 256_000, timeoutMs: 5000 })).bytes,
  maxDepth = 5, cacheTtlMs = 300_000, maxCacheEntries = 100, now = Date.now } = {}) {
  return new RulebookResolver({ policies, fetchMetadata, maxDepth, cacheTtlMs, maxCacheEntries, now });
}

export const defaultRulebookResolver = createRulebookResolver();
