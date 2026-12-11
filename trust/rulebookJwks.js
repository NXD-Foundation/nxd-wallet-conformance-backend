import fs from 'node:fs/promises';
import { decodeJwt, decodeProtectedHeader, importJWK, jwtVerify, calculateJwkThumbprint } from 'jose';
import { fetchDocument } from './fetch.js';
import { defaultRulebookResolver } from './rulebookResolver.js';

const DEFAULT_BINDINGS_PATH = new URL('../data/trust/rulebook-issuer-bindings.v1.json', import.meta.url);
const ALGORITHMS = ['ES256', 'ES384'];

function fail(code, message) {
  const error = new Error(message);
  error.code = code;
  throw error;
}

function httpsUrl(value) {
  let parsed;
  try { parsed = new URL(value); } catch { fail('RULEBOOK_JWKS_INVALID', 'Expected an absolute HTTPS URL'); }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.hash || parsed.search) fail('RULEBOOK_JWKS_INVALID', 'Expected HTTPS without credentials, query or fragment');
  return parsed;
}

async function loadBindings() {
  let registry;
  try { registry = JSON.parse(await fs.readFile(process.env.RULEBOOK_ISSUER_BINDINGS_PATH || DEFAULT_BINDINGS_PATH, 'utf8')); }
  catch { fail('RULEBOOK_BINDINGS_INVALID', 'Local rulebook issuer bindings could not be loaded'); }
  if (registry.schemaVersion !== 1 || typeof registry.version !== 'string' || !Array.isArray(registry.bindings)) fail('RULEBOOK_BINDINGS_INVALID', 'Unsupported local issuer bindings');
  return registry;
}

function selectBinding(registry, payload, rulebook, rpUrl) {
  const matches = registry.bindings.filter((entry) => entry.rulebookId === rulebook.policy.id && entry.issuer === payload.iss && entry.vct === payload.vct);
  if (matches.length !== 1) fail('RULEBOOK_ISSUER_NOT_AUTHORIZED', 'No unique local issuer/VCT registration');
  const binding = matches[0];
  if (!rpUrl || binding.rpUrl !== rpUrl) fail('RULEBOOK_RP_BINDING_MISMATCH', 'SCA-User must be verified by its locally registered bank RP');
  httpsUrl(binding.issuer);
  httpsUrl(binding.rpUrl);
  httpsUrl(binding.anchorUrl);
  if (!Array.isArray(binding.keyThumbprints) || !binding.keyThumbprints.length
    || binding.keyThumbprints.some((pin) => typeof pin !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(pin))) fail('RULEBOOK_BINDINGS_INVALID', 'Local VCT signing-key registration must contain SHA-256 JWK thumbprints');
  if (binding.jwksUris !== undefined) {
    if (!Array.isArray(binding.jwksUris)) fail('RULEBOOK_BINDINGS_INVALID', 'jwksUris must be an array of exact approved URLs');
    binding.jwksUris.forEach(httpsUrl);
  }
  return binding;
}

async function fetchJson(url) {
  httpsUrl(url);
  try {
    const response = await fetchDocument(url, { maxBytes: 256_000, timeoutMs: 5000 });
    const mediaType = response.contentType.split(';')[0].trim().toLowerCase();
    if (!['application/json', 'application/jwk-set+json'].includes(mediaType)) throw new Error('Invalid content type');
    const document = JSON.parse(response.bytes.toString('utf8'));
    if (!document || typeof document !== 'object' || Array.isArray(document)) throw new Error('Invalid document');
    return document;
  } catch { fail('RULEBOOK_JWKS_UNAVAILABLE', 'Rulebook JWKS/issuer metadata could not be retrieved or parsed'); }
}

async function retrieveJwks(binding, rulebook, payload, resolver) {
  const metadata = await resolver.metadata(payload.vct, payload['vct#integrity']);
  const reference = rulebook.verifierJwks.metadataPath.reduce((value, part) => value?.[part], metadata);
  if (typeof reference !== 'string' || reference !== binding.anchorUrl) fail('RULEBOOK_ANCHOR_BINDING_MISMATCH', 'VCT trust-anchor reference must match the locally registered URL');
  const document = await fetchJson(reference);
  // The rulebook describes raw JWKS; SD-JWT VC section 5 describes an issuer
  // metadata envelope. Raw JWKS identity is bound by the exact local URL/pins.
  if (Object.hasOwn(document, 'keys')) {
    if (Object.hasOwn(document, 'jwks') || Object.hasOwn(document, 'jwks_uri')) fail('RULEBOOK_JWKS_INVALID', 'Mixed raw JWKS and issuer metadata');
    if (Object.hasOwn(document, 'issuer') && document.issuer !== payload.iss) fail('RULEBOOK_ISSUER_BINDING_MISMATCH', 'JWKS issuer does not match credential iss');
    return { jwks: document, jwksUrl: reference };
  }
  if (document.issuer !== payload.iss) fail('RULEBOOK_ISSUER_BINDING_MISMATCH', 'Issuer metadata issuer must exactly match credential iss');
  if (Boolean(document.jwks) === Boolean(document.jwks_uri)) fail('RULEBOOK_JWKS_INVALID', 'Issuer metadata must contain exactly one of jwks and jwks_uri');
  if (document.jwks) return { jwks: document.jwks, jwksUrl: reference };
  const target = httpsUrl(document.jwks_uri);
  if (target.origin !== httpsUrl(reference).origin && !binding.jwksUris?.includes(document.jwks_uri)) fail('RULEBOOK_ANCHOR_BINDING_MISMATCH', 'Cross-origin jwks_uri requires an exact local registration');
  return { jwks: await fetchJson(document.jwks_uri), jwksUrl: document.jwks_uri };
}

function permitsSignatureVerification(jwk, header) {
  if (jwk.kty !== 'EC') return false;
  if (header.kid !== undefined && jwk.kid !== header.kid) return false;
  if (jwk.use && jwk.use !== 'sig') return false;
  if (jwk.alg && jwk.alg !== header.alg) return false;
  return !jwk.key_ops || (Array.isArray(jwk.key_ops) && jwk.key_ops.includes('verify'));
}

async function selectKey(jwks, header, binding) {
  if (!Array.isArray(jwks?.keys) || !jwks.keys.length || jwks.keys.length > 100) fail('RULEBOOK_JWKS_INVALID', 'Expected a bounded nonempty JWKS');
  const candidates = [];
  for (const jwk of jwks.keys) {
    if (!jwk || typeof jwk !== 'object' || Object.hasOwn(jwk, 'd') || Object.hasOwn(jwk, 'k')) fail('RULEBOOK_JWKS_INVALID', 'JWKS must contain public keys only');
    if (!permitsSignatureVerification(jwk, header)) continue;
    const thumbprint = await calculateJwkThumbprint(jwk, 'sha256');
    if (binding.keyThumbprints.includes(thumbprint)) candidates.push({ jwk, thumbprint });
  }
  if (candidates.length !== 1) fail('RULEBOOK_SIGNING_KEY_NOT_AUTHORIZED', 'No unique signing key matches the local registry and JWT header');
  return candidates[0];
}

export async function verifyRulebookJwksCredential({ credentialJwt, format = 'dc+sd-jwt', rulebookResolver = defaultRulebookResolver,
  expectedVct = null, expectedIssuer = null, rpUrl = process.env.RP_URL } = {}) {
  if (!['dc+sd-jwt', 'vc+sd-jwt'].includes(format)) fail('RULEBOOK_JWKS_FORMAT_UNSUPPORTED', 'This JWKS policy supports SD-JWT VC only');
  if (typeof credentialJwt !== 'string') fail('RULEBOOK_CREDENTIAL_REQUIRED', 'JWKS trust requires the actual signed issuer JWT');
  const payload = decodeJwt(credentialJwt);
  const header = decodeProtectedHeader(credentialJwt);
  if (!ALGORITHMS.includes(header.alg)) fail('RULEBOOK_JWKS_ALGORITHM_UNSUPPORTED', 'Unsupported issuer JWT signature algorithm');
  if ((expectedVct && payload.vct !== expectedVct) || (expectedIssuer && payload.iss !== expectedIssuer)) fail('RULEBOOK_ISSUER_BINDING_MISMATCH', 'Signed issuer/VCT differs from the credential being checked');
  const rulebook = await rulebookResolver.resolve({ vct: payload.vct, payload, format });
  if (rulebook?.mechanism !== 'vct-jwks' || rulebook.legalCategory !== 'non-qualified-EAA') fail('RULEBOOK_TRUST_ANCHOR_UNAVAILABLE', 'No JWKS strategy is enabled for this rulebook and category');
  const registry = await loadBindings();
  const binding = selectBinding(registry, payload, rulebook, rpUrl);
  const { jwks, jwksUrl } = await retrieveJwks(binding, rulebook, payload, rulebookResolver);
  const { jwk, thumbprint } = await selectKey(jwks, header, binding);
  const key = await importJWK(jwk, header.alg);
  try {
    await jwtVerify(credentialJwt, key, { algorithms: ALGORITHMS, issuer: binding.issuer, audience: binding.rpUrl,
      requiredClaims: ['iss', 'vct', 'aud', 'iat', 'exp'], clockTolerance: 300 });
  } catch { fail('RULEBOOK_CREDENTIAL_SIGNATURE_INVALID', 'Credential signature, validity or bank audience does not validate'); }
  return {
    trusted: true, accepted: true, state: 'trusted', reasonCode: 'RULEBOOK_JWKS_TRUSTED',
    evidence: { rulebookPolicy: rulebook.policy, legalCategory: rulebook.legalCategory, vctChain: rulebook.chain,
      trustMechanism: 'vct-jwks', issuerAuthorization: 'checked', credentialSignatureVerified: true,
      issuer: binding.issuer, vct: binding.vct, rpUrl: binding.rpUrl, anchorUrl: binding.anchorUrl, jwksUrl,
      keyThumbprint: thumbprint, issuerBindingsVersion: registry.version,
      verificationJwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y } },
  };
}
