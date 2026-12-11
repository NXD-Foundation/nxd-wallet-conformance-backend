import { resetCredentialStatusCacheForTests } from '../utils/cs02StatusList.js';
import { installStatusListTestHooks, resetStatusListTestHooks, signStatusListToken, stubStatusListFetch } from './helpers/wuaStatusListFixtures.js';
import { validateCs02SdJwtPresentation } from '../utils/cs02VerifierResponse.js';
import { expect } from 'chai';
import { createHash } from 'node:crypto';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { generateKeyPair, exportJWK, calculateJwkThumbprint, SignJWT, decodeJwt, decodeProtectedHeader } from 'jose';
import { createRulebookResolver } from '../trust/rulebookResolver.js';
import { checkVerifierCredentialTrust } from '../utils/trustFrameworkPolicy.js';

const issuer = 'https://8.8.8.8/bank';
const rpUrl = 'https://bank.example/payments';
const vct = 'https://8.8.8.8/types/user';
const base = 'https://webuildconsortium.eu/sca/sca-user/1.0';
const anchorUrl = 'https://8.8.8.8/.well-known/jwt-vc-issuer/bank';
const session = { trustPolicy: { mode: 'webuild', profile: 'webuild-wp4-pilot' } };
const json = (value) => Buffer.from(JSON.stringify(value));

describe('rulebook-bound verifier JWKS trust', () => {
  let originalFetch, savedPath, savedRp, directory, keys, publicJwk, binding, documents, resolver;
  beforeEach(async () => {
    originalFetch = globalThis.fetch;
    savedPath = process.env.RULEBOOK_ISSUER_BINDINGS_PATH;
    savedRp = process.env.RP_URL;
    directory = await mkdtemp(path.join(tmpdir(), 'rulebook-jwks-'));
    process.env.RULEBOOK_ISSUER_BINDINGS_PATH = path.join(directory, 'bindings.json');
    process.env.RP_URL = rpUrl;
    keys = await generateKeyPair('ES256', { extractable: true });
    publicJwk = { ...await exportJWK(keys.publicKey), kid: 'bank-signing', use: 'sig', alg: 'ES256' };
    binding = { rulebookId: 'sca-user', issuer, vct, rpUrl, anchorUrl, keyThumbprints: [await calculateJwkThumbprint(publicJwk)] };
    await saveBindings();
    const parent = json({ vct: base });
    documents = new Map([
      [base, parent],
      [vct, json({ vct, extends: base, 'extends#integrity': `sha256-${createHash('sha256').update(parent).digest('base64')}`, trust_anchor_url: anchorUrl })],
      [anchorUrl, json({ issuer, jwks: { keys: [publicJwk] } })],
    ]);
    resolver = createRulebookResolver({ fetchMetadata: async (url) => documents.get(url) });
    globalThis.fetch = async (url) => {
      if (!documents.has(String(url))) throw new Error('unavailable');
      return { ok: true, status: 200, headers: new Headers({ 'content-type': 'application/json' }), arrayBuffer: async () => documents.get(String(url)) };
    };
  });
  afterEach(async () => {
    globalThis.fetch = originalFetch;
    resetCredentialStatusCacheForTests();
    resetStatusListTestHooks();
    if (savedPath === undefined) delete process.env.RULEBOOK_ISSUER_BINDINGS_PATH; else process.env.RULEBOOK_ISSUER_BINDINGS_PATH = savedPath;
    if (savedRp === undefined) delete process.env.RP_URL; else process.env.RP_URL = savedRp;
    await rm(directory, { recursive: true, force: true });
  });
  async function saveBindings(bindings = [binding]) {
    await writeFile(process.env.RULEBOOK_ISSUER_BINDINGS_PATH, JSON.stringify({ schemaVersion: 1, version: 'test-1', bindings }));
  }
  async function signed(overrides = {}, privateKey = keys.privateKey, header = {}) {
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({ iss: issuer, vct, aud: rpUrl, iat: now, exp: now + 300, attestation_legal_category: 'non-qualified-EAA', ...overrides })
      .setProtectedHeader({ alg: 'ES256', typ: 'dc+sd-jwt', kid: 'bank-signing', ...header }).sign(privateKey);
  }
  async function check(credentialJwt = null, extra = {}) {
    credentialJwt ||= await signed();
    return checkVerifierCredentialTrust({ session, format: 'dc+sd-jwt', credentialJwt, payload: decodeJwt(credentialJwt), header: decodeProtectedHeader(credentialJwt),
      vct: decodeJwt(credentialJwt).vct, rulebookResolver: resolver, ...extra });
  }

  it('accepts a registered SCA-User issuer using VCT-referenced issuer metadata and its exact signing key', async () => {
    const result = await check();
    expect(result).to.include({ trusted: true, accepted: true, reasonCode: 'RULEBOOK_JWKS_TRUSTED' });
    expect(result.evidence).to.include({ issuerAuthorization: 'checked', credentialSignatureVerified: true, issuer, anchorUrl, keyThumbprint: binding.keyThumbprints[0] });
  });

  it('accepts a raw JWKS only at the registered anchor and with the registered signing key', async () => {
    documents.set(anchorUrl, json({ keys: [publicJwk] }));
    expect((await check()).trusted).to.equal(true);
  });
  it('accepts issuer metadata referencing a same-origin JWKS', async () => {
    const jwksUri = 'https://8.8.8.8/keys';
    documents.set(anchorUrl, json({ issuer, jwks_uri: jwksUri }));
    documents.set(jwksUri, json({ keys: [publicJwk] }));
    expect((await check()).evidence.jwksUrl).to.equal(jwksUri);
  });
  for (const metadata of [{ issuer: issuer + '/', jwks: { keys: [] } }, { issuer: 'https://other.example', jwks: { keys: [] } }]) {
    it(`rejects issuer metadata identity ${metadata.issuer} that differs from signed iss`, async () => {
      documents.set(anchorUrl, json(metadata));
      expect((await check()).reasonCode).to.equal('RULEBOOK_ISSUER_BINDING_MISMATCH');
    });
  }
  it('rejects issuer metadata with both JWKS forms or neither form', async () => {
    for (const metadata of [{ issuer }, { issuer, jwks: { keys: [publicJwk] }, jwks_uri: 'https://8.8.8.8/keys' }]) {
      documents.set(anchorUrl, json(metadata));
      expect((await check()).reasonCode).to.equal('RULEBOOK_JWKS_INVALID');
    }
  });
  it('requires an exact local exception before following a cross-origin jwks_uri', async () => {
    const jwksUri = 'https://1.1.1.1/keys';
    documents.set(anchorUrl, json({ issuer, jwks_uri: jwksUri }));
    documents.set(jwksUri, json({ keys: [publicJwk] }));
    expect((await check()).reasonCode).to.equal('RULEBOOK_ANCHOR_BINDING_MISMATCH');
    binding.jwksUris = [jwksUri];
    await saveBindings();
    expect((await check()).trusted).to.equal(true);
  });
  it('does not authorize an unknown issuer just because it has the same signing key', async () => {
    expect((await check(await signed({ iss: 'https://other.example' }))).reasonCode).to.equal('RULEBOOK_ISSUER_NOT_AUTHORIZED');
    await saveBindings([]);
    expect((await check()).reasonCode).to.equal('RULEBOOK_ISSUER_NOT_AUTHORIZED');
  });
  it('honors removal of the local VCT signing-key registration on subsequent checks', async () => {
    expect((await check()).trusted).to.equal(true);
    binding.keyThumbprints = [];
    await saveBindings();
    expect((await check()).trusted).to.equal(false);
  });
  it('requires the locally registered RP and the signed credential audience to agree', async () => {
    process.env.RP_URL = 'https://other.example/payments';
    expect((await check()).reasonCode).to.equal('RULEBOOK_RP_BINDING_MISMATCH');
    process.env.RP_URL = rpUrl;
    expect((await check(await signed({ aud: 'https://other.example/payments' }))).reasonCode).to.equal('RULEBOOK_CREDENTIAL_SIGNATURE_INVALID');
  });
  it('rejects a VCT anchor reference that was changed to another endpoint', async () => {
    const metadata = JSON.parse(documents.get(vct));
    metadata.trust_anchor_url = 'https://1.1.1.1/attacker-keys';
    documents.set(vct, json(metadata));
    expect((await check()).reasonCode).to.equal('RULEBOOK_ANCHOR_BINDING_MISMATCH');
  });
  it('rejects a malformed local registry and ambiguous issuer/VCT registrations', async () => {
    await writeFile(process.env.RULEBOOK_ISSUER_BINDINGS_PATH, '{}');
    expect((await check()).reasonCode).to.equal('RULEBOOK_BINDINGS_INVALID');
    await saveBindings([binding, binding]);
    expect((await check()).reasonCode).to.equal('RULEBOOK_ISSUER_NOT_AUTHORIZED');
  });
  it('checks the actual JWT signature rather than trusting a supplied verification flag', async () => {
    const attacker = await generateKeyPair('ES256');
    const result = await check(await signed({}, attacker.privateKey), { credentialSignatureVerified: true });
    expect(result.reasonCode).to.equal('RULEBOOK_CREDENTIAL_SIGNATURE_INVALID');
  });
  it('rejects a valid signature made by an unregistered replacement key', async () => {
    const attacker = await generateKeyPair('ES256', { extractable: true });
    documents.set(anchorUrl, json({ keys: [{ ...await exportJWK(attacker.publicKey), kid: 'bank-signing' }] }));
    expect((await check(await signed({}, attacker.privateKey))).reasonCode).to.equal('RULEBOOK_SIGNING_KEY_NOT_AUTHORIZED');
  });
  it('requires exact kid matching and excludes encryption-only keys', async () => {
    expect((await check(await signed({}, keys.privateKey, { kid: 'unknown' }))).reasonCode).to.equal('RULEBOOK_SIGNING_KEY_NOT_AUTHORIZED');
    documents.set(anchorUrl, json({ keys: [{ ...publicJwk, use: 'enc' }] }));
    expect((await check()).reasonCode).to.equal('RULEBOOK_SIGNING_KEY_NOT_AUTHORIZED');
  });
  it('rejects duplicate matching keys, private JWKS material and an oversized key set', async () => {
    for (const keys of [[publicJwk, publicJwk], [{ ...publicJwk, d: 'private' }], Array(101).fill(publicJwk)]) {
      documents.set(anchorUrl, json({ keys }));
      expect((await check()).trusted).to.equal(false);
    }
  });
  it('requires an actual signed credential and rejects credential context substitution', async () => {
    expect((await check(null, { credentialJwt: null })).reasonCode).to.equal('RULEBOOK_CREDENTIAL_REQUIRED');
    const jwt = await signed();
    expect((await check(jwt, { payload: { ...decodeJwt(jwt), iss: 'https://other.example' } })).reasonCode).to.equal('RULEBOOK_ISSUER_BINDING_MISMATCH');
  });
  it('fails closed on unavailable, malformed and private-address JWKS endpoints', async () => {
    documents.delete(anchorUrl);
    expect((await check()).reasonCode).to.equal('RULEBOOK_JWKS_UNAVAILABLE');
    documents.set(anchorUrl, Buffer.from('not json'));
    expect((await check()).reasonCode).to.equal('RULEBOOK_JWKS_UNAVAILABLE');
    binding.anchorUrl = 'https://127.0.0.1/keys';
    await saveBindings();
    const metadata = JSON.parse(documents.get(vct));
    metadata.trust_anchor_url = binding.anchorUrl;
    documents.set(vct, json(metadata));
    resolver = createRulebookResolver({ fetchMetadata: async (url) => documents.get(url) });
    expect((await check()).reasonCode).to.equal('RULEBOOK_JWKS_UNAVAILABLE');
  });
  it('does not enable JWKS trust for another rulebook, mdoc or a TF-disabled session', async () => {
    expect((await check(await signed({ vct: 'https://webuildconsortium.eu/sca/sca-card-dpc/1.0' }))).reasonCode).to.equal('RULEBOOK_TRUST_ANCHOR_UNAVAILABLE');
    expect((await check(null, { format: 'mso_mdoc', doctype: 'eu.webuildconsortium.sca.user.1' })).reasonCode).to.equal('RULEBOOK_JWKS_FORMAT_UNSUPPORTED');
    expect(await check(null, { session: {} })).to.equal(null);
  });
  async function presentation(issuerOverrides = {}, options = {}, kbOverrides = {}) {
    const holder = await generateKeyPair('ES256', { extractable: true });
    const holderJwk = await exportJWK(holder.publicKey);
    const issuerJwt = await signed({ sub: 'user-1', cnf: { jwk: holderJwk }, ...issuerOverrides });
    const prefix = `${issuerJwt}~`;
    const kbJwt = await new SignJWT({ nonce: 'n1', aud: 'https://verifier.example', iat: Math.floor(Date.now() / 1000),
      sd_hash: createHash('sha256').update(prefix).digest('base64url'), ...kbOverrides }).setProtectedHeader({ alg: 'ES256', typ: 'kb+jwt' }).sign(holder.privateKey);
    return validateCs02SdJwtPresentation({ sdJwt: `${prefix}${kbJwt}`, sessionNonce: 'n1', clientId: 'https://verifier.example',
      credQuery: { id: 'sca', format: 'dc+sd-jwt', meta: { vct_values: [vct] }, claims: [{ path: ['sub'] }] },
      context: { session: { ...session, ts12_rp_url: rpUrl }, rulebookResolver: resolver }, options: { strict: true, ...options } });
  }
  it('accepts a signed holder-bound SD-JWT presentation using the rulebook JWKS without an injected verification key', async () => {
    const result = await presentation();
    expect(result.issuerAuthenticity.issuerSignature.verified).to.equal(true);
    expect(result.credentialTrust.reasonCode).to.equal('RULEBOOK_JWKS_TRUSTED');
  });

  it('rejects a holder-bound presentation with an unauthorized issuer key even if a key override is supplied', async () => {
    const attacker = await generateKeyPair('ES256', { extractable: true });
    documents.set(anchorUrl, json({ keys: [{ ...await exportJWK(attacker.publicKey), kid: 'bank-signing' }] }));
    let caught;
    try { await presentation({}, { issuerVerificationJwk: publicJwk }); } catch (error) { caught = error; }
    expect(caught?.trustDecision?.reasonCode).to.equal('RULEBOOK_SIGNING_KEY_NOT_AUTHORIZED');
  });

  it('still rejects a holder-binding nonce mismatch after successful JWKS issuer authorization', async () => {
    let caught;
    try { await presentation({}, {}, { nonce: 'wrong-nonce' }); } catch (error) { caught = error; }
    expect(caught?.errorCode).to.equal('invalid_nonce');
  });
  it('uses the discovered signing key for credential status and still rejects a revoked credential', async () => {
    const uri = 'https://8.8.8.8/status/credentials';
    const token = await signStatusListToken({ privateKey: keys.privateKey, uri, statuses: [0, 1], ttl: 120 });
    installStatusListTestHooks({ fetchImpl: stubStatusListFetch(token) });
    const valid = await presentation({ status: { status_list: { idx: 0, uri } } });
    expect(valid.credentialStatus.statusState).to.equal('valid');
    let caught;
    try { await presentation({ status: { status_list: { idx: 1, uri } } }); } catch (error) { caught = error; }
    expect(caught?.statusState).to.equal('revoked');
  });
  it('rejects credentials that are expired, have no bank audience, or use an unsupported algorithm', async () => {
    for (const claims of [{ exp: Math.floor(Date.now() / 1000) - 600 }, { aud: undefined }]) {
      expect((await check(await signed(claims))).reasonCode).to.equal('RULEBOOK_CREDENTIAL_SIGNATURE_INVALID');
    }
    const jwt = await signed();
    const parts = jwt.split('.');
    parts[0] = json({ alg: 'none', kid: 'bank-signing' }).toString('base64url');
    expect((await check(parts.join('.'))).reasonCode).to.equal('RULEBOOK_JWKS_ALGORITHM_UNSUPPORTED');
  });
  it('does not use a parent VCT registration to authorize an unregistered issuer-specific VCT', async () => {
    binding.vct = base;
    await saveBindings();
    expect((await check()).reasonCode).to.equal('RULEBOOK_ISSUER_NOT_AUTHORIZED');
  });
  it('rejects key operation or algorithm restrictions inconsistent with credential verification', async () => {
    for (const extra of [{ key_ops: ['sign'] }, { alg: 'ES384' }]) {
      documents.set(anchorUrl, json({ keys: [{ ...publicJwk, ...extra }] }));
      expect((await check()).reasonCode).to.equal('RULEBOOK_SIGNING_KEY_NOT_AUTHORIZED');
    }
  });

});
