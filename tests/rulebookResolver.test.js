import { expect } from 'chai';
import { createHash } from 'node:crypto';
import { createRulebookResolver, defaultRulebookResolver } from '../trust/rulebookResolver.js';

const base = 'https://webuildconsortium.eu/sca/sca-user/1.0';
const child = 'https://bank.example/types/user';
const bytes = (value) => Buffer.from(JSON.stringify(value));
const integrity = (value) => `sha256-${createHash('sha256').update(value).digest('base64')}`;
const payload = { attestation_legal_category: 'non-qualified-EAA' };
function fixture(overrides = {}, options = {}) {
  const parent = bytes({ vct: base });
  const documents = { [base]: parent, [child]: bytes({ vct: child, extends: base, 'extends#integrity': integrity(parent), ...overrides }) };
  const calls = [];
  const resolver = createRulebookResolver({ fetchMetadata: async (url) => {
    calls.push(url);
    if (!documents[url]) throw new Error('unavailable');
    return documents[url];
  }, ...options });
  return { resolver, documents, calls };
}
async function rejects(promise, code) {
  try { await promise; expect.fail('Expected resolver rejection'); }
  catch (error) { expect(error.code).to.equal(code); }
}

describe('local versioned rulebook resolver', () => {
  it('recognizes fixed-category SCA-User locally without a metadata fetch', async () => {
    const { resolver, calls } = fixture();
    const result = await resolver.resolve({ vct: base, payload });
    expect(result).to.include({ legalCategory: 'non-qualified-EAA', role: 'eaa-provider' });
    expect(result.policy.id).to.equal('sca-user');
    expect(result.policy.version).to.be.a('string');
    expect(calls).to.deep.equal([]);
  });
  it('resolves issuer-specific VCT inheritance and checks the signed metadata integrity', async () => {
    const { resolver, documents, calls } = fixture();
    const result = await resolver.resolve({ vct: child, payload: { ...payload, 'vct#integrity': integrity(documents[child]) } });
    expect(result.legalCategory).to.equal('non-qualified-EAA');
    expect(result.chain).to.deep.equal([child, base]);
    await resolver.resolve({ vct: child, payload });
    expect(calls).to.deep.equal([child, base]);
  });
  it('does not trust an attacker VCT name containing pid or qeaa', async () => {
    expect(await defaultRulebookResolver.resolve({ vct: 'urn:attacker:qeaa:pid', payload })).to.equal(null);
  });
  it('rejects a fixed-category downgrade or conflicting category representations', async () => {
    await rejects(defaultRulebookResolver.resolve({ vct: base, payload: { category: 'urn:etsi:esi:eaa:eu:qualified' } }), 'RULEBOOK_CATEGORY_MISMATCH');
    await rejects(defaultRulebookResolver.resolve({ vct: base, payload: { ...payload, category: 'urn:etsi:esi:eaa:eu:pub' } }), 'RULEBOOK_CATEGORY_MISMATCH');
  });
  it('normalizes the new category and Power of X category without guessing substrings', async () => {
    const sca = await defaultRulebookResolver.resolve({ vct: base, payload: { category: 'eaa:eu:non-qualified' } });
    expect(sca.legalCategory).to.equal('non-qualified-EAA');
    const pox = await defaultRulebookResolver.resolve({ vct: 'https://credentials.webuild.eu/power-of-x/v7', payload: { credential: { legal_category: 'PubEAA' } } });
    expect(pox.role).to.equal('pub-eaa-provider');
  });
  it('reads the mdoc category namespace and gives authenticated doctype priority over metadata VCT', async () => {
    const result = await defaultRulebookResolver.resolve({ format: 'mso_mdoc', doctype: 'eu.webuildconsortium.sca.iban.1', vct: base,
      payload: { claimsByNamespace: { 'org.etsi.01947201.010101': { category: 'urn:etsi:esi:eaa:eu:qualified' } } } });
    expect(result.role).to.equal('qeaa-provider');
  });
  it('requires an instance category for SCA-IBAN and selects the corresponding mechanism', async () => {
    const vct = 'https://webuildconsortium.eu/sca/sca-iban/1.0';
    await rejects(defaultRulebookResolver.resolve({ vct }), 'RULEBOOK_CATEGORY_MISSING');
    await rejects(defaultRulebookResolver.resolve({ vct, payload: { attestation_legal_category: 'PID' } }), 'RULEBOOK_CATEGORY_MISMATCH');
    const result = await defaultRulebookResolver.resolve({ vct, payload: { attestation_legal_category: 'QEAA' } });
    expect(result).to.include({ role: 'qeaa-provider', mechanism: 'trusted-list' });
  });
  for (const [description, overrides, code] of [
    ['missing parent integrity', { 'extends#integrity': undefined }, 'VCT_INTEGRITY_REQUIRED'],
    ['wrong parent integrity', { 'extends#integrity': integrity(bytes({})) }, 'VCT_INTEGRITY_MISMATCH'],
    ['metadata naming another type', { vct: 'https://other.example/type' }, 'VCT_METADATA_INVALID'],
    ['unsupported integrity algorithm', { 'extends#integrity': 'md5-AAAA' }, 'VCT_INTEGRITY_INVALID'],
    ['cyclic inheritance', { extends: child }, 'VCT_INHERITANCE_CYCLE'],
  ]) {
    it(`rejects ${description} instead of enabling the wallet exception`, async () => {
      const { resolver } = fixture(overrides);
      await rejects(resolver.resolve({ vct: child, payload }), code);
    });
  }
  it('checks integrity on every use of cached bytes', async () => {
    const { resolver } = fixture();
    await resolver.resolve({ vct: child, payload });
    await rejects(resolver.resolve({ vct: child, payload: { ...payload, 'vct#integrity': integrity(bytes({})) } }), 'VCT_INTEGRITY_MISMATCH');
  });
  it('bounds inheritance depth and never uses expired metadata after a fetch failure', async () => {
    let now = 0;
    const { resolver, documents } = fixture({}, { maxDepth: 1, now: () => now, cacheTtlMs: 10 });
    await rejects(resolver.resolve({ vct: child, payload }), 'VCT_INHERITANCE_DEPTH');
    const normal = fixture({}, { now: () => now, cacheTtlMs: 10 });
    await normal.resolver.resolve({ vct: child, payload });
    now = 11;
    delete normal.documents[child];
    await rejects(normal.resolver.resolve({ vct: child, payload }), 'VCT_METADATA_UNAVAILABLE');
  });
  it('does not fetch private-address metadata or accept malformed documents', async () => {
    await rejects(defaultRulebookResolver.resolve({ vct: 'https://127.0.0.1/type' }), 'VCT_METADATA_UNAVAILABLE');
    const resolver = createRulebookResolver({ fetchMetadata: async () => Buffer.from('not json') });
    await rejects(resolver.resolve({ vct: child }), 'VCT_METADATA_INVALID');
  });
  it('rejects non-HTTPS metadata targets', async () => {
    await rejects(defaultRulebookResolver.resolve({ vct: 'http://bank.example/type', payload }), 'VCT_METADATA_INVALID');
  });
});
