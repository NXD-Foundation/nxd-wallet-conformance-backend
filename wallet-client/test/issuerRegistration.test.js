import { expect } from 'chai';
import forge from 'node-forge';
import { SignJWT, importPKCS8 } from 'jose';
import { validateIssuerRegistration } from '../src/lib/issuerRegistration.js';

describe('optional issuer registration before issuance', () => {
  let key, der;
  before(async () => {
    const pair = forge.pki.rsa.generateKeyPair(2048);
    const cert = forge.pki.createCertificate(); cert.publicKey = pair.publicKey; cert.serialNumber = '01';
    cert.validity.notBefore = new Date('2020-01-01'); cert.validity.notAfter = new Date('2035-01-01');
    cert.setSubject([{ name: 'commonName', value: 'Issuer' }, { type: '2.5.4.97', value: 'VATEL-123' }]);
    cert.setIssuer(cert.subject.attributes); cert.sign(pair.privateKey);
    der = forge.pki.certificateToPem(cert).replace(/-----[^-]+-----|\s/g, '');
    key = await importPKCS8(forge.pki.privateKeyInfoToPem(forge.pki.wrapRsaPrivateKey(forge.pki.privateKeyToAsn1(pair.privateKey))), 'RS256');
  });
  async function run(overrides = {}, options = {}) {
    const token = await new SignJWT({ sub: 'VATEL-123', entitlements: ['https://uri.etsi.org/19475/Entitlement/PID_Provider'], policy_id: ['0.4.0.19475.3.1'], status: { status_list: { uri: 'https://status.example/list', idx: 0 } }, provides_attestations: [{ format: 'dc+sd-jwt', meta: { vct_values: ['pid'] } }], ...overrides })
      .setProtectedHeader({ alg: 'RS256', typ: 'rc-wrp+jwt', x5c: [der] }).setIssuedAt().sign(key);
    return validateIssuerRegistration({ metadata: { _metadataX5c: [der], issuer_info: [{ format: 'registration_cert', data: Buffer.from(token).toString('base64url') }] }, configuration: { format: 'dc+sd-jwt', vct: 'pid' }, checkTrust: async () => ({ trusted: true }), checkStatus: async () => ({ ok: true }), ...options });
  }
  it('allows absent optional WRPRC', async () => { expect(await validateIssuerRegistration({ metadata: {} })).to.equal(null); });
  it('accepts registration bound to WRPAC organization identifier', async () => { expect((await run()).verified).to.equal(true); });
  for (const [label, payload] of [['identity mismatch', { sub: 'https://issuer.example' }], ['missing policy', { policy_id: [] }], ['missing status', { status: undefined }], ['wrong credential type', { provides_attestations: [{ format: 'dc+sd-jwt', meta: { vct_values: ['other'] } }] }]]) {
    it(`rejects ${label} before issuance`, async () => { let error; try { await run(payload); } catch(e) { error = e; } expect(error).to.be.instanceOf(Error); });
  }
  it('rejects unknown registration signer trust', async () => { let error; try { await run({}, { checkTrust: async () => ({ trusted: false, accepted: true }) }); } catch(e) { error = e; } expect(error).to.be.instanceOf(Error); });
  it('rejects revoked registration', async () => { let error; try { await run({}, { checkStatus: async () => ({ ok: false }) }); } catch(e) { error = e; } expect(error).to.be.instanceOf(Error); });
});
