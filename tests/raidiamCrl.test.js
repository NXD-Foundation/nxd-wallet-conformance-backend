import { expect } from 'chai';
import fs from 'node:fs';
import { checkCertificateRevocation } from '../trust/revocation.js';

describe('Raidiam certificate CRL discovery', () => {
  it('fetches the advertised HTTP CRL instead of reporting no revocation information', async () => {
    const urls = [];
    let error;
    try {
      await checkCertificateRevocation({
        certificatePem: fs.readFileSync('certs/raidiam/raidiam.wrpac.pem', 'utf8'),
        issuerPem: fs.readFileSync('certs/raidiam/eudi-sandbox-issuing-ca-g1.pem', 'utf8'),
        strict: true,
        network: { resolveHostname: async () => [{ address: '93.184.216.34' }] },
        fetchImpl: async url => { urls.push(url); return { ok: true, status: 200, arrayBuffer: async () => Buffer.from('invalid CRL') }; },
      });
    } catch (e) { error = e; }
    expect(urls).to.deep.equal(['http://crl.pki.sandbox.eudi.raidiam.io/issuer.crl']);
    expect(error?.reasonCode).to.equal('REVOCATION_UNKNOWN');
  });
  it('validates a SHA-256 CRL signed by a CA whose certificate uses SHA-512', async () => {
    const result = await checkCertificateRevocation({
      certificatePem: fs.readFileSync('certs/raidiam/raidiam.wrpac.pem', 'utf8'),
      issuerPem: fs.readFileSync('certs/raidiam/eudi-sandbox-issuing-ca-g1.pem', 'utf8'),
      evaluationTime: new Date('2026-11-25T10:00:00Z'), strict: true,
      network: { resolveHostname: async () => [{ address: '93.184.216.34' }] },
      fetchImpl: async () => ({ ok: true, status: 200, arrayBuffer: async () => fs.readFileSync('tests/fixtures/trust/raidiam-issuer-20261125.crl') }),
    });
    expect(result.status).to.equal('good');
  });

  for (const scenario of ['tampered', 'expired']) {
    it(`rejects a ${scenario} CRL`, async () => {
      const bytes = Buffer.from(fs.readFileSync('tests/fixtures/trust/raidiam-issuer-20261125.crl'));
      if (scenario === 'tampered') bytes[bytes.length - 1] ^= 1;
      let error;
      try {
        await checkCertificateRevocation({
          certificatePem: fs.readFileSync('certs/raidiam/raidiam.wrpac.pem', 'utf8'),
          issuerPem: fs.readFileSync('certs/raidiam/eudi-sandbox-issuing-ca-g1.pem', 'utf8'),
          evaluationTime: new Date(scenario === 'expired' ? '2026-11-27T10:00:00Z' : '2026-11-25T10:00:00Z'), strict: true,
          network: { resolveHostname: async () => [{ address: '93.184.216.34' }] },
          fetchImpl: async () => ({ ok: true, status: 200, arrayBuffer: async () => bytes }),
        });
      } catch (e) { error = e; }
      expect(error?.reasonCode).to.equal(scenario === 'tampered' ? 'REVOCATION_EVIDENCE_INVALID' : 'REVOCATION_UNKNOWN');
    });
  }

});
