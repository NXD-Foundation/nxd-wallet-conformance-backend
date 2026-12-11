import { strict as assert } from 'node:assert';
import { createHash } from 'node:crypto';
import express from 'express';
import request from 'supertest';
import { generateKeyPair, exportJWK, SignJWT, decodeJwt, decodeProtectedHeader, importX509, jwtVerify } from 'jose';
import { handleCredentialGenerationBasedOnFormat } from '../utils/credGenerationUtils.js';

const PID = 'urn:eudi:pid:1';

describe('WE BUILD domain-specific PID issuance', function () {
  this.timeout(15000);

  it('preserves the rulebook PID configuration through the offer endpoint', async () => {
    const { default: router } = await import('../routes/issue/codeFlowSdJwtRoutes.js');
    const app = express().use(router);
    const previous = process.env.ALLOW_NO_REDIS;
    process.env.ALLOW_NO_REDIS = 'true';
    let offer;
    try {
      offer = await request(app).get('/offer-code-sd-jwt')
        .query({ credentialType: PID, signatureType: 'x509', sessionId: 'pid-rulebook-test' })
        .expect(200);
    } finally {
      if (previous === undefined) delete process.env.ALLOW_NO_REDIS;
      else process.env.ALLOW_NO_REDIS = previous;
    }
    assert.ok(offer.body.qr);
    const offerUri = new URL(offer.body.deepLink).searchParams.get('credential_offer_uri');
    const url = new URL(offerUri);
    assert.equal(url.searchParams.get('credentialType'), PID);
    const response = await request(app)
      .get(url.pathname + url.search)
      .expect(200);
    assert.deepEqual(response.body.credential_configuration_ids, [PID]);
    assert.equal(response.body.grants.authorization_code.issuer_state, 'pid-rulebook-test');
    assert.equal(response.body.grants.authorization_code.scope, PID);
  });

  it('issues the base rulebook VCT and selectively disclosed mock PID claims rather than a legacy PID type', async () => {
    const { publicKey, privateKey } = await generateKeyPair('ES256');
    const jwk = await exportJWK(publicKey);
    const proof = await new SignJWT({ iss: 'holder', aud: 'http://localhost:3000', nonce: 'pid-test' })
      .setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk }).sign(privateKey);
    const token = await handleCredentialGenerationBasedOnFormat(
      { vct: PID, proofs: { jwt: [proof] } },
      { signatureType: 'x509', isHaip: false },
      'http://localhost:3000', 'dc+sd-jwt');
    const [signed, ...disclosures] = token.split('~');
    const payload = decodeJwt(signed);
    const header = decodeProtectedHeader(signed);
    assert.equal(header.typ, 'dc+sd-jwt');
    assert.ok(header.x5c?.length, 'catalogue scenario uses X.509 signing');
    const certificate = `-----BEGIN CERTIFICATE-----\n${header.x5c[0]}\n-----END CERTIFICATE-----`;
    await jwtVerify(signed, await importX509(certificate, header.alg), { issuer: 'http://localhost:3000' });
    assert.equal(payload.vct, PID);
    assert.deepEqual(payload.cnf.jwk, jwk);
    const claims = {};
    for (const disclosure of disclosures.filter(Boolean)) {
      const [, name, value] = JSON.parse(Buffer.from(disclosure, 'base64url').toString());
      const digest = createHash('sha256').update(disclosure).digest('base64url');
      assert.ok(payload._sd.includes(digest), `unbound disclosure: ${name}`);
      claims[name] = value;
    }
    for (const name of ['family_name', 'given_name', 'birthdate', 'place_of_birth', 'nationalities', 'picture', 'issuing_authority', 'issuing_country', 'date_of_expiry']) {
      assert.ok(Object.hasOwn(claims, name), `missing rulebook claim: ${name}`);
      assert.ok(!Object.hasOwn(payload, name), `${name} must be selectively disclosable`);
    }
    assert.equal(claims.given_name, 'Hanna');
    assert.equal(claims.attestation_legal_category, 'PID');
    assert.deepEqual(claims.nationalities, ['FI']);
    assert.equal(claims.place_of_birth.country, 'FI');
    assert.ok(!Object.hasOwn(claims, 'birth_date'));
  });
});
