import { strict as assert } from 'node:assert';
import * as jose from 'jose';
import { applyVerifierProofFault } from '../src/lib/verifierFaults.js';

describe('verifier proof faults', () => {
  it('changes only the nonce or the signature in a signed key-binding proof', async () => {
    const keys = await jose.generateKeyPair('ES256', { extractable:true });
    const privateJwk = await jose.exportJWK(keys.privateKey);
    const proof = await new jose.SignJWT({nonce:'nonce',aud:'verifier',sd_hash:'hash',iat:123})
      .setProtectedHeader({alg:'ES256',typ:'kb+jwt'}).sign(keys.privateKey);
    const wrongNonce = await applyVerifierProofFault(proof, 'wrong-proof-nonce', privateJwk);
    const result = await jose.jwtVerify(wrongNonce, keys.publicKey);
    assert.deepEqual(result.payload, {...jose.decodeJwt(proof),nonce:'nonce-invalid'});
    const wrongSignature = await applyVerifierProofFault(proof, 'invalid-proof-signature', privateJwk);
    assert.deepEqual(jose.decodeJwt(wrongSignature), jose.decodeJwt(proof));
    await assert.rejects(jose.jwtVerify(wrongSignature, keys.publicKey));
    await assert.rejects(applyVerifierProofFault(proof, 'unknown', privateJwk));
  });
});

it('scores only verifier responses that identify the submitted proof error', async () => {
  const { verifierProofObservation } = await import('../src/lib/verifierFaults.js');
  assert.equal(verifierProofObservation('wrong-proof-nonce', 400, {error:'invalid_nonce'}).outcome, 'rejected');
  assert.equal(verifierProofObservation('invalid-proof-signature', 400, {error:'invalid_key_binding_jwt'}).outcome, 'rejected');
  assert.equal(verifierProofObservation('wrong-proof-nonce', 200, {status:'success'}).outcome, 'accepted');
  assert.equal(verifierProofObservation('wrong-proof-nonce', 200, {}).outcome, 'inconclusive');
  for (const body of [{error:'invalid_request'}, {}, null]) assert.equal(verifierProofObservation('wrong-proof-nonce', 400, body).outcome, 'inconclusive');
});

it('allows verifier faults only for an explicitly enabled presentation session', async () => {
  const request = (await import('supertest')).default;
  const { app } = await import('../src/server.js');
  const previous = process.env.ITB_FAULTS_ENABLED;
  try {
    delete process.env.ITB_FAULTS_ENABLED;
    await request(app).post('/session').send({sessionId:'fixture',deepLink:'openid4vp://?request_uri=x',fault:'wrong-proof-nonce'}).expect(400);
    process.env.ITB_FAULTS_ENABLED='true';
    await request(app).post('/session').send({sessionId:'fixture',deepLink:'openid4vp://?request_uri=x',fault:'unknown'}).expect(400);
    await request(app).post('/session').send({sessionId:'fixture',deepLink:'openid-credential-offer://?credential_offer_uri=x',fault:'wrong-proof-nonce'}).expect(400);
  } finally { if (previous === undefined) delete process.env.ITB_FAULTS_ENABLED; else process.env.ITB_FAULTS_ENABLED=previous; }
});

it('places each mutated proof inside a decryptable direct_post.jwt response', async () => {
  const holder = await jose.generateKeyPair('ES256',{extractable:true});
  const encryption = await jose.generateKeyPair('ECDH-ES',{crv:'P-256'});
  const key = await jose.exportJWK(holder.privateKey);
  const proof = await new jose.SignJWT({nonce:'nonce',aud:'verifier',sd_hash:'hash',iat:123})
    .setProtectedHeader({alg:'ES256',typ:'kb+jwt'}).sign(holder.privateKey);
  for (const fault of ['wrong-proof-nonce','invalid-proof-signature']) {
    const altered = await applyVerifierProofFault(proof,fault,key);
    const response = await new jose.EncryptJWT({vp_token:{pid:[`credential~${altered}`]},state:'state'})
      .setProtectedHeader({alg:'ECDH-ES',enc:'A256GCM'}).encrypt(encryption.publicKey);
    const decrypted = await jose.jwtDecrypt(response,encryption.privateKey);
    const sentProof = decrypted.payload.vp_token.pid[0].split('~')[1];
    assert.equal(sentProof,altered);
    if (fault === 'wrong-proof-nonce') assert.equal((await jose.jwtVerify(sentProof,holder.publicKey)).payload.nonce,'nonce-invalid');
    else await assert.rejects(jose.jwtVerify(sentProof,holder.publicKey));
  }
});
