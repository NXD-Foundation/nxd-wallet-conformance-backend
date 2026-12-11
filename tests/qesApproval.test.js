import { handleCredentialGenerationBasedOnFormat } from "../utils/credGenerationUtils.js";
import { generateKeyPair, exportJWK, SignJWT, decodeJwt } from "jose";
import { expect } from 'chai';
import { createHash } from 'crypto';
import { createQesApprovalTransactionData, QES_APPROVAL_DCQL_QUERY } from '../utils/routeUtils.js';
import { validateCs02KeyBindingJwtClaims } from '../utils/cs02VerifierResponse.js';
import { buildCs02TransactionDataProofClaims } from '../wallet-client/src/lib/presentation.js';
import fs from 'node:fs';

describe('QTSP test approval credential', () => {
  it('issues the dedicated holder-bound SD-JWT through the credential generation entry point', async () => {
    const { publicKey, privateKey } = await generateKeyPair('ES256');
    const jwk = await exportJWK(publicKey);
    const proof = await new SignJWT({iss:'holder',aud:'http://localhost:3000',nonce:'test'})
      .setProtectedHeader({alg:'ES256',typ:'openid4vci-proof+jwt',jwk}).sign(privateKey);
    const token = await handleCredentialGenerationBasedOnFormat({vct:'urn:webuild:itb:test:qes-approval:1',proofs:{jwt:[proof]}}, {signatureType:'kid-jwk',isHaip:false}, 'http://localhost:3000','dc+sd-jwt');
    const issued = decodeJwt(token.split('~')[0]);
    expect(issued.vct).to.equal('urn:webuild:itb:test:qes-approval:1');
    expect(issued.cnf.jwk).to.deep.equal(jwk);
  });
  it('does not authorize an approval request using PID or unrelated credential queries', () => {
    const encoded = Buffer.from(JSON.stringify(createQesApprovalTransactionData())).toString('base64url');
    expect(() => buildCs02TransactionDataProofClaims([encoded], {id:'qes-approval-01',meta:{vct_values:['urn:eudi:pid:1']}})).to.throw(/not issued for QES approval/);
    expect(buildCs02TransactionDataProofClaims([encoded], {id:'pid',meta:{vct_values:['urn:eudi:pid:1']}})).not.to.have.property('org.cloudsignatureconsortium.dm.1.qesApproval');
  });
  it('requests an issued approval credential instead of binding a PID', () => {
    const config = JSON.parse(fs.readFileSync(new URL('../data/issuer-config.json', import.meta.url)));
    const query = QES_APPROVAL_DCQL_QUERY.credentials[0];
    expect(config.credential_configurations_supported[query.meta.vct_values[0]].format).to.equal('dc+sd-jwt');
    expect(createQesApprovalTransactionData().credential_ids).to.deep.equal([query.id]);
  });
  it('rejects approval responses carrying only generic transaction hashes or a tampered approval', () => {
    const encoded = Buffer.from(JSON.stringify(createQesApprovalTransactionData())).toString('base64url');
    const claims = buildCs02TransactionDataProofClaims([encoded]);
    expect(claims['org.cloudsignatureconsortium.dm.1.qesApproval']).to.equal(createHash('sha256').update(encoded).digest('base64'));
    const input = { kbHeader: {typ:'kb+jwt',alg:'ES256'}, kbPayload: {nonce:'n1',aud:'client',iat:Math.floor(Date.now()/1000),sd_hash:'abc',...claims},sessionNonce:'n1',clientId:'client',transactionData:[encoded],options:{strict:true}};
    expect(() => validateCs02KeyBindingJwtClaims(input)).not.to.throw();
    delete input.kbPayload['org.cloudsignatureconsortium.dm.1.qesApproval'];
    expect(() => validateCs02KeyBindingJwtClaims(input)).to.throw(/qesApproval/);
    input.kbPayload['org.cloudsignatureconsortium.dm.1.qesApproval']='tampered';
    expect(() => validateCs02KeyBindingJwtClaims(input)).to.throw(/qesApproval/);
  });
});
