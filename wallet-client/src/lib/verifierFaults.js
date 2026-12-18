import { decodeJwt, decodeProtectedHeader, importJWK, SignJWT } from 'jose';

export const isVerifierProofFault = value => value === 'wrong-proof-nonce' || value === 'invalid-proof-signature';

export async function applyVerifierProofFault(proof, fault, privateJwk) {
  if (!isVerifierProofFault(fault)) throw new Error('invalid verifier proof fault');
  if (fault === 'wrong-proof-nonce') {
    const payload = decodeJwt(proof);
    if (typeof payload.nonce !== 'string' || !payload.nonce) throw new Error('missing proof nonce');
    const key = await importJWK(privateJwk, 'ES256');
    return new SignJWT({...payload,nonce:payload.nonce + '-invalid'})
      .setProtectedHeader(decodeProtectedHeader(proof)).sign(key);
  }
  const parts = proof.split('.');
  if (parts.length !== 3) throw new Error('invalid key-binding proof');
  const signature = Buffer.from(parts[2], 'base64url');
  if (!signature.length) throw new Error('missing proof signature');
  signature[0] ^= 1;
  parts[2] = signature.toString('base64url');
  return parts.join('.');
}

export function verifierProofObservation(fault, status, body) {
  if (!isVerifierProofFault(fault)) throw new Error('invalid verifier proof fault');
  const expected = fault === 'wrong-proof-nonce' ? 'invalid_nonce' : 'invalid_key_binding_jwt';
  const outcome = status >= 200 && status < 300 && (body?.status === 'success' || body?.verified === true) ? 'accepted'
    : status >= 400 && status < 500 && body?.error === expected ? 'rejected' : 'inconclusive';
  return { actor:'verifier', stage:'response', rule:fault, status, outcome, ...(body?.error && {error:body.error}) };
}
