import { X509Certificate } from 'node:crypto';
import { decodeProtectedHeader, importX509, jwtVerify, exportJWK } from 'jose';
import { certificatesFromX5c } from '../../../trust/crypto.js';
import { decodeRegistrationCertificate } from '../../../utils/wrprc.js';
import { evaluateWuaStatusList, parseReferencedTokenStatus } from '../../../utils/wuaStatusListVerifier.js';

function reject(message) { throw new Error(`Issuer WRPRC: ${message}`); }

/** Validate optional issuance registration before any token or credential request. */
export async function validateIssuerRegistration({ metadata, configuration, checkTrust, checkStatus = evaluateWuaStatusList }) {
  if (metadata.issuer_info === undefined) return null;
  if (!Array.isArray(metadata.issuer_info)) reject('issuer_info must be an array');
  const entries = metadata.issuer_info.filter(entry => entry?.format === 'registration_cert');
  if (!entries.length) return null;
  if (entries.length !== 1) reject('ambiguous registration certificates');
  const token = decodeRegistrationCertificate(entries[0].data);
  const header = decodeProtectedHeader(token);
  if (header.typ !== 'rc-wrp+jwt') reject('unsupported certificate type');
  const chain = certificatesFromX5c(header.x5c);
  const { payload } = await jwtVerify(token, await importX509(chain[0], header.alg), { requiredClaims: ['sub', 'iat'] });
  const subject = new X509Certificate(Buffer.from(metadata._metadataX5c?.[0] || '', 'base64')).subject;
  const entityId = subject.match(/(?:^|\n)(?:organizationIdentifier|2\.5\.4\.97|serialNumber|2\.5\.4\.5)\s*=\s*([^\n]+)/)?.[1]?.trim();
  if (!entityId || payload.sub !== entityId) reject('subject does not match WRPAC');
  if (payload.iat > Math.floor(Date.now() / 1000) + 60) reject('iat is in the future');
  if (!Array.isArray(payload.policy_id) || !payload.policy_id.includes('0.4.0.19475.3.1')) reject('required policy_id missing');
  const providerEntitlements = ['PID_Provider', 'QEAA_Provider', 'Non_Q_EAA_Provider', 'PUB_EAA_Provider'];
  if (!Array.isArray(payload.entitlements) || !providerEntitlements.some(role => payload.entitlements.includes(`https://uri.etsi.org/19475/Entitlement/${role}`))) reject('attestation provider entitlement missing');
  const decision = await checkTrust({ certificatePem: chain[0], certificateChain: chain, role: 'wrprc-provider', operation: 'wallet-verify-issuer-registration' });
  if (!decision?.trusted) reject('registration signer is not trusted');
  const reference = parseReferencedTokenStatus({ status: payload.status }, { required: true });
  const status = await checkStatus({ ...reference, verificationJwk: await exportJWK(await importX509(chain[0], header.alg)), allowHeaderKey: false });
  if (!status?.ok) reject('registration status is not valid');
  const registered = assertIssuerCredentialScope(payload, configuration);
  return { verified: true, registrar: payload.iss || null, credentialTypes: registered.flatMap(entry => {
    const meta = typeof entry.meta === 'string' ? JSON.parse(entry.meta) : entry.meta;
    return meta?.vct_values || [meta?.doctype_value].filter(Boolean);
  }) };
}

function assertIssuerCredentialScope(payload, configuration) {
  const registered = payload.provides_attestations;
  if (!Array.isArray(registered) || !registered.length) reject('provides_attestations missing');
  const covered = registered.some(entry => {
    if (entry.format !== configuration?.format) return false;
    const meta = typeof entry.meta === 'string' ? JSON.parse(entry.meta) : entry.meta;
    return configuration.format === 'mso_mdoc' ? meta?.doctype_value === configuration.doctype
      : configuration.format === 'dc+sd-jwt' && Array.isArray(meta?.vct_values) && meta.vct_values.includes(configuration.vct);
  });
  if (!covered) reject('requested credential type is not registered');
  return registered;
}
