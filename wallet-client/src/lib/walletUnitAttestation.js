/**
 * Wallet Unit Attestation (WUA) material for OAuth client authentication and credential binding.
 *
 * CS-01 uses local Wallet Provider fixture-signed WIA/KA material. The trust framework
 * and trusted-list validation are intentionally not implemented yet; local fixture
 * signatures and token shape are enough for conformance development.
 */

import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { decodeJwt, decodeProtectedHeader } from "jose";
import {
  ensureOrCreateEcKeyPair,
  generateDidJwkFromPrivateJwk,
  createWIA,
  createWUA,
  createOAuthClientAttestationJwt,
  createOAuthClientAttestationPopJwt,
  pemCertificateChainToX5c,
} from "./crypto.js";
import { assertOutboundClientIdAligned, isMastercardServer, MASTERCARD_CLIENT_ID } from "./walletClientId.js";
import { isWebuildCs01Profile } from "./profile.js";
import {
  allocateWuaStatusMaintenance,
  bindWuaStatusListAttestationJti,
  resetWuaStatusListForTests,
} from "./wuaStatusList.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WALLET_PROVIDER_KEY_PATH = path.resolve(__dirname, "../../x509EC/ec_private_pkcs8.key");
const WALLET_PROVIDER_CERT_PATH = path.resolve(__dirname, "../../x509EC/client_certificate.crt");
const CS01_WIA_TTL_SECONDS = 23 * 60 * 60;
const CS01_KA_TTL_HOURS = 23;
/** CS-04 Annex A.2 fixture URL for WSCD/keystore certification. */
export const CS04_KA_CERTIFICATION_URL =
  "https://wallet-provider.example/certification/wscd/GlobalPlatform/";
const issuedAttestationIds = new Set();

function assertCertificationUrl(certification, label = "KA payload") {
  if (typeof certification !== "string" || certification.trim() === "") {
    throw new AttestationSourceError(
      `${label} requires certification as a non-empty string URL, not a JSON object`,
    );
  }
  let parsed;
  try {
    parsed = new URL(certification);
  } catch {
    throw new AttestationSourceError(`${label} requires certification to be a valid absolute URL`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new AttestationSourceError(`${label} requires certification URL to use http or https`);
  }
}

export const ATTESTATION_SOURCES = Object.freeze({
  LOCAL_KEY: "local-key",
  /** Reserved for future trust-framework-backed Wallet Unit Attestation. */
  TRUST_FRAMEWORK: "trust-framework",
});

export const LOCAL_KEY_ATTESTATION_NOTE =
  "Wallet Unit Attestation is generated from local Wallet Provider fixture keys. Trust-framework-backed attestation is not yet implemented.";

export function validateWalletUnitKeyAttestation({ attestationJwt, proofPublicJwk, expectedNonce = null }) {
  if (typeof attestationJwt !== "string") {
    throw new AttestationSourceError("KA must be a compact JWT");
  }
  let header;
  let payload;
  try {
    header = decodeProtectedHeader(attestationJwt);
    payload = decodeJwt(attestationJwt);
  } catch (error) {
    throw new AttestationSourceError(`KA JWT cannot be decoded: ${error?.message || error}`);
  }
  if (header?.typ !== "key-attestation+jwt") {
    throw new AttestationSourceError("KA JOSE typ must be key-attestation+jwt");
  }
  if (!header?.alg || header.alg === "none" || !Array.isArray(header?.x5c) || header.x5c.length === 0) {
    throw new AttestationSourceError("KA JOSE header requires alg and x5c");
  }
  if (!Number.isInteger(payload?.iat) || !Number.isInteger(payload?.exp) || payload.exp <= payload.iat) {
    throw new AttestationSourceError("KA payload requires valid iat and exp");
  }
  if (!Array.isArray(payload?.attested_keys) || payload.attested_keys.length === 0) {
    throw new AttestationSourceError("KA payload requires a non-empty attested_keys array");
  }
  for (const field of ["key_storage", "user_authentication"]) {
    if (!Array.isArray(payload[field]) || payload[field].length === 0 || payload[field].some((value) => typeof value !== "string")) {
      throw new AttestationSourceError(`KA payload requires ${field} as a non-empty string array`);
    }
  }
  if (!Object.prototype.hasOwnProperty.call(payload, "certification")) {
    throw new AttestationSourceError("KA payload requires certification");
  }
  assertCertificationUrl(payload.certification);
  if (!payload?.key_storage_status?.status || !Number.isInteger(payload?.key_storage_status?.exp)) {
    throw new AttestationSourceError("KA payload requires key_storage_status with status and exp");
  }
  const attested = payload.attested_keys[0];
  if (proofPublicJwk && (attested.kty !== proofPublicJwk.kty || attested.crv !== proofPublicJwk.crv ||
      attested.x !== proofPublicJwk.x || attested.y !== proofPublicJwk.y)) {
    throw new AttestationSourceError("KA attested_keys[0] does not match the proof signing key");
  }
  if (expectedNonce != null && payload.nonce !== expectedNonce) {
    throw new AttestationSourceError("KA nonce does not match the issuer c_nonce");
  }
  return { header, payload };
}

export class AttestationSourceError extends Error {
  constructor(message) {
    super(message);
    this.name = "AttestationSourceError";
    this.errorCode = "invalid_attestation_source";
  }
}

export function normalizeAttestationSource(value) {
  if (value == null || value === "" || value === ATTESTATION_SOURCES.LOCAL_KEY) {
    return ATTESTATION_SOURCES.LOCAL_KEY;
  }
  if (value === ATTESTATION_SOURCES.TRUST_FRAMEWORK) {
    return ATTESTATION_SOURCES.TRUST_FRAMEWORK;
  }
  throw new AttestationSourceError(
    `Unknown WALLET_ATTESTATION_SOURCE '${value}'. Supported values: ${ATTESTATION_SOURCES.LOCAL_KEY}`,
  );
}

export function resolveAttestationSource(profile, env = process.env) {
  const requested = normalizeAttestationSource(env.WALLET_ATTESTATION_SOURCE);
  if (requested === ATTESTATION_SOURCES.TRUST_FRAMEWORK) {
    throw new AttestationSourceError(
      "Trust-framework-backed Wallet Unit Attestation is not yet implemented; only local-key attestation is available",
    );
  }
  if (isWebuildCs01Profile(profile) && requested !== ATTESTATION_SOURCES.LOCAL_KEY) {
    throw new AttestationSourceError(
      "WE BUILD CS-01 profile currently supports only local Wallet Provider fixture attestation",
    );
  }
  return ATTESTATION_SOURCES.LOCAL_KEY;
}

export function describeAttestationConfiguration(profile, env = process.env) {
  const source = resolveAttestationSource(profile, env);
  return {
    source,
    trustFrameworkIntegrated: false,
    localKeyAttestationOnly: true,
    implementationNote: LOCAL_KEY_ATTESTATION_NOTE,
    cs01UsesHeadersOnly: isWebuildCs01Profile(profile),
  };
}

/** CS-01 uses Wallet Unit Attestation headers only; no parallel OAuth body client_assertion. */
export function allowsLegacyBodyClientAssertion(profile) {
  return !isWebuildCs01Profile(profile);
}

/**
 * Compatibility-only body client_assertion JWT (legacy mixed client authentication).
 * CS-01 must not use this; client authentication is Wallet Unit Attestation headers only.
 */
export async function createLegacyBodyClientAssertionJwt({
  keyPath,
  audience,
  alg = "ES256",
  ttlHours = 1,
}) {
  const { privateJwk, publicJwk } = await ensureOrCreateEcKeyPair(keyPath, alg);
  const issuer = generateDidJwkFromPrivateJwk(publicJwk);
  return createWIA({
    privateJwk,
    publicJwk,
    issuer,
    audience,
    alg,
    ttlHours,
  });
}

function loadWalletProviderFixtureMaterial() {
  const privateKeyPem = fs.readFileSync(WALLET_PROVIDER_KEY_PATH, "utf8");
  const certPem = fs.readFileSync(WALLET_PROVIDER_CERT_PATH, "utf8");
  return {
    privateKeyPem,
    x5c: pemCertificateChainToX5c(certPem),
  };
}

function markAttestationJwtUsedOnce(jwt, label) {
  const payload = decodeJwt(jwt);
  const jti = payload?.jti;
  if (!jti) {
    throw new AttestationSourceError(`${label} is missing jti for single-use lifecycle tracking`);
  }
  if (issuedAttestationIds.has(jti)) {
    throw new AttestationSourceError(`${label} jti '${jti}' was already used in this wallet-client process`);
  }
  issuedAttestationIds.add(jti);
  return jti;
}

function publicJwkMatches(left, right) {
  if (!left || !right) return false;
  const fields = left.kty === "RSA" ? ["kty", "n", "e"] : ["kty", "crv", "x", "y"];
  return fields.every((field) => left[field] && left[field] === right[field]);
}

export function resetWalletUnitAttestationLifecycleForTests() {
  issuedAttestationIds.clear();
  resetWuaStatusListForTests();
}

export function getWalletUnitAttestationLifecycleStateForTests() {
  return { usedJwtIds: Array.from(issuedAttestationIds) };
}

async function createLocalKeyWalletUnitAttestationClientAuth({
  keyPath,
  clientId,
  endpointAudience,
  authorizationServerIssuer,
  alg = "ES256",
  challenge = null,
  cnfKeyPair = null,
  cs01 = false,
  reuseAttestationJwt = null,
}) {
  const cnfKeys = cnfKeyPair || (await ensureOrCreateEcKeyPair(keyPath, alg));
  const { privateJwk, publicJwk } = cnfKeys;
  const mastercard = clientId === MASTERCARD_CLIENT_ID || isMastercardServer(endpointAudience);
  const configured = process.env.WALLET_WIA_TTL_SECONDS?.trim();
  const ttlSeconds = configured ? Number(configured) : (mastercard || !cs01 ? 300 : CS01_WIA_TTL_SECONDS);
  if (!Number.isInteger(ttlSeconds) || ttlSeconds < 1 || (configured && ttlSeconds > 300)) {
    throw new AttestationSourceError("WALLET_WIA_TTL_SECONDS must be an integer from 1 to 300");
  }
  let attestationJwt = reuseAttestationJwt || null;
  let attestationJti = null;
  if (attestationJwt) {
    let reusedPayload;
    try {
      reusedPayload = decodeJwt(attestationJwt);
    } catch (error) {
      throw new AttestationSourceError(`Reused WIA cannot be decoded: ${error?.message || error}`);
    }
    if (!publicJwkMatches(reusedPayload?.cnf?.jwk, publicJwk)) {
      throw new AttestationSourceError("Reused WIA cnf.jwk does not match the session client key");
    }
    const { exp, iat } = reusedPayload;
    const now = Math.floor(Date.now() / 1000);
    if (!Number.isSafeInteger(exp) || !Number.isSafeInteger(iat) ||
        iat > now || exp <= now + 1 || exp - iat > ttlSeconds) {
      attestationJwt = null;
    } else {
      attestationJti = reusedPayload.jti || null;
    }
  }
  if (!attestationJwt) {
    const now = Math.floor(Date.now() / 1000);
    const walletProvider = cs01 ? loadWalletProviderFixtureMaterial() : null;
    const clientStatus = cs01 ? await allocateWuaStatusMaintenance({ kind: "wia", now }) : null;
    attestationJwt = await createOAuthClientAttestationJwt({
      privateJwk,
      privateKeyPem: walletProvider?.privateKeyPem || null,
      publicJwk,
      issuer: cs01 ? null : clientId,
      subject: clientId,
      audience: endpointAudience,
      cnfJwk: publicJwk,
      alg,
      ttlSeconds,
      includeJwkHeader: !cs01,
      headerParams: cs01 ? { x5c: walletProvider.x5c } : null,
      extraClaims: cs01
        ? {
            wallet_name: "Test Wallet Client",
            wallet_version: "1.0.0",
            wallet_link: "https://wallet-provider.example/wallet-client",
            wallet_solution_certification_information: {
              scheme: "local-dev-fixture",
              assurance: "not-trust-framework-validated",
            },
            client_status: {
              status: clientStatus.status,
              exp: clientStatus.exp,
            },
          }
        : null,
    });
    attestationJti = markAttestationJwtUsedOnce(attestationJwt, "WIA");
    if (clientStatus) {
      await bindWuaStatusListAttestationJti({
        kind: "wia",
        idx: clientStatus.idx,
        jti: attestationJti,
      });
    }
  }
  const popJwt = await createOAuthClientAttestationPopJwt({
    privateJwk,
    publicJwk,
    issuer: clientId,
    audience: authorizationServerIssuer,
    alg,
    challenge,
  });
  assertOutboundClientIdAligned({ clientId, attestationJwt, popJwt });
  return {
    source: ATTESTATION_SOURCES.LOCAL_KEY,
    trustFrameworkIntegrated: false,
    cnfKeyPair: cnfKeys,
    attestationJti,
    headers: {
      "OAuth-Client-Attestation": attestationJwt,
      "OAuth-Client-Attestation-PoP": popJwt,
    },
  };
}

/**
 * Wallet Unit Attestation for PAR and Token client authentication (OAuth-Client-Attestation headers).
 */
export async function createWalletUnitAttestationClientAuth({
  profile,
  keyPath,
  clientId,
  endpointAudience,
  authorizationServerIssuer,
  alg = "ES256",
  stage = "client authentication",
  challenge = null,
  cnfKeyPair = null,
  reuseAttestationJwt = null,
}) {
  const source = resolveAttestationSource(profile);
  switch (source) {
    case ATTESTATION_SOURCES.LOCAL_KEY:
      return {
        ...(await createLocalKeyWalletUnitAttestationClientAuth({
          keyPath,
          clientId,
          endpointAudience,
          authorizationServerIssuer,
          alg,
          challenge,
          cnfKeyPair,
          cs01: isWebuildCs01Profile(profile),
          reuseAttestationJwt,
        })),
        stage,
        implementationNote: LOCAL_KEY_ATTESTATION_NOTE,
      };
    default:
      throw new AttestationSourceError(
        `Unsupported Wallet Unit Attestation source '${source}' for ${stage}`,
      );
  }
}

/**
 * Wallet Unit Key Attestation JWT used as proof key_attestation at the Credential Endpoint.
 */
export async function createWalletUnitCredentialKeyAttestation({
  profile,
  keyPath,
  proofPublicJwk,
  credentialEndpoint,
  subjectPrivateJwk = null,
  subjectPublicJwk = null,
  nonce = null,
  alg = "ES256",
  ttlHours = 24,
}) {
  const source = resolveAttestationSource(profile);
  const cs01 = isWebuildCs01Profile(profile);
  const signingKeys =
    subjectPrivateJwk && subjectPublicJwk
      ? { privateJwk: subjectPrivateJwk, publicJwk: subjectPublicJwk }
      : await ensureOrCreateEcKeyPair(keyPath, alg);
  const { privateJwk, publicJwk } = signingKeys;
  const now = Math.floor(Date.now() / 1000);
  const walletProvider = cs01 ? loadWalletProviderFixtureMaterial() : null;
  const issuer = cs01 ? null : generateDidJwkFromPrivateJwk(publicJwk);
  const keyStorageStatus = cs01 ? await allocateWuaStatusMaintenance({ kind: "ka", now }) : null;
  const attestationJwt = await createWUA({
    privateJwk,
    privateKeyPem: walletProvider?.privateKeyPem || null,
    publicJwk,
    issuer,
    audience: cs01 ? null : credentialEndpoint,
    attestedKeys: [proofPublicJwk],
    eudiWalletInfo: cs01
      ? null
      : {
          general_info: {
            name: "Test Wallet Client",
            version: "1.0.0",
          },
          key_storage_info: {
            storage_type: "software",
            protection_level: "software",
          },
        },
    headerParams: cs01 ? { x5c: walletProvider.x5c } : null,
    includeJwkHeader: !cs01,
    extraClaims: cs01
      ? {
          ...(nonce ? { nonce } : {}),
          key_storage: ["iso_18045_high"],
          user_authentication: ["iso_18045_high"],
          certification: CS04_KA_CERTIFICATION_URL,
          key_storage_status: {
            status: keyStorageStatus.status,
            exp: keyStorageStatus.exp,
          },
        }
      : null,
    alg,
    ttlHours: cs01 ? CS01_KA_TTL_HOURS : ttlHours,
  });
  const attestationJti = markAttestationJwtUsedOnce(attestationJwt, "KA");
  if (keyStorageStatus) {
    await bindWuaStatusListAttestationJti({
      kind: "ka",
      idx: keyStorageStatus.idx,
      jti: attestationJti,
    });
  }
  return {
    source,
    trustFrameworkIntegrated: false,
    attestationJwt,
    attestationJti,
    implementationNote: LOCAL_KEY_ATTESTATION_NOTE,
  };
}

/** @deprecated Use createWalletUnitAttestationClientAuth().headers instead. */
export async function buildOAuthClientAttestationHeaders(options) {
  const result = await createWalletUnitAttestationClientAuth({
    profile: options.profile,
    keyPath: options.keyPath,
    clientId: options.clientId,
    endpointAudience: options.endpointAudience,
    authorizationServerIssuer: options.authorizationServerIssuer,
    alg: options.alg,
    stage: "legacy wrapper",
  });
  return result.headers;
}
