import { matchesAuthorizationServer, matchesCredentialIssuer, minimumPid, protocolIssuer, protocolPaths, sessionAuthorizationServer } from "../../utils/minimumIssuer.js";
import { withDpcCardDisplay } from "../../utils/dpcCardDisplay.js";
import { assertProfileCredential, sessionIssuerUrl } from "../../utils/issuerProfiles.js";
import express from "express";
import fs from "fs";
import path from "path";
import { createHash } from "node:crypto";
import { v4 as uuidv4 } from "uuid";
import {
  pemToJWK,
  generateNonce,
  base64UrlEncodeSha256,
  jarOAutTokenResponse,
} from "../../utils/cryptoUtils.js";
import { resolveProofJwtPublicJwk } from "../../utils/proofJwtResolver.js";
import {
  ISSUANCE_ACCESS_TOKEN_TTL_SECONDS as TOKEN_EXPIRES_IN,
  buildAccessToken,
  generateRefreshToken,
  buildIdToken,
  isDpopBoundAccessTokenJwt,
  parseAndValidateResourceAuthorizationHeader,
} from "../../utils/tokenUtils.js";

import {
  getAuthCodeSessions,
  getAuthCodeAuthorizationDetail,
} from "../../services/cacheService.js";

import {
  storePreAuthSession,
  getPreAuthSession,
  getSessionKeyFromAccessToken,
  getCodeFlowSession,
  storeCodeFlowSession,
  updateDcApiIssuanceProgress,
  getSessionKeyAuthCode,
  getSessionAccessToken,
  reserveBusinessWalletAttestation,
  storeBusinessWalletDpopNonce,
  consumeBusinessWalletDpopNonce,
  lookupIssuanceRefreshToken,
  redeemPreAuthorizedTokenSession,
  findDeferredSessionByTransactionId,
  storeNonce,
  checkNonce,
  deleteNonce,
  logError,
  logInfo,
  logWarn,
} from "../../services/cacheServiceRedis.js";
import { makeSessionLogger, logHttpRequest, logHttpResponse } from "../../utils/sessionLogger.js";
import {
  persistRefreshBindingForIssuance,
  handleRefreshTokenGrant,
  resolveTokenSessionPersistence,
  mapIssuanceTokenError,
  resolveIssuanceCredentialConfigurationIds,
} from "../../utils/issuanceRefreshToken.js";

import { assertIssuanceAccessTokenActive } from "../../utils/issuanceAccessToken.js";

import * as jose from "jose";
import { SDJwtVcInstance } from "@sd-jwt/sd-jwt-vc";
import {
  createSignerVerifier,
  digest,
  generateSalt,
  createSignerVerifierX509,
  pemToBase64Der,
} from "../../utils/sdjwtUtils.js";
import jwt from "jsonwebtoken";

import {
  handleCredentialGenerationBasedOnFormat,
  handleCredentialGenerationBasedOnFormatDeferred,
  resolveIssuerSigningMaterial,
} from "../../utils/credGenerationUtils.js";
import {
  validateWIA,
  validateWUA,
  extractWIAFromTokenRequest,
  extractWUAFromCredentialRequest,
  proofKeyMatchesWUAAttestedKeys,
  proofKeyMatchesAnyAttestedKey,
  bindSessionLoggingContext,
} from "../../utils/routeUtils.js";
import {
  decryptCredentialRequestJwe,
  encryptCredentialResponseToJwe,
  validateCredentialResponseEncryptionForRequest,
  validateCredentialResponseEncryptionParams,
  getCredentialResponseEncryptionMetadata,
  INVALID_ENCRYPTION_PARAMETERS,
} from "../../utils/credentialResponseEncryption.js";
import {
  validateOAuthClientAttestationFromRequest,
  getTrustedClientAttesterJwks,
} from "../../utils/oauthClientAttestation.js";
import {
  applyWiaStatusEvidenceToSession,
  evaluateWuaStatusList,
  parseReferencedTokenStatus,
  statusListLogDetails,
  STATUS_VALID,
} from "../../utils/wuaStatusListVerifier.js";
import {
  isWuaRequiredCredentialId,
  validateKaLevelsAgainstMetadata,
  sessionRequiresWua,
  shouldEnforceWuaStatusLists,
  shouldEnforceCredentialKeyAttestation,
  shouldRequireWiaClientAttestation,
  isScaOnlyWuaIssuance,
  credentialConfigRequiresKeyAttestation,
  proofTypeKeyForCredentialRequest,
} from "../../utils/wuaEnforcementPolicy.js";
import { applyScaWuaExpiryHint } from "../../utils/ts12PaymentUtils.js";
import {
  DEFERRED_CREDENTIAL_POLL_INTERVAL_SECONDS,
  advanceDeferredCredentialPollState,
  getDeferredSessionAccessToken,
  isDeferredCredentialDenied,
} from "../../utils/deferredCredentialPoll.js";
import { applyIssuerOwnedCredentialStatus, issueDeferredCredentialOnce, publishedCredentialStatus, recordCredentialStatus } from "../../utils/credentialStatusIssuance.js";
import { bu6AlwaysPublishesStatusList } from "../../utils/bu6CredentialPayloads.js";
import { sessionRevocationEnabled } from "../../utils/sessionContext.js";
import { sessionWalletAttestation } from "../../utils/sessionContext.js";
import {
  parseProofAttestationJwtFromCredentialProofs,
  verifyKeyAttestationProofChain,
} from "../../utils/keyAttestationProof.js";
import {
  isTrustFrameworkSession,
  checkWalletProviderTrust,
  recordTrustDecision,
  recordTrustFailure,
  trustDecisionAccepted,
} from "../../utils/trustFrameworkPolicy.js";
import { offeredCredentialConfigurationIds } from "../../utils/dcApiIssuance.js";
import {
  applyTokenClientBindingToSession,
  assertOpenid4VciProofIssClaim,
  getProofIssBindingFromSession,
  resolveTokenClientBinding,
} from "../../utils/openid4vciProofIss.js";
import { allocateIssuedCredentialStatus } from "../../utils/credentialStatusList.js";

const sharedRouter = express.Router();

// Configuration constants
const getServerUrl = () => process.env.SERVER_URL || "http://localhost:3000";
const SERVER_URL = getServerUrl(); // Keep for backward compatibility
const NONCE_EXPIRES_IN = 86400;
const DPOP_MAX_IAT_SKEW_SECONDS = 300; // 5 minutes clock skew window
const DPOP_MAX_FUTURE_IAT_SKEW_SECONDS = 60; // allow small future skew

// In-memory cache for DPoP jti replay detection (per-process)
// Maps jti -> iat (seconds since epoch)
const usedDpopJtis = new Map();
const dpopNonces = new Map(); // nonce -> { endpoint: string, used: boolean }

const isDpopJtiReplay = (jti, iatSeconds) => {
  const nowSeconds = Math.floor(Date.now() / 1000);

  // Garbage collect old entries outside replay window
  for (const [storedJti, storedIat] of usedDpopJtis.entries()) {
    if (storedIat < nowSeconds - DPOP_MAX_IAT_SKEW_SECONDS) {
      usedDpopJtis.delete(storedJti);
    }
  }

  const existingIat = usedDpopJtis.get(jti);
  if (existingIat && existingIat >= nowSeconds - DPOP_MAX_IAT_SKEW_SECONDS) {
    return true;
  }

  usedDpopJtis.set(jti, iatSeconds);
  return false;
};

// Specification references
const SPEC_REFS = {
  VCI_1_0: "https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html",
  VCI_CREDENTIAL_REQUEST: "https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-credential-request",
  VCI_PROOF: "https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-proof-types",
  VP_1_0: "https://openid.net/specs/openid-4-verifiable-presentations-1_0.html",
};

// Error messages
const ERROR_MESSAGES = {
  INVALID_REQUEST: "The request is missing the 'code' or 'pre-authorized_code' parameter.",
  INVALID_GRANT: "Invalid or expired pre-authorized code.",
  INVALID_GRANT_CODE: "Invalid or expired authorization code or session not found.",
  PKCE_FAILED: "PKCE verification failed.",
  UNSUPPORTED_GRANT: "Grant type is not supported.",
  INVALID_CREDENTIAL_REQUEST: "Must provide exactly one of credential_identifier or credential_configuration_id",
  INVALID_CREDENTIAL_IDENTIFIER: "Credential identifier is not supported",
  INVALID_CREDENTIAL_CONFIGURATION_ID: "Credential configuration ID is not supported",
  INVALID_PROOF: "No proof information found",
  INVALID_PROOF_MALFORMED: "Proof JWT is malformed or missing algorithm.",
  INVALID_PROOF_ALGORITHM: "Proof JWT uses an unsupported algorithm",
  INVALID_PROOF_PUBLIC_KEY: "Public key for proof verification not found in JWT header.",
  INVALID_PROOF_UNABLE: "Unable to determine public key for proof verification.",
  INVALID_PROOF_SIGNATURE: "Proof JWT signature verification failed",
  INVALID_PROOF_ISS: "Proof JWT iss claim is invalid.",
  INVALID_PROOF_NONCE: "Proof JWT nonce is invalid, expired, or already used.",
  INVALID_TRANSACTION: "Invalid transaction ID",
  SERVER_ERROR: "An error occurred during proof validation.",
  SESSION_LOST: "Session lost after proof validation.",
  CREDENTIAL_DENIED: "Credential request denied",
  STORAGE_FAILED: "Storage operation failed",
  NONCE_GENERATION_FAILED: "Nonce generation failed",
  AUTHORIZATION_PENDING: "Authorization pending",
  SLOW_DOWN: "Slow down"
};


/** OAuth/OID4VCI error names attached as `errorCode` on Errors from validateCredentialRequest */
const CREDENTIAL_REQUEST_ERROR_CODES = {
  INVALID_CREDENTIAL_REQUEST: "invalid_credential_request",
  UNKNOWN_CREDENTIAL_CONFIGURATION: "unknown_credential_configuration",
  UNKNOWN_CREDENTIAL_IDENTIFIER: "unknown_credential_identifier",
};


async function evaluateRequiredIssuanceStatusList({ uri, idx, verificationJwk, kind, slog, logPrefix, allowHeaderKey = true }) {
  try {
    const result = await evaluateWuaStatusList({ uri, idx, verificationJwk, kind, allowHeaderKey });
    if (slog) {
      try { slog(`${logPrefix} status-list validated`, statusListLogDetails(result)); } catch {}
    }
    return { ok: true, result };
  } catch (error) {
    if (slog) {
      try {
        slog(`${logPrefix} [ERROR] status-list validation failed`, statusListLogDetails(error, { uri, idx }));
      } catch {}
    }
    return { ok: false, error };
  }
}


async function respondInvalidNonceCredentialError(res, error, ctx) {
  const { sessionObject, sessionKey, flowType, sessionId } = ctx;
  const errorResponse = {
    error: "invalid_nonce",
    error_description: error.message,
  };
  try {
    const refreshedNonce = generateNonce();
    await storeNonce(refreshedNonce, NONCE_EXPIRES_IN, sessionObject?.protocolProfile);
    if (sessionObject && sessionKey) {
      sessionObject.c_nonce = refreshedNonce;
      if (flowType === "code") {
        await storeCodeFlowSession(sessionKey, sessionObject);
      } else {
        await storePreAuthSession(sessionKey, sessionObject);
      }
    }
    errorResponse.c_nonce = refreshedNonce;
    errorResponse.c_nonce_expires_in = NONCE_EXPIRES_IN;
  } catch (nonceError) {
    console.error("Failed to issue refreshed c_nonce after invalid_nonce:", nonceError);
    if (sessionId) {
      await logError(sessionId, "Failed to issue refreshed c_nonce after invalid_nonce", {
        error: nonceError.message,
      }).catch(() => {});
    }
  }
  return res.status(400).json(errorResponse);
}


function credentialValidationError(message, errorCode) {
  const err = new Error(message);
  err.errorCode = errorCode;
  return err;
}

// Helper function to extract sessionId from sessionKey
// sessionKey can be in format "code-flow-sessions:uuid" or just "uuid"
const extractSessionId = (sessionKey) => {
  if (!sessionKey) return null;
  // If sessionKey contains a colon, extract the part after it
  const parts = sessionKey.split(':');
  return parts.length > 1 ? parts[parts.length - 1] : sessionKey;
};

export function notificationStoreForFlow(flowType) {
  return flowType === "code" ? storeCodeFlowSession : storePreAuthSession;
}

export function isNotificationEventAllowedForSession(sessionObject, event) {
  return sessionObject?.dcApi !== true || ["credential_accepted", "credential_failure", "credential_deleted"].includes(event);
}

// Helper to load issuer configuration
const loadIssuerConfig = () => {
  try {
    const configPath = path.join(process.cwd(), "data", "issuer-config.json");
    const configFile = fs.readFileSync(configPath, "utf-8");
    return JSON.parse(configFile);
  } catch (error) {
    console.error("Error loading issuer config:", error);
    throw new Error("Failed to load issuer configuration");
  }
};

// Load cryptographic keys
const loadCryptographicKeys = () => {
  try {
    const privateKey = fs.readFileSync("./private-key.pem", "utf-8");
    const publicKeyPem = fs.readFileSync("./public-key.pem", "utf-8");
    const privateKeyPemX509 = fs.readFileSync("./x509EC/ec_private_pkcs8.key", "utf8");
    const certificatePemX509 = fs.readFileSync("./x509EC/client_certificate.crt", "utf8");

    return {
      privateKey,
      publicKeyPem,
      privateKeyPemX509,
      certificatePemX509
    };
  } catch (error) {
    console.error("Error loading cryptographic keys:", error);
    throw new Error("Failed to load cryptographic keys");
  }
};

// Initialize cryptographic components
const initializeCrypto = async () => {
  try {
    const keys = loadCryptographicKeys();
    const { signer, verifier } = await createSignerVerifierX509(
      keys.privateKeyPemX509,
      keys.certificatePemX509
    );
    return { signer, verifier, keys };
  } catch (error) {
    console.error("Error initializing crypto:", error);
    throw new Error("Failed to initialize cryptographic components");
  }
};

// Parse authorization details
const parseAuthorizationDetails = (authorizationDetails) => {
  if (!authorizationDetails) return null;

  try {
    let parsedAuthDetails = authorizationDetails;
    
    // If it's a string, it might be URL-encoded JSON
    if (typeof parsedAuthDetails === "string") {
      parsedAuthDetails = JSON.parse(decodeURIComponent(parsedAuthDetails));
    }

    // Validate it's a non-empty array
    if (!Array.isArray(parsedAuthDetails) || parsedAuthDetails.length === 0) {
      console.warn("authorization_details provided but was not a non-empty array or was malformed.");
      return null;
    }

    // Check for credential_configuration_id
    if (!parsedAuthDetails[0].credential_configuration_id) {
      console.warn("authorization_details provided but missing credential_configuration_id in the first element.");
      return null;
    }

    return parsedAuthDetails;
  } catch (error) {
    console.error("Error parsing authorization_details:", error);
    return null;
  }
};

  // Validate credential request parameters
const validateCredentialRequest = (requestBody, sessionId = null) => {
  const { credential_identifier, credential_configuration_id } = requestBody;

  if ((credential_identifier && credential_configuration_id) ||
      (!credential_identifier && !credential_configuration_id)) {
    const received = credential_identifier && credential_configuration_id
      ? "both credential_identifier and credential_configuration_id"
      : "neither credential_identifier nor credential_configuration_id";
    throw credentialValidationError(
      `${ERROR_MESSAGES.INVALID_CREDENTIAL_REQUEST}. Received: ${received}, expected: exactly one`,
      CREDENTIAL_REQUEST_ERROR_CODES.INVALID_CREDENTIAL_REQUEST
    );
  }

  const issuerConfigForCredentialId = loadIssuerConfig();
  const credConfig =
    issuerConfigForCredentialId.credential_configurations_supported[
      credential_configuration_id
    ] ||
    issuerConfigForCredentialId.credential_configurations_supported[
      credential_identifier
    ];
  if (!credConfig) {
    if (credential_configuration_id) {
      throw credentialValidationError(
        `${ERROR_MESSAGES.INVALID_CREDENTIAL_CONFIGURATION_ID}. Received: credential_configuration_id '${credential_configuration_id}' not found in issuer metadata`,
        CREDENTIAL_REQUEST_ERROR_CODES.UNKNOWN_CREDENTIAL_CONFIGURATION
      );
    }
    throw credentialValidationError(
      `${ERROR_MESSAGES.INVALID_CREDENTIAL_IDENTIFIER}. Received: credential_identifier '${credential_identifier}' not found in issuer metadata`,
      CREDENTIAL_REQUEST_ERROR_CODES.UNKNOWN_CREDENTIAL_IDENTIFIER
    );
  }

 



  // Log credential request validation details
  if (sessionId) {
    logInfo(sessionId, "Validating credential request", {
      credential_configuration_id,
      credential_identifier,
      hasProofs: !!requestBody.proofs,
      hasProof: !!requestBody.proof,
      proofTypes: requestBody.proofs ? Object.keys(requestBody.proofs) : []
    }).catch(() => {});
  }

  // V1.0 requires proofs (plural) - reject legacy proof (singular)
  if (requestBody.proof) {
    if (sessionId) {
      logError(sessionId, "Invalid proof format: received 'proof' (singular), expected 'proofs' (plural)", {
        receivedProofType: "singular",
        expectedProofType: "plural",
        specRef: SPEC_REFS.VCI_PROOF
      }).catch(() => {});
    }
    throw new Error(`${ERROR_MESSAGES.INVALID_PROOF}: V1.0 requires 'proofs' (plural), not 'proof' (singular). See ${SPEC_REFS.VCI_PROOF}`);
  }

  if (!requestBody.proofs) {
    throw new Error(`${ERROR_MESSAGES.INVALID_PROOF}. Received: proofs is ${typeof requestBody.proofs}, expected: non-null object. See ${SPEC_REFS.VCI_CREDENTIAL_REQUEST}`);
  }
  
  if (typeof requestBody.proofs !== 'object' || Array.isArray(requestBody.proofs)) {
    const receivedType = Array.isArray(requestBody.proofs) ? 'array' : typeof requestBody.proofs;
    throw new Error(`${ERROR_MESSAGES.INVALID_PROOF}. Received: proofs is ${receivedType}, expected: non-array object. See ${SPEC_REFS.VCI_CREDENTIAL_REQUEST}`);
  }

  // V1.0 requires exactly one proof type
  const proofTypes = Object.keys(requestBody.proofs);
  if (proofTypes.length !== 1) {
    throw new Error(`${ERROR_MESSAGES.INVALID_PROOF}: V1.0 requires exactly one proof type in proofs object. Received: ${proofTypes.length} proof type(s) [${proofTypes.join(', ')}], expected: exactly 1. See ${SPEC_REFS.VCI_PROOF}`);
  }

  // Get the proof type (jwt, mso_mdoc, etc.)
  const proofType = proofTypes[0];
  const proofValue = requestBody.proofs[proofType];

  // Ensure proof value exists
  if (!proofValue || (typeof proofValue === 'string' && proofValue.trim() === '')) {
    const received = !proofValue ? 'null/undefined' : 'empty string';
    throw new Error(`${ERROR_MESSAGES.INVALID_PROOF}: proof value is missing or empty. Received: ${received}, expected: non-empty string or array`);
  }

  // Proof kind routing (see /credential handler for intuition: jwt PoP vs jwt+attestation vs proofs.attestation).
  // Handle jwt proof type - can be string or array
  if (proofType === "jwt") {
    requestBody.credentialRequestProofKind = "jwt";
    if (Array.isArray(proofValue)) {
      if (proofValue.length === 0) {
        throw new Error(`${ERROR_MESSAGES.INVALID_PROOF}: proofs.jwt array must not be empty. Received: array with ${proofValue.length} elements, expected: array with at least 1 element`);
      }
      // Use first JWT if array
      requestBody.proofJwt = proofValue[0];
    } else if (typeof proofValue === "string") {
      requestBody.proofJwt = proofValue;
    } else {
      throw new Error(`${ERROR_MESSAGES.INVALID_PROOF}: proofs.jwt must be a string or array. Received: ${typeof proofValue}, expected: string or array`);
    }
  } else if (proofType === "attestation") {
    // Key attestation as its own proof type (not holder PoP in proofs.jwt); credential must advertise attestation support.
    if (!credConfig?.proof_types_supported?.attestation) {
      const id = credential_configuration_id || credential_identifier;
      throw new Error(
        `${ERROR_MESSAGES.INVALID_PROOF}: Credential configuration '${id}' does not support proof type 'attestation'. See ${SPEC_REFS.VCI_PROOF}`
      );
    }
    requestBody.credentialRequestProofKind = "attestation";
    requestBody.proofAttestationJwt = parseProofAttestationJwtFromCredentialProofs(
      proofValue,
      SPEC_REFS.VCI_PROOF
    );
  } else {
    // For other proof types, store as-is for now
    requestBody.proofJwt = proofValue;
  }

  validateCredentialResponseEncryptionForRequest(requestBody, loadIssuerConfig());

  return credential_configuration_id || credential_identifier;
};

/** OID4VCI 1.0: JWE credential request (application/jwt) or JSON (application/json). */
async function parseCredentialEndpointBody(req) {
  const raw = req.body;
  if (typeof raw === "string" && raw.trim().length > 0) {
    const pem = loadCryptographicKeys().privateKey;
    return await decryptCredentialRequestJwe(raw.trim(), pem);
  }
  if (typeof raw === "object" && raw !== null) {
    return raw;
  }
  throw credentialValidationError(
    "Invalid credential request body",
    CREDENTIAL_REQUEST_ERROR_CODES.INVALID_CREDENTIAL_REQUEST
  );
}

/** Success responses: JSON, or compact JWE with Content-Type application/jwt when encryption requested. */
async function sendCredentialSuccessResponse(res, statusCode, payload, requestBody) {
  const cre = requestBody?.credential_response_encryption;
  res.set("Cache-Control", "no-store");
  if (cre) {
    const issuerConfig = loadIssuerConfig();
    const jwe = await encryptCredentialResponseToJwe(payload, cre, issuerConfig);
    res.type("application/jwt");
    return res.status(statusCode).send(jwe);
  }
  return res.status(statusCode).json(payload);
}

// Validate proof JWT
const validateProofJWT = (proofJwt, effectiveConfigurationId, sessionId = null) => {
  const issuerConfig = loadIssuerConfig();
  const credConfig = issuerConfig.credential_configurations_supported[effectiveConfigurationId];

  if (!credConfig) {
    throw new Error(`Credential configuration ID '${effectiveConfigurationId}' not found.`);
  }

  if (!credConfig.proof_types_supported?.jwt) {
    if (sessionId) {
      logWarn(sessionId, "No JWT proof type configuration found, skipping algorithm validation", {
        effectiveConfigurationId,
        availableProofTypes: Object.keys(credConfig.proof_types_supported || {})
      }).catch(() => {});
    }
    return null;
  }

  const supportedAlgs = credConfig.proof_types_supported.jwt.proof_signing_alg_values_supported;
  if (!supportedAlgs || supportedAlgs.length === 0) {
    if (sessionId) {
      logWarn(sessionId, "No proof signing algorithms defined, skipping algorithm validation", {
        effectiveConfigurationId,
        supportedAlgorithms: supportedAlgs
      }).catch(() => {});
    }
    return null;
  }

  const decodedProofHeader = jwt.decode(proofJwt, { complete: true })?.header;
  if (!decodedProofHeader || !decodedProofHeader.alg) {
    const received = !decodedProofHeader ? 'missing header' : `header without alg (header keys: ${Object.keys(decodedProofHeader || {}).join(', ')})`;
    throw new Error(`${ERROR_MESSAGES.INVALID_PROOF_MALFORMED}. Received: ${received}, expected: header with alg property. See ${SPEC_REFS.VCI_PROOF}`);
  }

  if (!supportedAlgs.includes(decodedProofHeader.alg)) {
    throw new Error(`${ERROR_MESSAGES.INVALID_PROOF_ALGORITHM}. Received: '${decodedProofHeader.alg}', expected: one of [${supportedAlgs.join(", ")}]. See ${SPEC_REFS.VCI_PROOF}`);
  }

  return decodedProofHeader;
};

// Verify proof JWT signature and claims
const verifyProofJWT = async (proofJwt, publicKeyForProof, flowType, sessionId = null, sessionObject = null) => {
  try {
    // Verify signature and other claims
    // Note: Nonce validation is done earlier in the credential endpoint handler
    // to prioritize PoP failure recovery
    const proofPayload = jwt.verify(
      proofJwt,
      await publicKeyToPem(publicKeyForProof),
      {
        algorithms: [jwt.decode(proofJwt, { complete: true })?.header?.alg],
        audience: sessionIssuerUrl(getServerUrl(), sessionObject),
      }
    );

    const { tokenClientId, anonymousAccess } = getProofIssBindingFromSession(sessionObject);
    assertOpenid4VciProofIssClaim({
      iss: proofPayload.iss,
      tokenClientId,
      anonymousAccess,
    });

    if (sessionId) {
      logInfo(sessionId, "Proof JWT signature and claims validated successfully", {
        walletIssuer: proofPayload.iss,
        nonceVerified: true,
        flowType,
        tokenClientId,
        anonymousAccess,
      }).catch(() => {});
    }
    return proofPayload;
  } catch (error) {
    if (error.message.includes("signature verification failed")) {
      throw new Error(`${ERROR_MESSAGES.INVALID_PROOF_SIGNATURE}: ${error.message}`);
    }
    
    throw error;
  }
};

// Get session object from token
const getSessionFromToken = async (token) => {
  let sessionObject;
  let flowType = "pre-auth";
  let sessionKey;

  const preAuthsessionKey = await getSessionKeyFromAccessToken(token);
  if (preAuthsessionKey) {
    const preAuthSession = await getPreAuthSession(preAuthsessionKey);
    if (preAuthSession) {
      sessionObject = preAuthSession;
      sessionKey = preAuthsessionKey;
    } else {
      const codeSession = await getCodeFlowSession(preAuthsessionKey);
      if (codeSession) {
        sessionObject = codeSession;
        sessionKey = preAuthsessionKey;
        flowType = "code";
      }
    }
  }

  if (!sessionObject) {
    const codeSessionKey = await getSessionAccessToken(token);
    if (codeSessionKey) {
      const codeSession = await getCodeFlowSession(codeSessionKey);
      if (codeSession) {
        sessionObject = codeSession;
        sessionKey = codeSessionKey;
        flowType = "code";
      }
    }
  }

  if (sessionObject) {
    assertIssuanceAccessTokenActive({ accessToken: token, session: sessionObject,
      publicKey: loadCryptographicKeys().publicKeyPem, issuer: sessionAuthorizationServer(getServerUrl(), sessionObject) });
  }
  return { sessionObject, flowType, sessionKey };
};


const PRE_AUTHORIZED_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:pre-authorized_code";

function reportCs01PreAuthWalletAttestationObservability({
  slog,
  attestationResult,
  grantType,
}) {
  if (grantType !== PRE_AUTHORIZED_GRANT_TYPE) {
    return;
  }

  const report = (message, details = {}) => {
    console.warn(`[TOKEN] [CS01_NON_COMPLIANCE] ${message}`, details);
    if (slog) {
      try {
        slog(`[TOKEN] [CS01_NON_COMPLIANCE] ${message}`, details);
      } catch {}
    }
  };

  if (attestationResult?.skip) {
    report(
      "Wallet Unit Attestation headers not sent on pre-authorized token request",
      { grant_type: grantType },
    );
    return;
  }

  if (!attestationResult?.ok) {
    report("Wallet Unit Attestation missing or invalid on pre-authorized token request", {
      grant_type: grantType,
      error: attestationResult?.errorDescription,
      oauthError: attestationResult?.oauthError,
    });
  }
}

// Handle pre-authorized code flow
const handlePreAuthorizedCodeFlow = async (
  preAuthorizedCode,
  authorizationDetails,
  dpopCnf = null,
  txCode = null,
  tokenClientBinding = null,
  validatedSession = null,
) => {
  const existingPreAuthSession = validatedSession || await getPreAuthSession(preAuthorizedCode);
  
  if (!existingPreAuthSession) {
    throw new Error(`${ERROR_MESSAGES.INVALID_GRANT}. Received: pre-authorized_code '${preAuthorizedCode}' not found or expired, expected: valid, unexpired pre-authorized_code`);
  }

  // OpenID4VCI v1.0 final models waiting after token exchange via
  // /credential -> 202 { transaction_id, interval } and /credential_deferred.
  // A pre-authorized code at the token endpoint is therefore either redeemable
  // now or rejected as a normal token error.
  if (existingPreAuthSession.status === 'pending_external') {
    const error = new Error(
      "Pre-authorized code is not ready for token exchange. Complete issuer-side checks before redeeming the pre-authorized code.",
    );
    error.errorCode = 'invalid_grant';
    throw error;
  }

  const parsedAuthDetails = parseAuthorizationDetails(authorizationDetails);
  const chosenCredentialConfigurationId = parsedAuthDetails?.[0]?.credential_configuration_id;
  const credentialConfigurationIds = resolveIssuanceCredentialConfigurationIds(existingPreAuthSession, parsedAuthDetails);
  existingPreAuthSession.authorizedCredentialConfigurationIds = credentialConfigurationIds;

  const generatedAccessToken = buildAccessToken(
    sessionAuthorizationServer(getServerUrl(), existingPreAuthSession),
    loadCryptographicKeys().privateKey,
    dpopCnf
  );
  const cNonceForSession = generateNonce();

  // Update session
  existingPreAuthSession.accessToken = generatedAccessToken;
  existingPreAuthSession.accessTokenExpiresAt = jwt.decode(generatedAccessToken).exp * 1000;
  existingPreAuthSession.c_nonce = cNonceForSession;
  applyTokenClientBindingToSession(existingPreAuthSession, tokenClientBinding);

  // Prepare response
  const tokenResponse = {
    access_token: generatedAccessToken,
    ...(existingPreAuthSession.protocolProfile ? {} : { refresh_token: generateRefreshToken() }),
    token_type: dpopCnf ? "DPoP" : "bearer",
    expires_in: TOKEN_EXPIRES_IN,
  };

  if (parsedAuthDetails) {
    parsedAuthDetails.credential_identifiers = [chosenCredentialConfigurationId];
    tokenResponse.authorization_details = parsedAuthDetails;
  }

  if (dpopCnf?.jkt && tokenResponse.refresh_token) {
    await persistRefreshBindingForIssuance({
      session: existingPreAuthSession,
      sessionKey: preAuthorizedCode,
      flowType: "pre-auth",
      refreshToken: tokenResponse.refresh_token,
      credentialConfigurationIds,
      dpopCnf,
      tokenClientBinding,
      commitSession: () => redeemPreAuthorizedTokenSession(preAuthorizedCode, existingPreAuthSession, txCode),
    });
  } else {
    await redeemPreAuthorizedTokenSession(preAuthorizedCode, existingPreAuthSession, txCode);
  }

  return tokenResponse;
};

// Handle authorization code flow
const handleAuthorizationCodeFlow = async (
  code,
  code_verifier,
  authorizationDetails,
  dpopCnf = null,
  tokenClientBinding = null,
) => {
  const issuanceSessionId = await getSessionKeyAuthCode(code);
  
  if (!issuanceSessionId) {
    throw new Error(`${ERROR_MESSAGES.INVALID_GRANT_CODE}. Received: authorization code '${code}' not found or expired, expected: valid, unexpired authorization code`);
  }

  const existingCodeSession = await getCodeFlowSession(issuanceSessionId);
  
  if (!existingCodeSession) {
    throw new Error(`${ERROR_MESSAGES.INVALID_GRANT_CODE}. Received: session '${issuanceSessionId}' not found for authorization code '${code}', expected: valid session`);
  }

  // Verify PKCE
  const pkceVerified = await validatePKCE(
    existingCodeSession,
    code_verifier,
    existingCodeSession.requests?.challenge,
    issuanceSessionId
  );

  if (!pkceVerified) {
    // Mark session as failed when PKCE verification fails
    try {
      existingCodeSession.status = "failed";
      existingCodeSession.results.status = "failed";
      existingCodeSession.error = "invalid_grant";
      existingCodeSession.error_description = ERROR_MESSAGES.PKCE_FAILED;
      
      await storeCodeFlowSession(
        existingCodeSession.results.issuerState,
        existingCodeSession
      );
    } catch (storageError) {
      console.error("Failed to update session status after PKCE failure:", storageError);
    }
    
    throw new Error(ERROR_MESSAGES.PKCE_FAILED);
  }

  const parsedAuthDetails = parseAuthorizationDetails(authorizationDetails);
  const chosenCredentialConfigurationId = parsedAuthDetails?.[0]?.credential_configuration_id;
  const credentialConfigurationIds = resolveIssuanceCredentialConfigurationIds(existingCodeSession, parsedAuthDetails);
  existingCodeSession.authorizedCredentialConfigurationIds = credentialConfigurationIds;

  if (existingCodeSession.requiresWua) {
    if (!dpopCnf?.jkt) {
      const err = new Error("DPoP proof is required for WUA-bound issuance sessions");
      err.errorCode = "invalid_dpop_proof";
      throw err;
    }
  }

  // HAIP profile: when enabled and an expected DPoP thumbprint is stored on the session,
  // ensure the incoming DPoP-bound token (dpopCnf.jkt) matches that thumbprint.
  const requireDpopForToken =
    process.env.HAIP_PROFILE_REQUIRE_DPOP_FOR_TOKEN === "true";
  if (
    requireDpopForToken &&
    existingCodeSession.expectedDpopJkt &&
    dpopCnf &&
    typeof dpopCnf.jkt === "string"
  ) {
    if (dpopCnf.jkt !== existingCodeSession.expectedDpopJkt) {
      const err = new Error(
        "DPoP key thumbprint does not match expected session binding (HAIP profile)"
      );
      err.errorCode = "invalid_dpop_proof";
      throw err;
    }
  }

  const generatedAccessToken = buildAccessToken(
    sessionAuthorizationServer(getServerUrl(), existingCodeSession),
    loadCryptographicKeys().privateKey,
    dpopCnf
  );
  const cNonceForSession = generateNonce();

  // Update session
  existingCodeSession.requests.accessToken = generatedAccessToken;
  existingCodeSession.accessTokenExpiresAt = jwt.decode(generatedAccessToken).exp * 1000;
  existingCodeSession.c_nonce = cNonceForSession;
  applyTokenClientBindingToSession(existingCodeSession, tokenClientBinding);

  // Prepare response
  const tokenResponse = {
    access_token: generatedAccessToken,
    ...(existingCodeSession.protocolProfile ? {} : { refresh_token: generateRefreshToken() }),
    token_type: dpopCnf ? "DPoP" : "Bearer",
    expires_in: TOKEN_EXPIRES_IN,
  };

  if (parsedAuthDetails) {
    parsedAuthDetails.credential_identifiers = [chosenCredentialConfigurationId];
    tokenResponse.authorization_details = parsedAuthDetails;
  }

  const codeSessionKey = existingCodeSession.results.issuerState;
  if (dpopCnf?.jkt && tokenResponse.refresh_token) {
    await persistRefreshBindingForIssuance({
      session: existingCodeSession,
      sessionKey: codeSessionKey,
      flowType: "code",
      refreshToken: tokenResponse.refresh_token,
      credentialConfigurationIds,
      dpopCnf,
      tokenClientBinding,
    });
  } else {
    await storeCodeFlowSession(codeSessionKey, existingCodeSession);
  }

  return tokenResponse;
};

function issuedCredentialStatus(sessionObject, vct) {
  return allocateIssuedCredentialStatus({
    baseUrl: getServerUrl(),
    revoked: sessionObject?.issueRevoked === true,
    signing: resolveIssuerSigningMaterial(sessionObject, getServerUrl(), vct),
  });
}

// Handle immediate credential issuance
export const handleImmediateCredentialIssuance = async (
  requestBody,
  sessionObject,
  effectiveConfigurationId,
  sessionId = null,
  wuaExp = null,
) => {
  // Determine format from credential configuration (VCI v1.0 requirement)
  const issuerConfig = loadIssuerConfig();
  const credConfig = issuerConfig.credential_configurations_supported[effectiveConfigurationId];
  if (!credConfig) {
    const availableConfigs = Object.keys(issuerConfig.credential_configurations_supported || {}).join(', ') || 'none';
    throw new Error(`Credential configuration not found. Received: '${effectiveConfigurationId}', expected: one of [${availableConfigs}]`);
  }

  requestBody.vct = effectiveConfigurationId;

  applyScaWuaExpiryHint(requestBody, wuaExp);

  // Determine format - default to 'dc+sd-jwt' for backward compatibility
  let format = credConfig.format || 'dc+sd-jwt';

  // Map VCI v1.0 format identifiers to internal format identifiers
  if (format === 'mso_mdoc') {
    format = 'mDL'; // Use 'mDL' for internal processing
  }

  recordCredentialStatus(sessionObject, applyIssuerOwnedCredentialStatus(requestBody, {
    enabled: (sessionRevocationEnabled(sessionObject) || bu6AlwaysPublishesStatusList(effectiveConfigurationId))
      && (format === "dc+sd-jwt" || format === "vc+sd-jwt"),
    allocate: () => issuedCredentialStatus(sessionObject, effectiveConfigurationId),
  }));

  const credential = await handleCredentialGenerationBasedOnFormat(
    requestBody,
    sessionObject,
    sessionIssuerUrl(getServerUrl(), sessionObject),
    format
  );

  if (sessionId) {
    logInfo(sessionId, "Credential generated successfully", {
      credentialFormat: format,
      credentialLength: credential.length,
      effectiveConfigurationId
    }).catch(() => {});
  }

  if (sessionObject.protocolProfile) return { credentials: [{ credential }] };
  // Generate notification_id for this issuance flow
  const notification_id = uuidv4();

  return withDpcCardDisplay({ credentials: [{ credential }], notification_id }, effectiveConfigurationId);
};

// Handle deferred credential issuance
const handleDeferredCredentialIssuance = async (
  requestBody,
  sessionObject,
  sessionKey,
  flowType,
  wuaExp = null,
) => {
  const transaction_id = generateNonce();
  const notification_id = uuidv4();

  if (!requestBody.vct) {
    requestBody.vct =
      requestBody.credential_configuration_id || requestBody.credential_identifier;
  }

  applyScaWuaExpiryHint(requestBody, wuaExp);

  // A new transaction must not reuse the credential signed for the previous one.
  delete sessionObject.issuedCredential;
  sessionObject.transaction_id = transaction_id;
  sessionObject.notification_id = notification_id;
  sessionObject.requestBody = requestBody;
  sessionObject.isCredentialReady = false;
  sessionObject.attempt = 0;
  sessionObject.deferredPollInterval = DEFERRED_CREDENTIAL_POLL_INTERVAL_SECONDS;

  if (flowType === "code") {
    await storeCodeFlowSession(sessionKey, sessionObject);
  } else {
    await storePreAuthSession(sessionKey, sessionObject);
  }

  return {
    transaction_id,
    interval: DEFERRED_CREDENTIAL_POLL_INTERVAL_SECONDS,
  };
};

async function validateDeferredEndpointDpop(req) {
  const dpopHeader = req.headers["dpop"];
  if (typeof dpopHeader !== "string") {
    const error = new Error("DPoP proof is required for deferred credential requests");
    error.errorCode = "invalid_dpop_proof";
    throw error;
  }

  const protectedHeader = jose.decodeProtectedHeader(dpopHeader);
  if (!protectedHeader?.jwk) {
    const error = new Error("DPoP proof is missing jwk in protected header");
    error.errorCode = "invalid_dpop_proof";
    throw error;
  }

  const publicKey = await jose.importJWK(protectedHeader.jwk, protectedHeader.alg || "ES256");
  const { payload } = await jose.jwtVerify(dpopHeader, publicKey, {
    clockTolerance: DPOP_MAX_FUTURE_IAT_SKEW_SECONDS,
  });

  const expectedHtm = req.method.toUpperCase();
  const expectedHtu = `${SERVER_URL}/credential_deferred`;
  if (payload.htm !== expectedHtm) {
    const error = new Error(
      `DPoP proof htm claim mismatch. Received: '${payload.htm}', expected: '${expectedHtm}'`,
    );
    error.errorCode = "invalid_dpop_proof";
    throw error;
  }
  if (payload.htu !== expectedHtu) {
    const error = new Error(
      `DPoP proof htu claim mismatch. Received: '${payload.htu}', expected: '${expectedHtu}'`,
    );
    error.errorCode = "invalid_dpop_proof";
    throw error;
  }
}

async function persistDeferredSession(sessionObject, sessionKey, flowType) {
  if (flowType === "pre-auth") {
    await storePreAuthSession(sessionKey, sessionObject);
  } else {
    await storeCodeFlowSession(sessionKey, sessionObject);
  }
}

// *****************************************************************
// ************* TOKEN ENDPOINTS ***********************************
// *****************************************************************

sharedRouter.post(protocolPaths("/token_endpoint"), async (req, res) => {
  let sessionId = null;
  let slog = null;
  let requestId = null;

  try {
    const {
      grant_type,
      code,
      refresh_token: refreshTokenParam,
      "pre-authorized_code": preAuthorizedCode,
      code_verifier,
      authorization_details,
      tx_code: txCode,
    } = req.body;

    let refreshMapping = null;
    if (req.params?.protocolProfile && grant_type === "refresh_token") {
      return res.status(400).json({ error: "unsupported_grant_type" });
    }
    if (grant_type === "refresh_token" && refreshTokenParam) {
      refreshMapping = await lookupIssuanceRefreshToken(refreshTokenParam);
    }

    // Extract sessionId early for logging
    if (preAuthorizedCode) {
      sessionId = preAuthorizedCode;
    } else if (code) {
      sessionId = await getSessionKeyAuthCode(code);
    } else if (refreshMapping?.sessionKey) {
      sessionId = refreshMapping.sessionKey;
    }
    
    // Create session logger if we have a sessionId
    if (sessionId) {
      slog = makeSessionLogger(sessionId);
      req.sessionLoggingDomain = "issuance";
      bindSessionLoggingContext(req, res, sessionId);
      
      // Log HTTP request
      requestId = logHttpRequest(slog, "POST", "/token_endpoint", req.headers, req.body);
      try { slog("[TOKEN] [START] Token endpoint request", { grant_type, hasCode: !!code, hasPreAuthCode: !!preAuthorizedCode }); } catch {}
    }

    // Resolve issuance session early for WUA-required enforcement.
    let codeFlowSessionForWua = null;
    let preAuthSessionForWua = null;
    let codeFlowSessionKeyForWua = null;
    if (grant_type === "authorization_code" && code) {
      codeFlowSessionKeyForWua = await getSessionKeyAuthCode(code);
      if (codeFlowSessionKeyForWua) {
        codeFlowSessionForWua = await getCodeFlowSession(codeFlowSessionKeyForWua);
      }
    } else if (grant_type === PRE_AUTHORIZED_GRANT_TYPE && preAuthorizedCode) {
      preAuthSessionForWua = await getPreAuthSession(preAuthorizedCode);
    } else if (grant_type === "refresh_token" && refreshMapping) {
      if (refreshMapping.flowType === "code") {
        codeFlowSessionKeyForWua = refreshMapping.sessionKey;
        codeFlowSessionForWua = await getCodeFlowSession(refreshMapping.sessionKey);
      } else {
        preAuthSessionForWua = await getPreAuthSession(refreshMapping.sessionKey);
      }
    }
    const tokenPersistence = resolveTokenSessionPersistence({
      grantType: grant_type,
      preAuthorizedCode,
      refreshMapping,
    });
    // Refresh validation must not write stale snapshots before the atomic rotation.
    // Nonce challenges and failed requests leave the current refresh session untouched.
    const tokenSessionStore = (grant_type === "refresh_token" || grant_type === PRE_AUTHORIZED_GRANT_TYPE)
      ? async () => {}
      : tokenPersistence.namespace === "pre-auth" ? storePreAuthSession : storeCodeFlowSession;
    const tokenTrustSession = codeFlowSessionForWua || preAuthSessionForWua;
    if (!matchesAuthorizationServer(req, tokenTrustSession)) return res.status(400).json({ error: "invalid_grant" });
    const tokenWalletAttestation = sessionWalletAttestation(tokenTrustSession);
    let effectiveWalletProfile = tokenWalletAttestation.resolvedProfile || tokenWalletAttestation.requestedProfile || "auto";
    const tokenScaPolicyParams = { session: tokenTrustSession };
    let tokenRequiresWua =
      grant_type === "refresh_token" ||
      tokenTrustSession?.cs01ClientAttestationRequired === true ||
      isTrustFrameworkSession(tokenTrustSession) ||
      tokenWalletAttestation.requestedProfile !== "auto" ||
      tokenWalletAttestation.resolvedProfile === "cs05" ||
      shouldRequireWiaClientAttestation(tokenScaPolicyParams);
    const tokenEnforceStatusLists = shouldEnforceWuaStatusLists(tokenScaPolicyParams);
    if (
      sessionRequiresWua(tokenTrustSession) &&
      !tokenRequiresWua &&
      isScaOnlyWuaIssuance(tokenScaPolicyParams) &&
      slog
    ) {
      try {
        slog("[TOKEN] Skipping WIA requirement for SCA issuance (DISABLE_SCA_WIA_KA_CHECKS)");
      } catch {}
    }

    // Extract and validate Wallet Instance Attestation (WIA) if present (legacy body path)
    // Based on TS3 spec: https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/main/docs/technical-specifications/ts3-wallet-unit-attestation.md
    const wiaJwt = extractWIAFromTokenRequest(req.body, req.headers);
    if (wiaJwt) {
      if (slog) {
        try {
          const decoded = jwt.decode(wiaJwt, { complete: true });
          const p = decoded?.payload;
          slog("[TOKEN] WIA received", { length: wiaJwt.length, iss: p?.iss, aud: p?.aud, iat: p?.iat, exp: p?.exp, jti: p?.jti });
        } catch {}
      }
      const wiaValidation = await validateWIA(wiaJwt, sessionId);
      if (wiaValidation.valid) {
        if (slog) {
          try { slog("[TOKEN] WIA validated successfully", { wiaIssuer: wiaValidation.payload?.iss, wiaExp: wiaValidation.payload?.exp }); } catch {}
        }
      } else {
        if (slog) {
          try { slog("[TOKEN] [WARN] WIA validation failed (continuing without WIA)", { error: wiaValidation.error }); } catch {}
        }
      }
    } else {
      if (slog) {
        try { slog("[TOKEN] WIA not found in token request (continuing without WIA)"); } catch {}
      }
    }

    const attestationResult = await validateOAuthClientAttestationFromRequest({
      headers: req.headers,
      clientId: req.body?.client_id,
      authorizationServerIssuer: sessionAuthorizationServer(getServerUrl(), tokenTrustSession),
      trustedJwks: getTrustedClientAttesterJwks(),
      requireAttestation: tokenRequiresWua,
      strictWiaSignature: tokenRequiresWua,
      requireStatusList: tokenRequiresWua && tokenEnforceStatusLists,
      walletAttestationProfile: effectiveWalletProfile,
    });
    if (attestationResult.ok && attestationResult.walletProfile?.resolvedProfile) {
      effectiveWalletProfile = attestationResult.walletProfile.resolvedProfile;
      if (effectiveWalletProfile === "cs05") tokenRequiresWua = true;
    }
    const isPreAuthorizedGrant = grant_type === PRE_AUTHORIZED_GRANT_TYPE;
    if (tokenRequiresWua && attestationResult.skip) {
      if (isTrustFrameworkSession(tokenTrustSession)) {
        await recordTrustFailure({ session: tokenTrustSession, store: tokenSessionStore, sessionKey: sessionId, sessionId, slog, operation: "verify-wia", error: "Wallet Instance Attestation missing" });
      }
      if (slog) {
        try { slog("[TOKEN] WUA-required session but WIA headers missing"); } catch {}
      }
      return res.status(401).json({
        error: "invalid_client",
        error_description: "Wallet Instance Attestation is required for this issuance session",
      });
    }
    if (tokenRequiresWua && !attestationResult.ok) {
      if (isTrustFrameworkSession(tokenTrustSession)) {
        await recordTrustFailure({ session: tokenTrustSession, store: tokenSessionStore, sessionKey: sessionId, sessionId, slog, operation: "verify-wia", error: attestationResult.errorDescription });
      }
      if (slog) {
        try {
          slog("[TOKEN] Required WIA rejected", {
            error: attestationResult.errorDescription,
          });
        } catch {}
      }
      return res.status(attestationResult.statusCode || 401).json({
        error: attestationResult.oauthError || "invalid_client",
        error_description: attestationResult.errorDescription,
      });
    }
    if (attestationResult.ok && attestationResult.walletProfile) {
      if (attestationResult.walletProfile.resolvedProfile === "cs05") {
        const maintenanceExp = attestationResult.attestationPayload?.client_status?.exp;
        if (!Number.isInteger(maintenanceExp) || maintenanceExp < Math.floor(Date.now() / 1000) + 31 * 86400) {
          return res.status(401).json({ error: "invalid_client", error_description: "BWIA client_status must remain valid for at least 31 days" });
        }
      }
      if (tokenWalletAttestation?.resolvedProfile && tokenWalletAttestation.resolvedProfile !== attestationResult.walletProfile.resolvedProfile) {
        return res.status(401).json({ error: "invalid_client", error_description: "Wallet attestation profile changed during the issuance session" });
      }
      if (grant_type !== "refresh_token" && tokenWalletAttestation?.instanceAttestationDigest && tokenWalletAttestation.instanceAttestationDigest !== attestationResult.attestationDigest) {
        return res.status(401).json({ error: "invalid_client", error_description: "A different wallet instance attestation was used during the issuance session" });
      }
      if (tokenWalletAttestation?.clientId &&
          tokenWalletAttestation.clientId !== attestationResult.attestationPayload?.sub) {
        return res.status(401).json({ error: "invalid_client", error_description: "BWIA client identity changed during the issuance session" });
      }
      const parBusinessIdentity = codeFlowSessionForWua?.walletAttestation?.businessIdentity;
      if (parBusinessIdentity && JSON.stringify(parBusinessIdentity) !== JSON.stringify(attestationResult.walletProfile.businessIdentity)) {
        return res.status(401).json({ error: "invalid_client", error_description: "BWIA business identity changed during the issuance session" });
      }
      const nextWalletAttestation = {
        ...tokenWalletAttestation,
        ...attestationResult.walletProfile,
        clientId: attestationResult.attestationPayload?.sub || req.body?.client_id || null,
        clientKeyThumbprint: attestationResult.wiaCnfJkt,
        instanceAttestationDigest: attestationResult.attestationDigest,
        statusList: attestationResult.wiaStatusList || tokenWalletAttestation?.statusList || null,
        maintenanceExpirations: {
          ...(tokenWalletAttestation.maintenanceExpirations || {}),
          clientStatus: attestationResult.attestationPayload?.client_status?.exp || null,
        },
        trustEvaluation: isTrustFrameworkSession(tokenTrustSession)
          ? { state: "pending" }
          : { state: "not_evaluated", reason: "trust-framework policy is not enabled for this session" },
      };
      if (codeFlowSessionForWua) {
        codeFlowSessionForWua.walletAttestation = nextWalletAttestation;
        await tokenSessionStore(codeFlowSessionKeyForWua, codeFlowSessionForWua);
      }
      if (preAuthSessionForWua && tokenPersistence.preAuthSessionKey) {
        preAuthSessionForWua.walletAttestation = nextWalletAttestation;
        await tokenSessionStore(tokenPersistence.preAuthSessionKey, preAuthSessionForWua);
      }
    }
    if (isTrustFrameworkSession(tokenTrustSession) && attestationResult.ok) {
      const trustDecision = await checkWalletProviderTrust({
        session: tokenTrustSession,
        payload: attestationResult.attestationPayload,
        header: attestationResult.protectedHeader,
        operation: "verify-wia",
      });
      await recordTrustDecision({ session: tokenTrustSession, decision: trustDecision, store: tokenSessionStore, sessionKey: sessionId, sessionId, slog });
      if (!trustDecisionAccepted(trustDecision)) {
        return res.status(401).json({
          error: "invalid_client",
          error_description: `Wallet Provider trust rejected: ${trustDecision.reasonCode}`,
        });
      }
    } else if (attestationResult.ok && attestationResult.walletProfile?.resolvedProfile === "cs05") {
      const diag = {
        ...(tokenTrustSession?.walletAttestation || {}),
        trustEvaluation: { state: "not_evaluated", reason: "trust-framework policy is not enabled for this session" },
      };
      if (tokenTrustSession) tokenTrustSession.walletAttestation = diag;
    }
    if (tokenRequiresWua && attestationResult.ok && attestationResult.wiaWarnings?.length && slog) {
      for (const w of attestationResult.wiaWarnings) {
        try { slog("[TOKEN] [WARN] WIA validation warning", { warning: w }); } catch {}
      }
    }
    if (tokenRequiresWua && attestationResult.ok) {
      const evidence = {
        ...(attestationResult.wiaStatusList || {}),
        wiaCnfJkt: attestationResult.wiaCnfJkt,
      };
      if (codeFlowSessionForWua && codeFlowSessionKeyForWua) {
        applyWiaStatusEvidenceToSession(codeFlowSessionForWua, evidence);
        codeFlowSessionForWua.wiaCnfJkt = attestationResult.wiaCnfJkt || codeFlowSessionForWua.wiaCnfJkt || null;
        await tokenSessionStore(codeFlowSessionKeyForWua, codeFlowSessionForWua);
      }
      if (preAuthSessionForWua && tokenPersistence.preAuthSessionKey) {
        applyWiaStatusEvidenceToSession(preAuthSessionForWua, evidence);
        preAuthSessionForWua.wiaCnfJkt = attestationResult.wiaCnfJkt || preAuthSessionForWua.wiaCnfJkt || null;
        await tokenSessionStore(tokenPersistence.preAuthSessionKey, preAuthSessionForWua);
      }
      if (slog && attestationResult.wiaStatusList) {
        try {
          slog("[TOKEN] WIA status-list validated", statusListLogDetails({
            ok: true,
            kind: "wia",
            uri: attestationResult.wiaStatusList.uri,
            idx: attestationResult.wiaStatusList.idx,
            status: 0,
          }));
        } catch {}
      }
    }
    if (!attestationResult.skip && !attestationResult.ok) {
      if (isPreAuthorizedGrant) {
        reportCs01PreAuthWalletAttestationObservability({
          slog,
          attestationResult,
          grantType: grant_type,
        });
      } else {
        if (slog) {
          try {
            slog("[TOKEN] Client attestation rejected", {
              error: attestationResult.errorDescription,
            });
          } catch {}
        }
        return res.status(attestationResult.statusCode || 401).json({
          error: attestationResult.oauthError || "invalid_client",
          error_description: attestationResult.errorDescription,
        });
      }
    } else if (isPreAuthorizedGrant) {
      reportCs01PreAuthWalletAttestationObservability({
        slog,
        attestationResult,
        grantType: grant_type,
      });
    }

    // Validate required parameters
    if (grant_type === "refresh_token") {
      if (!refreshTokenParam) {
        return res.status(400).json({
          error: "invalid_request",
          error_description: "The refresh_token parameter is required for the refresh_token grant",
        });
      }
    } else if (!(code || preAuthorizedCode)) {
      if (slog) {
        try { slog("[TOKEN] [ERROR] Missing required parameters", { hasCode: !!code, hasPreAuthCode: !!preAuthorizedCode }); } catch {}
      }
      return res.status(400).json({
        error: "invalid_request",
        error_description: ERROR_MESSAGES.INVALID_REQUEST,
      });
    }

    // Attempt to extract DPoP confirmation (cnf.jkt) from DPoP header if present
    let dpopCnf = null;
    const dpopHeader = req.headers["dpop"];
    if (typeof dpopHeader === "string") {
      try {
        // Per RFC 9449, the public key used for DPoP is carried in the JWS header as "jwk"
        const protectedHeader = jose.decodeProtectedHeader(dpopHeader);
        if (protectedHeader && protectedHeader.jwk) {
          // Verify the DPoP proof using the embedded JWK (self-signed)
          const publicKey = await jose.importJWK(
            protectedHeader.jwk,
            protectedHeader.alg || "ES256"
          );

          const { payload } = await jose.jwtVerify(dpopHeader, publicKey, {
            clockTolerance: DPOP_MAX_FUTURE_IAT_SKEW_SECONDS,
          });

          const { htm, htu, iat, jti, nonce: dpopNonce } = payload;

          // DPOP-03 — required claims (htm, htu, iat, jti)
          if (!htm || !htu || typeof iat === "undefined" || !jti) {
            throw new Error(
              "DPoP proof is missing required claims (htm, htu, iat, jti)"
            );
          }

          // DPOP-04 — HTTP method and URI binding
          const expectedHtm = req.method.toUpperCase();
          if (htm !== expectedHtm) {
            throw new Error(
              `DPoP proof htm claim mismatch. Received: '${htm}', expected: '${expectedHtm}'`
            );
          }

          const expectedHtu = `${sessionAuthorizationServer(getServerUrl(), tokenTrustSession)}/token_endpoint`;
          if (htu !== expectedHtu) {
            throw new Error(
              `DPoP proof htu claim mismatch. Received: '${htu}', expected: '${expectedHtu}'`
            );
          }

          // DPOP-05 — iat freshness
          const iatSeconds =
            typeof iat === "number" ? iat : parseInt(iat, 10);
          const nowSeconds = Math.floor(Date.now() / 1000);
          if (!Number.isFinite(iatSeconds)) {
            throw new Error(
              "DPoP proof iat claim is not a valid number of seconds since epoch"
            );
          }
          if (
            iatSeconds < nowSeconds - DPOP_MAX_IAT_SKEW_SECONDS ||
            iatSeconds > nowSeconds + DPOP_MAX_FUTURE_IAT_SKEW_SECONDS
          ) {
            throw new Error(
              "DPoP proof iat claim is outside the accepted time window"
            );
          }

          // DPOP-06 — replay detection via jti
          if (isDpopJtiReplay(jti, iatSeconds)) {
            throw new Error(
              "DPoP proof jti has already been used within the replay window"
            );
          }

          // Optional DPoP nonce challenge/validation for token endpoint
          const requireDpopNonce =
            process.env.REQUIRE_DPOP_NONCE_FOR_TOKEN === "true" || effectiveWalletProfile === "cs05";
          if (requireDpopNonce) {
            const endpoint = "/token_endpoint";
            const presentedJkt = await jose.calculateJwkThumbprint(protectedHeader.jwk, "sha256");

            // NONCE-01 / NONCE-03 — missing or wrong nonce -> issue (or re-issue) challenge
            if (!dpopNonce) {
              const newNonce = generateNonce();
              if (effectiveWalletProfile === "cs05") {
                if (!(await storeBusinessWalletDpopNonce(newNonce, endpoint, presentedJkt, sessionId || "unknown"))) {
                  return res.status(503).json({ error: "server_error", error_description: "Unable to persist required DPoP nonce; retry the token request" });
                }
              } else dpopNonces.set(newNonce, { endpoint, jkt: presentedJkt, createdAt: Date.now(), used: false });
              if (slog) {
                try {
                  slog("[TOKEN] DPoP nonce required but missing, issuing challenge", {
                    endpoint,
                  });
                } catch {}
              }
              res.set("DPoP-Nonce", newNonce);
              return res.status(400).json({
                error: "use_dpop_nonce",
                error_description:
                  "DPoP nonce required for token endpoint. Retry the request with the DPoP-Nonce value in the DPoP proof.",
              });
            }

            const existing = dpopNonces.get(dpopNonce);
            const nonceValid = effectiveWalletProfile === "cs05"
              ? await consumeBusinessWalletDpopNonce(dpopNonce, endpoint, presentedJkt, sessionId || "unknown")
              : Boolean(existing && existing.endpoint === endpoint && !existing.used);
            if (!nonceValid) {
              const newNonce = generateNonce();
              if (effectiveWalletProfile === "cs05") {
                if (!(await storeBusinessWalletDpopNonce(newNonce, endpoint, presentedJkt, sessionId || "unknown"))) {
                  return res.status(503).json({ error: "server_error", error_description: "Unable to persist required DPoP nonce; retry the token request" });
                }
              } else dpopNonces.set(newNonce, { endpoint, jkt: presentedJkt, createdAt: Date.now(), used: false });
              if (slog) {
                try {
                  slog(
                    "[TOKEN] DPoP nonce invalid, expired, or already used, issuing new challenge",
                    { endpoint }
                  );
                } catch {}
              }
              res.set("DPoP-Nonce", newNonce);
              return res.status(400).json({
                error: "use_dpop_nonce",
                error_description:
                  "DPoP nonce is invalid, expired, or already used. Retry with the new DPoP-Nonce value.",
              });
            }

            // NONCE-04 — mark nonce as used (single-use per policy)
            if (effectiveWalletProfile !== "cs05") {
              existing.used = true;
            }
          }

          // DPOP-07 — Signature and JWK binding are enforced by jwtVerify above.
          // If verification fails or the JWK does not match the signing key,
          // jwtVerify will throw and be mapped to invalid_dpop_proof below.

          // If all checks pass, compute cnf.jkt for sender-constrained access token
          const jkt = await jose.calculateJwkThumbprint(
            protectedHeader.jwk,
            "sha256"
          );
          dpopCnf = { jkt };
          if (slog) {
            try {
              slog(
                "[TOKEN] DPoP header validated, issuing DPoP-bound token",
                {
                  hasJkt: true,
                  htm,
                  htu,
                  iat,
                  jti,
                }
              );
            } catch {}
          }
        } else if (slog) {
          // Header present but missing jwk -> will fall back to Bearer
          try {
            slog(
              "[TOKEN] [WARN] DPoP header present but missing 'jwk'; issuing Bearer access token",
              { hasDpopHeader: true, hasJwkInHeader: false }
            );
          } catch {}
        }
      } catch (e) {
        if (slog) {
          try { slog("[TOKEN] [ERROR] Invalid DPoP proof", { error: e.message }); } catch {}
        }
        // If DPoP proof is malformed, respond with an error specific to DPoP
        return res.status(400).json({
          error: "invalid_dpop_proof",
          error_description: `Invalid DPoP proof: ${e.message}`,
        });
      }
    } else {
      const requireDpopForToken =
        process.env.HAIP_PROFILE_REQUIRE_DPOP_FOR_TOKEN === "true";

      // INT-01 — When HAIP profile demands DPoP for the token endpoint,
      // authorization_code and pre-authorized_code exchanges without DPoP MUST be rejected.
      if (
        requireDpopForToken &&
        (grant_type === "authorization_code" || grant_type === PRE_AUTHORIZED_GRANT_TYPE)
      ) {
        if (slog) {
          try {
            slog(
              "[TOKEN] [ERROR] HAIP profile requires DPoP but DPoP header is missing",
              { grant_type }
            );
          } catch {}
        }
        return res.status(400).json({
          error: "invalid_dpop_proof",
          error_description:
            "DPoP proof is required for token requests under HAIP profile.",
        });
      }

      if (slog) {
        // No DPoP header at all -> behavior falls back to Bearer-style token
        try { slog("[TOKEN] DPoP header not present; issuing Bearer access token"); } catch {}
      }
    }

    if (tokenRequiresWua && !dpopCnf?.jkt) {
      if (slog) {
        try { slog("[TOKEN] [ERROR] WUA-required session but DPoP proof missing or invalid"); } catch {}
      }
      return res.status(400).json({
        error: "invalid_dpop_proof",
        error_description: "DPoP proof is required for WUA-bound issuance sessions",
      });
    }

    const sessionParJkt = codeFlowSessionForWua?.parDpopJkt || null;
    if (
      grant_type !== "refresh_token" &&
      sessionParJkt &&
      sessionParJkt !== dpopCnf?.jkt
    ) {
      return res.status(400).json({ error: "invalid_dpop_proof", error_description: "Token DPoP key does not match the DPoP key bound at PAR" });
    }

    // CS-04 / TS-03 v1.5.2 allows independent WIA and DPoP keys.
    // CS-05 retains its separate BWIA key-equality requirement.
    if (attestationResult.ok && attestationResult.walletProfile?.resolvedProfile === "cs05") {
      if (dpopCnf?.jkt !== attestationResult.wiaCnfJkt) {
        return res.status(400).json({ error: "invalid_dpop_proof", error_description: "Token DPoP key does not match the BWIA cnf.jwk" });
      }
      const sessionKeyForUse = codeFlowSessionKeyForWua || preAuthorizedCode;
      const ttlSeconds = Math.max(1, attestationResult.attestationPayload.exp - Math.floor(Date.now() / 1000));
      const reserved = await reserveBusinessWalletAttestation(attestationResult.attestationDigest, sessionKeyForUse, ttlSeconds);
      if (!reserved) return res.status(401).json({ error: "invalid_client", error_description: "BWIA was already used in another issuance session or replay storage is unavailable" });
    }

    let tokenResponse;

    const tokenClientBinding = resolveTokenClientBinding({
      grantType: grant_type,
      bodyClientId: req.body?.client_id,
      attestationResult,
    });
    if (slog) {
      try {
        slog("[TOKEN] Client binding for credential proof iss", tokenClientBinding);
      } catch {}
    }

    if (grant_type === PRE_AUTHORIZED_GRANT_TYPE) {
      if (slog) {
        try { slog("[TOKEN] Processing pre-authorized code flow"); } catch {}
      }
      tokenResponse = await handlePreAuthorizedCodeFlow(
        preAuthorizedCode,
        authorization_details,
        dpopCnf,
        txCode,
        tokenClientBinding,
        preAuthSessionForWua,
      );
    } else if (grant_type === "authorization_code") {
      if (slog) {
        try { slog("[TOKEN] Processing authorization code flow"); } catch {}
      }
      tokenResponse = await handleAuthorizationCodeFlow(
        code,
        code_verifier,
        authorization_details,
        dpopCnf,
        tokenClientBinding,
      );
    } else if (grant_type === "refresh_token") {
      if (slog) {
        try { slog("[TOKEN] Processing refresh token grant"); } catch {}
      }
      tokenResponse = await handleRefreshTokenGrant({
        refreshTokenValue: refreshTokenParam,
        dpopCnf,
        tokenClientBinding,
        serverUrl: getServerUrl(),
        signingPrivateKey: loadCryptographicKeys().privateKey,
        validatedSession: tokenTrustSession,
      });
    } else {
      if (slog) {
        try { slog("[TOKEN] [ERROR] Unsupported grant type", { grant_type }); } catch {}
      }
      return res.status(400).json({
        error: "unsupported_grant_type",
        error_description: `${ERROR_MESSAGES.UNSUPPORTED_GRANT}: '${grant_type}'`,
      });
    }

    // Log HTTP response
    if (slog) {
      logHttpResponse(slog, requestId, "/token_endpoint", 200, "OK", res.getHeaders(), tokenResponse);
      try { slog("[TOKEN] [COMPLETE] Token endpoint request", { success: true, hasAccessToken: !!tokenResponse.access_token }); } catch {}
    }

    res.json(tokenResponse);
  } catch (error) {
    if (slog) {
      try { slog("[TOKEN] [ERROR] Token endpoint error", { error: error.message, errorCode: error.errorCode }); } catch {}
    }

    if (error.errorCode === "unknown_credential_configuration") {
      return res.status(400).json({
        error: "unknown_credential_configuration",
        error_description: error.message,
      });
    }

    if (error.errorCode === "unknown_credential_identifier") {
      return res.status(400).json({
        error: "unknown_credential_identifier",
        error_description: error.message,
      });
    }


    // HAIP / DPoP-specific failures (e.g., key binding mismatch)
    if (error.errorCode === "invalid_dpop_proof") {
      return res.status(400).json({
        error: "invalid_dpop_proof",
        error_description: error.message,
      });
    }

    if (error.errorCode === "invalid_request") {
      return res.status(400).json({ error: "invalid_request", error_description: error.message });
    }

    if (error.errorCode === "invalid_grant") {
      return res.status(400).json({
        error: "invalid_grant",
        error_description: error.message,
      });
    }

    const mappedClientError = mapIssuanceTokenError(error);
    if (mappedClientError) {
      return res.status(mappedClientError.status).json(mappedClientError.body);
    }

    if (
      error.errorCode === "invalid_grant" ||
      error.message.includes(ERROR_MESSAGES.INVALID_GRANT) ||
      error.message.includes(ERROR_MESSAGES.INVALID_GRANT_CODE) ||
      error.message.includes(ERROR_MESSAGES.PKCE_FAILED)
    ) {
      return res.status(400).json({
        error: "invalid_grant",
        error_description: error.message,
      });
    }

    res.status(500).json({
      error: "server_error",
      error_description: error.message,
    });
  }
});

// *****************************************************************
// ************* CREDENTIAL ENDPOINTS ******************************
// *****************************************************************

sharedRouter.post(protocolPaths("/credential"), async (req, res) => {
  let sessionObject;
  let sessionKey;
  let flowType;
  let sessionId = null;
  let slog = null;
  let requestId = null;
  
  try {
    const requestBody = await parseCredentialEndpointBody(req);
    const authParse = parseAndValidateResourceAuthorizationHeader(req.headers["authorization"]);
    if (!authParse.ok) {
      return res.status(authParse.status).json({
        error: authParse.error,
        error_description: authParse.error_description,
      });
    }
    const token = authParse.accessToken;

    // Validate credential request BEFORE we do any session lookup so that
    // malformed requests can return the appropriate 4xx without requiring
    // a stored session (useful for unit tests and spec compliance checks).
    const effectiveConfigurationId = validateCredentialRequest(requestBody, sessionId);

    // Get session after request validation
    const sessionData = await getSessionFromToken(token);
    sessionObject = sessionData.sessionObject;
    flowType = sessionData.flowType;
    sessionKey = sessionData.sessionKey;
    sessionId = extractSessionId(sessionKey);
    
    // Create session logger if we have a sessionId
    if (sessionId) {
      slog = makeSessionLogger(sessionId);
      req.sessionLoggingDomain = "issuance";
      bindSessionLoggingContext(req, res, sessionId);
      
      // Log HTTP request
      requestId = logHttpRequest(slog, "POST", "/credential", req.headers, requestBody);
      try { slog("[CREDENTIAL] [START] Credential request", { credential_configuration_id: requestBody.credential_configuration_id, credential_identifier: requestBody.credential_identifier }); } catch {}
    }
    
    if (!sessionObject) {
      if (slog) {
        try { slog("[CREDENTIAL] [ERROR] Session not found for credential request", { error: ERROR_MESSAGES.SESSION_LOST }); } catch {}
      }
      return res.status(500).json({
        error: "server_error",
        error_description: ERROR_MESSAGES.SESSION_LOST,
      });
    }

    if (!matchesCredentialIssuer(req, sessionObject)) return res.status(401).json({ error: "invalid_token" });
    if (sessionObject.protocolProfile && effectiveConfigurationId !== minimumPid) {
      return res.status(400).json({ error: "invalid_credential_request" });
    }
    if (sessionObject.issuerProfile) {
      try {
        assertProfileCredential(sessionObject.issuerProfile, effectiveConfigurationId);
        if (sessionObject.credentialConfigurationId !== effectiveConfigurationId) throw new Error("Credential configuration was not selected in this issuer profile offer");
      } catch (error) {
        return res.status(400).json({ error: "invalid_credential_request", error_description: error.message });
      }
    }
    const refreshConfigurations = sessionObject.authorizedCredentialConfigurationIds || sessionObject.refreshBinding?.credentialConfigurationIds;
    if (refreshConfigurations?.length && !refreshConfigurations.includes(effectiveConfigurationId)) {
      return res.status(400).json({ error: "invalid_credential_request", error_description: "Credential configuration is outside the refresh-token authorization" });
    }
    if (sessionObject.dcApi === true) {
      const selectedConfigurations = offeredCredentialConfigurationIds(sessionObject);
      if (!selectedConfigurations.includes(effectiveConfigurationId)) {
        return res.status(400).json({ error: "invalid_credential_request", error_description: "Credential configuration was not selected in this offer" });
      }
    }

    // Optional key-attestation alongside JWT proof (mode 2): in EUDI this object is the WUA (Wallet
    // Provider–signed). Issuer trust for the WP (e.g. Trusted List) is not enforced yet — see
    // routeUtils.isWuaWalletProviderTrustedByPolicy (stub true). Combined with proofs.jwt PoP → possession + assurance.
    // TS3: https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/main/docs/technical-specifications/ts3-wallet-unit-attestation.md
    const wuaJwt = extractWUAFromCredentialRequest(requestBody);
    const walletProfile = sessionWalletAttestation(sessionObject);
    const isBusinessWalletSession = walletProfile.resolvedProfile === "cs05" || walletProfile.requestedProfile === "cs05";
    let wuaValidationResult = null;
    const issuerConfigForWua = loadIssuerConfig();
    const credConfigForWua =
      issuerConfigForWua.credential_configurations_supported[effectiveConfigurationId];
    const credentialRequiresWua =
      isBusinessWalletSession ||
      sessionRequiresWua(sessionObject) ||
      isWuaRequiredCredentialId(effectiveConfigurationId) ||
      isTrustFrameworkSession(sessionObject);
    const scaPolicyParams = {
      credentialConfigurationId: effectiveConfigurationId,
      session: sessionObject,
    };
    const credentialProofType = proofTypeKeyForCredentialRequest(
      requestBody.credentialRequestProofKind
    );
    const enforceWuaStatusLists = credentialRequiresWua && (isBusinessWalletSession || shouldEnforceWuaStatusLists(scaPolicyParams));
    const metadataRequiresKa = credentialConfigRequiresKeyAttestation(
      credConfigForWua,
      credentialProofType
    );
    const enforceCredentialKa =
      isBusinessWalletSession ||
      metadataRequiresKa ||
      (credentialRequiresWua && shouldEnforceCredentialKeyAttestation(scaPolicyParams));

    if (enforceWuaStatusLists) {
      const wiaEvidence = sessionObject.wiaStatusList;
        if (!wiaEvidence?.uri || !Number.isInteger(wiaEvidence.idx) || !wiaEvidence.verificationJwk) {
        if (slog) {
          try { slog("[CREDENTIAL] [ERROR] Required WIA status-list evidence missing from issuance session"); } catch {}
        }
        return res.status(400).json({
          error: "invalid_proof",
          error_description: "Wallet Instance Attestation status list was not validated for this issuance session",
        });
        }
        const wiaStatus = await evaluateRequiredIssuanceStatusList({
        uri: wiaEvidence.uri,
        idx: wiaEvidence.idx,
        verificationJwk: wiaEvidence.verificationJwk,
          kind: "wia",
          allowHeaderKey: !isBusinessWalletSession,
        slog,
        logPrefix: "[CREDENTIAL] WIA",
      });
      if (!wiaStatus.ok) {
        return res.status(400).json({
          error: "invalid_proof",
          error_description: wiaStatus.error?.message || "Wallet Instance Attestation status-list validation failed",
        });
      }
      if (isBusinessWalletSession) {
        wiaEvidence.checkedAt = Date.now();
        if (sessionObject.walletAttestation?.statusList) sessionObject.walletAttestation.statusList.checkedAt = wiaEvidence.checkedAt;
      }
    } else if (credentialRequiresWua && slog) {
      try {
        slog("[CREDENTIAL] Skipping WIA status-list enforcement for SCA issuance (DISABLE_SCA_WIA_KA_CHECKS)", {
          credential_configuration_id: effectiveConfigurationId,
        });
      } catch {}
    }

    if (enforceCredentialKa && !wuaJwt) {
      if (isTrustFrameworkSession(sessionObject)) {
        const store = flowType === "code" ? storeCodeFlowSession : storePreAuthSession;
        await recordTrustFailure({ session: sessionObject, store, sessionKey, sessionId, slog, operation: "verify-ka", error: "Key Attestation missing" });
      }
      if (slog) {
        try { slog("[CREDENTIAL] [ERROR] Key Attestation required but missing in proof JWT header"); } catch {}
      }
      return res.status(400).json({
        error: "invalid_proof",
        error_description: metadataRequiresKa
          ? "Key Attestation (KA) is required by issuer metadata for this credential configuration and proof type"
          : "Key Attestation (KA) in proofs.jwt key_attestation header is required for VerifiablePIDSDJWTWUA",
      });
    }
    if (isBusinessWalletSession && requestBody.credentialRequestProofKind === "attestation") {
      return res.status(400).json({ error: "invalid_proof", error_description: "CS-05 issuance requires a JWT proof of possession of an SKA-attested key" });
    }
    if (isBusinessWalletSession && Array.isArray(requestBody.proofs?.jwt) && requestBody.proofs.jwt.length !== 1) {
      return res.status(400).json({
        error: "invalid_proof",
        error_description: "CS-05 batch issuance is not supported; submit exactly one JWT proof per credential request",
      });
    }
    if (credentialRequiresWua && !enforceCredentialKa && !wuaJwt && slog) {
      try {
        slog("[CREDENTIAL] Skipping required KA enforcement for SCA issuance (DISABLE_SCA_WIA_KA_CHECKS)", {
          credential_configuration_id: effectiveConfigurationId,
        });
      } catch {}
    }

    if (wuaJwt) {
      if (slog) {
        try {
          const decoded = jwt.decode(wuaJwt, { complete: true });
          const p = decoded?.payload;
          slog("[CREDENTIAL] WUA received", { length: wuaJwt.length, iss: p?.iss, aud: p?.aud, iat: p?.iat, exp: p?.exp, jti: p?.jti, hasAttestedKeys: Array.isArray(p?.attested_keys) && p.attested_keys.length > 0 });
        } catch {}
      }
      wuaValidationResult = await validateWUA(wuaJwt, sessionId, issuerConfigForWua);
      if (wuaValidationResult.valid) {
        if (isBusinessWalletSession) {
          const now = Math.floor(Date.now() / 1000);
          const iat = wuaValidationResult.payload?.iat;
          const exp = wuaValidationResult.payload?.exp;
          if (!["ES256", "ES384", "ES512"].includes(wuaValidationResult.header?.alg) || !Number.isInteger(iat) || !Number.isInteger(exp) || iat > now + 60 || exp - iat <= 0 || exp - iat >= 86400) {
            return res.status(400).json({ error: "invalid_proof", error_description: "SKA must use ES256/ES384/ES512 and have valid iat and exp with a lifetime under 24 hours" });
          }
          if (!Number.isInteger(wuaValidationResult.payload?.key_storage_status?.exp) || wuaValidationResult.payload.key_storage_status.exp < now + 31 * 86400) {
            return res.status(400).json({ error: "invalid_proof", error_description: "SKA key_storage_status must remain valid for at least 31 days" });
          }
          if (typeof wuaValidationResult.payload?.key_storage_status?.status?.status_list?.uri !== "string" || !Number.isInteger(wuaValidationResult.payload?.key_storage_status?.status?.status_list?.idx)) {
            return res.status(400).json({ error: "invalid_proof", error_description: "SKA key_storage_status must include a valid Status List reference" });
          }
          if (typeof wuaValidationResult.payload?.certification !== "string" || !wuaValidationResult.payload.certification.trim()) {
            return res.status(400).json({ error: "invalid_proof", error_description: "CS-05 SKA certification information is required" });
          }
          const keyStorageStatus = wuaValidationResult.payload.key_storage_status;
          requestBody._businessWalletAttestationEvidence = {
            skaDigest: createHash("sha256").update(wuaJwt).digest("base64url"),
            attestedKeyThumbprints: await Promise.all((wuaValidationResult.payload.attested_keys || []).map((key) => jose.calculateJwkThumbprint(key, "sha256"))),
            keyStorageStatus: {
              uri: keyStorageStatus.status.status_list.uri,
              idx: keyStorageStatus.status.status_list.idx,
              maintenanceExp: keyStorageStatus.exp,
              verificationJwk: wuaValidationResult.jwk,
              checkedAt: Date.now(),
            },
          };
        }
        if (slog) {
          try { slog("[CREDENTIAL] WUA validated successfully", { wuaIssuer: wuaValidationResult.payload?.iss, wuaExp: wuaValidationResult.payload?.exp, hasAttestedKeys: Array.isArray(wuaValidationResult.payload?.attested_keys) && wuaValidationResult.payload.attested_keys.length > 0 }); } catch {}
        }
        if (isTrustFrameworkSession(sessionObject)) {
          const trustDecision = await checkWalletProviderTrust({
            session: sessionObject,
            payload: wuaValidationResult.payload,
            header: wuaValidationResult.header,
            operation: "verify-ka",
          });
          const store = flowType === "code" ? storeCodeFlowSession : storePreAuthSession;
          await recordTrustDecision({ session: sessionObject, decision: trustDecision, store, sessionKey, sessionId, slog });
          if (!trustDecisionAccepted(trustDecision)) {
            if (slog) try { slog("[CREDENTIAL] [ERROR] Wallet Provider trust rejected", { reasonCode: trustDecision.reasonCode }); } catch {}
            return res.status(400).json({ error: "invalid_proof", error_description: `Wallet Provider trust rejected: ${trustDecision.reasonCode}` });
          }
        }
        if (wuaValidationResult.warnings?.length && slog) {
          for (const w of wuaValidationResult.warnings) {
            try { slog("[CREDENTIAL] [WARN] KA validation warning", { warning: w }); } catch {}
          }
        }
      } else {
        if (enforceCredentialKa) {
          if (isTrustFrameworkSession(sessionObject)) {
            const store = flowType === "code" ? storeCodeFlowSession : storePreAuthSession;
            await recordTrustFailure({ session: sessionObject, store, sessionKey, sessionId, slog, operation: "verify-ka", error: wuaValidationResult.error });
          }
          if (slog) {
            try { slog("[CREDENTIAL] [ERROR] Required KA validation failed", { error: wuaValidationResult.error }); } catch {}
          }
          return res.status(400).json({
            error: "invalid_proof",
            error_description: wuaValidationResult.error || "Key Attestation validation failed",
          });
        }
        if (slog) {
          try { slog("[CREDENTIAL] [WARN] WUA validation failed (continuing without WUA)", { error: wuaValidationResult.error }); } catch {}
        }
      }
    } else {
      if (slog) {
        try { slog("[CREDENTIAL] WUA not found in credential request (continuing without WUA)"); } catch {}
      }
    }

    if (enforceCredentialKa && wuaValidationResult?.valid && enforceWuaStatusLists) {
      let kaReference;
      try {
        kaReference = parseReferencedTokenStatus(wuaValidationResult.payload?.key_storage_status, {
          required: true,
          kind: "ka",
        });
      } catch (error) {
        if (slog) {
          try { slog("[CREDENTIAL] [ERROR] KA status-list reference invalid", { error: error.message }); } catch {}
        }
        return res.status(400).json({
          error: "invalid_proof",
          error_description: error.message || "Key Attestation status-list reference is invalid",
        });
      }
      const kaStatus = await evaluateRequiredIssuanceStatusList({
        uri: kaReference.uri,
        idx: kaReference.idx,
        verificationJwk: wuaValidationResult.jwk,
        kind: "ka",
        allowHeaderKey: !isBusinessWalletSession,
        slog,
        logPrefix: "[CREDENTIAL] KA",
      });
      if (!kaStatus.ok) {
        return res.status(400).json({
          error: "invalid_proof",
          error_description: kaStatus.error?.message || "Key Attestation status-list validation failed",
        });
      }
      if (isBusinessWalletSession && requestBody._businessWalletAttestationEvidence?.keyStorageStatus) {
        requestBody._businessWalletAttestationEvidence.keyStorageStatus.checkedAt = Date.now();
      }
      const levelCheck = validateKaLevelsAgainstMetadata(
        wuaValidationResult.payload,
        credConfigForWua,
        credentialProofType
      );
      if (!levelCheck.ok) {
        if (slog) {
          try { slog("[CREDENTIAL] [ERROR] KA levels do not meet metadata requirements", { error: levelCheck.error }); } catch {}
        }
        return res.status(400).json({
          error: "invalid_proof",
          error_description: levelCheck.error,
        });
      }
    } else if (enforceCredentialKa && wuaValidationResult?.valid) {
      const levelCheck = validateKaLevelsAgainstMetadata(
        wuaValidationResult.payload,
        credConfigForWua,
        credentialProofType
      );
      if (!levelCheck.ok) {
        if (slog) {
          try { slog("[CREDENTIAL] [ERROR] KA levels do not meet metadata requirements", { error: levelCheck.error }); } catch {}
        }
        return res.status(400).json({
          error: "invalid_proof",
          error_description: levelCheck.error,
        });
      }
      if (slog && !enforceWuaStatusLists) {
        try {
          slog("[CREDENTIAL] [TEMP] Skipping KA status-list enforcement for SCA issuance", {
            credential_configuration_id: effectiveConfigurationId,
          });
        } catch {}
      }
    }

    // Validate proof if configuration ID is available
    //
    // Intuition for OID4VCI proof shapes (what the wallet is asserting):
    //
    // 1) JWT proof without key attestation (proofs.jwt only, no separate attestation object):
    //    "I control this key right now." — issuer gets holder binding via PoP; enough when only
    //    possession matters.
    //
    // 2) JWT proof with key attestation (e.g. key material in header, or WUA / attested_keys
    //    validated alongside proofs.jwt):
    //    "I control this key right now, and here is trusted evidence that this key has certain
    //    security properties." — present possession plus assurance about the nature of the key.
    //
    // 3) Attestation proof type (proofs.attestation — key attestation JWT, not a holder PoP JWT):
    //    "Here is trusted evidence about the key; I am not doing a proof-of-possession step for
    //    that key in this proof format." — OID4VCI defines this as key attestation without using
    //    PoP of the attested key in this request; issuance binds from attested_keys instead.
    if (effectiveConfigurationId) {
      try {
        const issuerConfigForProof = loadIssuerConfig();
        const credConfigForProof =
          issuerConfigForProof.credential_configurations_supported[effectiveConfigurationId];

        const isAttestationProof = requestBody.credentialRequestProofKind === "attestation";
        const jwtForNonce = isAttestationProof
          ? requestBody.proofAttestationJwt
          : requestBody.proofJwt;

        if (isAttestationProof) {
          if (!requestBody.proofAttestationJwt) {
            throw new Error(
              `${ERROR_MESSAGES.INVALID_PROOF}. Received: proofAttestationJwt is missing, expected: compact JWT from proofs.attestation`
            );
          }
        } else {
          if (!requestBody.proofJwt) {
            throw new Error(`${ERROR_MESSAGES.INVALID_PROOF}. Received: proofJwt is ${typeof requestBody.proofJwt}, expected: proofJwt string or array`);
          }
        }

        // First, check nonce validity BEFORE any other validation
        const decodedPayloadForNonce = jwt.decode(jwtForNonce, { complete: false });

        if (!decodedPayloadForNonce || !decodedPayloadForNonce.nonce) {
          const received = !decodedPayloadForNonce ? "unable to decode JWT payload" : "payload without nonce claim";
          throw new Error(
            `${ERROR_MESSAGES.INVALID_PROOF_NONCE}. Received: ${received}, expected: JWT payload with nonce claim. See ${SPEC_REFS.VCI_PROOF}`
          );
        }

        const nonceExists = await checkNonce(decodedPayloadForNonce.nonce, sessionObject.protocolProfile);
        if (!nonceExists) {
          throw new Error(
            `${ERROR_MESSAGES.INVALID_PROOF_NONCE}. Received: nonce '${decodedPayloadForNonce.nonce}' (invalid, expired, or already used), expected: valid, unexpired, unused nonce. See ${SPEC_REFS.VCI_PROOF}`
          );
        }

        const nonceValue = decodedPayloadForNonce.nonce;

        // Mode (3): attestation proof — verify key-attestation JWT and bind credential to attested_keys (no holder PoP JWT).
        if (isAttestationProof) {
          const { cnf, attestedKeys } = await verifyKeyAttestationProofChain(
            requestBody.proofAttestationJwt,
            credConfigForProof,
            issuerConfigForProof,
            SPEC_REFS.VCI_PROOF,
            // validateWUA above has already cryptographically verified this exact WUA.
            // Reuse that result so proofs.jwt and proofs.attestation stay on one pipeline.
            wuaJwt === requestBody.proofAttestationJwt && wuaValidationResult?.valid
              ? { verifiedAttestation: wuaValidationResult }
              : undefined
          );
          requestBody._credentialBindingCnf = cnf;
          requestBody._attestedKeys = attestedKeys;
          if (sessionId) {
            await logInfo(sessionId, "Key attestation proof validated", {
              effectiveConfigurationId,
              attestedKeysCount: attestedKeys.length,
            }).catch(() => {});
          }
        } else {
          // Mode (1) baseline: JWT proof — verify holder PoP ("I control this key right now") for cnf binding.
          const decodedProofHeader = validateProofJWT(requestBody.proofJwt, effectiveConfigurationId, sessionId);

          const headerForVerification =
            decodedProofHeader || jwt.decode(requestBody.proofJwt, { complete: true })?.header;

          if (!headerForVerification) {
            throw new Error(
              `${ERROR_MESSAGES.INVALID_PROOF_MALFORMED}. Received: unable to decode JWT header, expected: valid JWT with header`
            );
          }

          const publicKeyForProof = await resolveProofJwtPublicJwk(headerForVerification, {
            sessionId,
            messages: ERROR_MESSAGES,
            specRefVciProof: SPEC_REFS.VCI_PROOF,
          });
          await verifyProofJWT(requestBody.proofJwt, publicKeyForProof, flowType, sessionId, sessionObject);

          // Mode (2): JWT proof + validated WUA — PoP key must match the first attested key ("possession + assurance").
          // EUDI Wallet ARF / ETSI-style binding: credential cnf aligns with the primary attested key.
          const mustBindToWua =
            enforceCredentialKa ||
            (wuaJwt && wuaValidationResult?.valid && wuaValidationResult?.payload);

          if (mustBindToWua) {
            if (!wuaValidationResult?.valid || !wuaValidationResult?.payload) {
              throw new Error(
                `${ERROR_MESSAGES.INVALID_PROOF}: Valid Key Attestation is required but missing or invalid`
              );
            }
            if (slog) {
              try {
                const attestedKeysCount = Array.isArray(wuaValidationResult.payload.attested_keys)
                  ? wuaValidationResult.payload.attested_keys.length
                  : 0;
                slog("[CREDENTIAL] Checking proof key against WUA first attested key", {
                  proofKeyKty: publicKeyForProof?.kty,
                  proofKeyCrv: publicKeyForProof?.crv,
                  attestedKeysCount,
                  wuaIssuer: wuaValidationResult.payload?.iss,
                });
              } catch {}
            }
            const bindingMatches = isBusinessWalletSession
              ? proofKeyMatchesAnyAttestedKey(publicKeyForProof, wuaValidationResult.payload)
              : proofKeyMatchesWUAAttestedKeys(publicKeyForProof, wuaValidationResult.payload);
            if (!bindingMatches) {
              const attestedKeysCount = Array.isArray(wuaValidationResult.payload.attested_keys)
                ? wuaValidationResult.payload.attested_keys.length
                : 0;
              const errorMsg = isBusinessWalletSession
                ? "invalid_proof: The proof key must match one of the SKA attested_keys."
                : "invalid_proof: The proof key must match the first WUA attested key (primary attested key).";
              if (slog) {
                try {
                  slog("[CREDENTIAL] [ERROR] Proof key does not match WUA first attested key", {
                    proofKeyKty: publicKeyForProof?.kty,
                    proofKeyCrv: publicKeyForProof?.crv,
                    proofKeyX: publicKeyForProof?.x?.substring(0, 16) + "...",
                    attestedKeysCount,
                    wuaIssuer: wuaValidationResult.payload?.iss,
                    error: errorMsg,
                  });
                } catch {}
              }
              throw new Error(errorMsg);
            }
            if (slog) {
              try {
                slog("[CREDENTIAL] Proof key validated against WUA first attested key", {
                  proofKeyKty: publicKeyForProof?.kty,
                  proofKeyCrv: publicKeyForProof?.crv,
                  attestedKeysCount: Array.isArray(wuaValidationResult.payload.attested_keys)
                    ? wuaValidationResult.payload.attested_keys.length
                    : 0,
                });
              } catch {}
            }
          }
        }

        await deleteNonce(nonceValue);
        
        // Log successful proof validation
        if (sessionId) {
          await logInfo(sessionId, "Proof validation successful", {
            effectiveConfigurationId
          }).catch(() => {});
        }
      } catch (error) {
        console.error("Proof validation error:", error);
        if (sessionId) {
          await logError(sessionId, "Proof validation error", {
            error: error.message,
            stack: error.stack,
            proofValidationError: true
          }).catch(err => console.error("Failed to log proof validation error:", err));
        }

        if (error.message.includes(ERROR_MESSAGES.INVALID_PROOF_NONCE)) {
          return respondInvalidNonceCredentialError(res, error, {
            sessionObject,
            sessionKey,
            flowType,
            sessionId,
          });
        }

        if (error.message.includes(ERROR_MESSAGES.INVALID_PROOF)) {
          return res.status(400).json({
            error: "invalid_proof",
            error_description: error.message,
          });
        }
        
        if (error.errorCode === CREDENTIAL_REQUEST_ERROR_CODES.INVALID_CREDENTIAL_REQUEST) {
          return res.status(400).json({
            error: CREDENTIAL_REQUEST_ERROR_CODES.INVALID_CREDENTIAL_REQUEST,
            error_description: error.message,
          });
        }

        if (error.errorCode === CREDENTIAL_REQUEST_ERROR_CODES.UNKNOWN_CREDENTIAL_CONFIGURATION) {
          return res.status(400).json({
            error: CREDENTIAL_REQUEST_ERROR_CODES.UNKNOWN_CREDENTIAL_CONFIGURATION,
            error_description: error.message,
          });
        }
        if (error.errorCode === CREDENTIAL_REQUEST_ERROR_CODES.UNKNOWN_CREDENTIAL_IDENTIFIER) {
          return res.status(400).json({
            error: CREDENTIAL_REQUEST_ERROR_CODES.UNKNOWN_CREDENTIAL_IDENTIFIER,
            error_description: error.message,
          });
        }

        error.proofValidationError = true;
        throw error;
      }
    }

    // Handle credential issuance
    const wuaExp = wuaValidationResult?.valid ? wuaValidationResult.payload?.exp : null;
    if (isBusinessWalletSession && wuaValidationResult?.valid && requestBody._businessWalletAttestationEvidence) {
      const { keyStorageStatus, attestedKeyThumbprints, skaDigest } = requestBody._businessWalletAttestationEvidence;
      sessionObject.walletAttestation = {
        ...walletProfile,
        skaDigest,
        attestedKeyThumbprints,
        maintenanceExpirations: {
          ...(walletProfile.maintenanceExpirations || {}),
          keyStorageStatus: keyStorageStatus.maintenanceExp,
        },
        keyStorageStatus: { ...keyStorageStatus },
        trustEvaluation: walletProfile.trustEvaluation || { state: "not_evaluated", reason: "trust-framework policy is not enabled for this session" },
      };
    }
    if (sessionObject.isDeferred) {
      const response = await handleDeferredCredentialIssuance(
        requestBody,
        sessionObject,
        sessionKey,
        flowType,
        wuaExp,
      );
      if (slog) {
        try { slog("[CREDENTIAL] Deferred credential issuance initiated", { transaction_id: response.transaction_id }); } catch {}
        logHttpResponse(slog, requestId, "/credential", 202, "Accepted", res.getHeaders(), response);
        try { slog("[CREDENTIAL] [COMPLETE] Credential request (deferred)", { success: true }); } catch {}
      }
      return sendCredentialSuccessResponse(res, 202, response, requestBody);
    } else {
      try {
        const response = await handleImmediateCredentialIssuance(
          requestBody,
          sessionObject,
          effectiveConfigurationId,
          sessionId,
          wuaExp,
        );
        if (slog) {
          try { slog("[CREDENTIAL] Credential issued successfully", { effectiveConfigurationId, notification_id: response.notification_id }); } catch {}
          logHttpResponse(slog, requestId, "/credential", 200, "OK", res.getHeaders(), response);
          try { slog("[CREDENTIAL] [COMPLETE] Credential request", { success: true }); } catch {}
        }

        // Mark session as successful after credential issuance and store notification_id
        if (sessionObject && sessionKey) {
          try {
            sessionObject.status = "success";
            sessionObject.notification_id = response.notification_id;
            if (sessionObject.dcApi === true && sessionObject.dcApiState) {
              const updated = await updateDcApiIssuanceProgress(sessionKey, flowType, {
                mode: "issued",
                credentialConfigurationId: effectiveConfigurationId,
                notificationId: response.notification_id,
              });
              if (updated !== 1) throw new Error("Unable to persist DC API issuance progress");
            } else if (flowType === "code") {
              await storeCodeFlowSession(sessionKey, sessionObject);
            } else {
              await storePreAuthSession(sessionKey, sessionObject);
            }
          } catch (storageError) {
            console.error("Failed to update session status after successful credential issuance:", storageError);
            if (slog) {
              try { slog("[CREDENTIAL] [WARN] Failed to update session status after successful credential issuance", { error: storageError.message }); } catch {}
            }
          }
        }

        return sendCredentialSuccessResponse(res, 200, response, requestBody);
      } catch (credError) {
        console.error("Credential generation error:", credError);
        if (slog) {
          try { slog("[CREDENTIAL] [ERROR] Credential generation error", { error: credError.message }); } catch {}
        }
        
        // Mark session as failed when credential generation fails
        if (sessionObject && sessionKey) {
          try {
            sessionObject.status = "failed";
            sessionObject.error = "server_error";
            sessionObject.error_description = credError.message || "Failed to generate credential";

            if (flowType === "code") {
              await storeCodeFlowSession(sessionKey, sessionObject);
            } else {
              await storePreAuthSession(sessionKey, sessionObject);
            }
          } catch (storageError) {
            console.error("Failed to update session status after credential generation failure:", storageError);
            if (slog) {
              try { slog("[CREDENTIAL] [WARN] Failed to update session status after credential generation failure", { error: storageError.message }); } catch {}
            }
          }
        }
        
        if (slog) {
          logHttpResponse(slog, requestId, "/credential", 500, "Internal Server Error", res.getHeaders(), { error: "server_error", error_description: credError.message });
          try { slog("[CREDENTIAL] [COMPLETE] Credential request", { success: false, error: credError.message }); } catch {}
        }
        
        // If credential generation fails, it's a server error, not a client error
        return res.status(500).json({
          error: "server_error",
          error_description: credError.message || "Failed to generate credential",
        });
      }
    }
  } catch (error) {
    if (error.errorCode === "invalid_token") {
      return res.status(401).json({ error: "invalid_token", error_description: error.message });
    }

    console.error("Credential endpoint error:", error);
    if (slog) {
      try { slog("[CREDENTIAL] [ERROR] Credential endpoint error", { error: error.message, errorCode: error.errorCode }); } catch {}
    }

    if (error.errorCode === INVALID_ENCRYPTION_PARAMETERS) {
      return res.status(400).json({
        error: INVALID_ENCRYPTION_PARAMETERS,
        error_description: error.message,
      });
    }

    if (error.message.includes(ERROR_MESSAGES.INVALID_PROOF_NONCE)) {
      return respondInvalidNonceCredentialError(res, error, {
        sessionObject,
        sessionKey,
        flowType,
        sessionId,
      });
    }

    const proofRelatedErrors = [
      ERROR_MESSAGES.INVALID_PROOF,
      ERROR_MESSAGES.INVALID_PROOF_MALFORMED,
      ERROR_MESSAGES.INVALID_PROOF_ALGORITHM,
      ERROR_MESSAGES.INVALID_PROOF_PUBLIC_KEY,
      ERROR_MESSAGES.INVALID_PROOF_UNABLE,
      ERROR_MESSAGES.INVALID_PROOF_SIGNATURE,
      ERROR_MESSAGES.INVALID_PROOF_ISS,
    ];

    if (
      error.proofValidationError ||
      proofRelatedErrors.some((msg) => error.message.includes(msg))
    ) {
      const errorResponse = {
        error: "invalid_proof",
        error_description: error.message,
      };

      if (sessionObject && sessionKey) {
        try {
          sessionObject.status = "failed";
          sessionObject.error = "invalid_proof";
          sessionObject.error_description = error.message;

          if (flowType === "code") {
            await storeCodeFlowSession(sessionKey, sessionObject);
          } else {
            await storePreAuthSession(sessionKey, sessionObject);
          }
        } catch (storageError) {
          console.error("Failed to update session status after proof validation failure:", storageError);
          if (sessionId) {
            await logError(sessionId, "Failed to update session status after proof validation failure", {
              error: storageError.message
            }).catch(() => {});
          }
        }
      }

      return res.status(400).json(errorResponse);
    }

    if (error.errorCode === CREDENTIAL_REQUEST_ERROR_CODES.INVALID_CREDENTIAL_REQUEST) {
      // Mark session as failed when credential request validation fails
      if (sessionObject && sessionKey) {
        try {
          sessionObject.status = "failed";
          sessionObject.error = CREDENTIAL_REQUEST_ERROR_CODES.INVALID_CREDENTIAL_REQUEST;
          sessionObject.error_description = error.message;

          if (flowType === "code") {
            await storeCodeFlowSession(sessionKey, sessionObject);
          } else {
            await storePreAuthSession(sessionKey, sessionObject);
          }
        } catch (storageError) {
          console.error("Failed to update session status after validation failure:", storageError);
          if (sessionId) {
            await logError(sessionId, "Failed to update session status after validation failure", {
              error: storageError.message
            }).catch(() => {});
          }
        }
      }

      return res.status(400).json({
        error: CREDENTIAL_REQUEST_ERROR_CODES.INVALID_CREDENTIAL_REQUEST,
        error_description: error.message,
      });
    }

    if (error.errorCode === CREDENTIAL_REQUEST_ERROR_CODES.UNKNOWN_CREDENTIAL_CONFIGURATION) {
      return res.status(400).json({
        error: CREDENTIAL_REQUEST_ERROR_CODES.UNKNOWN_CREDENTIAL_CONFIGURATION,
        error_description: error.message,
      });
    }

    if (error.errorCode === CREDENTIAL_REQUEST_ERROR_CODES.UNKNOWN_CREDENTIAL_IDENTIFIER) {
      return res.status(400).json({
        error: CREDENTIAL_REQUEST_ERROR_CODES.UNKNOWN_CREDENTIAL_IDENTIFIER,
        error_description: error.message,
      });
    }

    // Mark session as failed for other credential request errors
    if (sessionObject && sessionKey && error.message.includes("credential")) {
      try {
        sessionObject.status = "failed";
        sessionObject.error = "credential_request_denied";
        sessionObject.error_description = error.message;

        if (flowType === "code") {
          await storeCodeFlowSession(sessionKey, sessionObject);
        } else {
          await storePreAuthSession(sessionKey, sessionObject);
        }
      } catch (storageError) {
        console.error("Failed to update session status after credential error:", storageError);
        if (sessionId) {
          await logError(sessionId, "Failed to update session status after credential error", {
            error: storageError.message
          }).catch(() => {});
        }
      }
    }

    return res.status(400).json({
      error: "credential_request_denied",
      error_description: error.message,
    });
  }
});

// *****************************************************************
// ************* DEFERRED ENDPOINTS ******************************
// *****************************************************************

sharedRouter.post("/credential_deferred", async (req, res) => {
  let sessionId = null;
  let slog = null;
  try {
    const { transaction_id } = req.body;

    if (!transaction_id) {
      return res.status(400).json({
        error: "invalid_request",
        error_description: "Missing transaction_id",
      });
    }

    const deferredLookup = await findDeferredSessionByTransactionId(transaction_id);
    if (!deferredLookup?.sessionKey) {
      return res.status(400).json({
        error: "invalid_transaction_id",
        error_description: ERROR_MESSAGES.INVALID_TRANSACTION,
      });
    }

    sessionId = deferredLookup.sessionKey;
    const flowType = deferredLookup.flowType;
    req.sessionLoggingDomain = "issuance";
    bindSessionLoggingContext(req, res, sessionId);
    slog = makeSessionLogger(sessionId);

    const sessionObject = flowType === "pre-auth"
      ? await getPreAuthSession(sessionId)
      : await getCodeFlowSession(sessionId);

    if (!sessionObject || sessionObject.transaction_id !== transaction_id) {
      return res.status(400).json({
        error: "invalid_transaction_id",
        error_description: ERROR_MESSAGES.INVALID_TRANSACTION,
      });
    }

    const authParse = parseAndValidateResourceAuthorizationHeader(req.headers["authorization"]);
    if (!authParse.ok) {
      return res.status(authParse.status).json({
        error: authParse.error,
        error_description: authParse.error_description,
      });
    }

    const accessToken = authParse.accessToken;
    const sessionAccessToken = getDeferredSessionAccessToken(sessionObject, flowType);
    assertIssuanceAccessTokenActive({ accessToken, session: sessionObject,
      publicKey: loadCryptographicKeys().publicKeyPem, issuer: getServerUrl() });
    if (!sessionAccessToken || accessToken !== sessionAccessToken) {
      return res.status(401).json({
        error: "invalid_token",
        error_description: "Invalid or expired access token for deferred credential request",
      });
    }

    const requireDpopForDeferred =
      process.env.HAIP_PROFILE_REQUIRE_DPOP_FOR_TOKEN === "true" ||
      isDpopBoundAccessTokenJwt(sessionAccessToken);
    if (requireDpopForDeferred) {
      try {
        await validateDeferredEndpointDpop(req);
      } catch (dpopError) {
        return res.status(400).json({
          error: dpopError.errorCode || "invalid_dpop_proof",
          error_description: dpopError.message,
        });
      }
    }

    if (isDeferredCredentialDenied(sessionObject)) {
      return res.status(400).json({
        error: "credential_request_denied",
        error_description:
          sessionObject.error_description || ERROR_MESSAGES.CREDENTIAL_DENIED,
      });
    }

    const pollState = advanceDeferredCredentialPollState(sessionObject);
    await persistDeferredSession(sessionObject, sessionId, flowType);

    if (pollState.action === "pending") {
      if (slog) {
        try {
          slog("[DEFERRED] Credential still pending", {
            transaction_id,
            attempt: pollState.attempt,
            interval: pollState.interval,
          });
        } catch {}
      }
      res.set("Cache-Control", "no-store");
      return res.status(202).json({
        transaction_id: pollState.transaction_id,
        interval: pollState.interval,
      });
    }

    const issuerConfig = loadIssuerConfig();
    const encParams =
      req.body.credential_response_encryption !== undefined
        ? req.body.credential_response_encryption
        : sessionObject.requestBody?.credential_response_encryption;
    if (encParams) {
      validateCredentialResponseEncryptionParams(
        encParams,
        getCredentialResponseEncryptionMetadata(issuerConfig)
      );
    }

    const deferredWalletAttestation = sessionWalletAttestation(sessionObject);
    if (deferredWalletAttestation.resolvedProfile === "cs05") {
      const nowMs = Date.now();
      const nowSeconds = Math.floor(nowMs / 1000);
      const maintenance = deferredWalletAttestation.maintenanceExpirations || {};
      const wiaEvidence = deferredWalletAttestation.statusList;
      const skaEvidence = deferredWalletAttestation.keyStorageStatus;
      if (!Number.isInteger(maintenance.clientStatus) || maintenance.clientStatus < nowSeconds + 31 * 86400 ||
          !Number.isInteger(skaEvidence?.maintenanceExp) || skaEvidence.maintenanceExp < nowSeconds + 31 * 86400) {
        return res.status(400).json({ error: "credential_request_denied", error_description: "CS-05 status maintenance must remain valid for at least 31 days at deferred issuance" });
      }
      if (!wiaEvidence?.uri || !Number.isInteger(wiaEvidence.idx) || !wiaEvidence.verificationJwk ||
          !skaEvidence?.uri || !Number.isInteger(skaEvidence.idx) || !skaEvidence.verificationJwk) {
        return res.status(400).json({ error: "credential_request_denied", error_description: "CS-05 BWIA and SKA status evidence is required for deferred signing" });
      }
      const recheckIfStale = async (evidence, kind, logPrefix) => {
        if (Number.isFinite(evidence.checkedAt) && nowMs - evidence.checkedAt < 24 * 60 * 60 * 1000) return true;
        const result = await evaluateRequiredIssuanceStatusList({
          uri: evidence.uri,
          idx: evidence.idx,
          verificationJwk: evidence.verificationJwk,
          kind,
          allowHeaderKey: false,
          slog,
          logPrefix,
        });
        if (!result.ok || result.result.status !== STATUS_VALID) return false;
        evidence.checkedAt = nowMs;
        return true;
      };
      if (!(await recheckIfStale(wiaEvidence, "wia", "[DEFERRED] BWIA")) ||
          !(await recheckIfStale(skaEvidence, "ka", "[DEFERRED] SKA"))) {
        return res.status(400).json({ error: "credential_request_denied", error_description: "CS-05 BWIA or SKA status could not be confirmed before deferred signing" });
      }
      await persistDeferredSession(sessionObject, sessionId, flowType);
    }

    const { credential, reused } = await issueDeferredCredentialOnce(sessionObject, () => {
      recordCredentialStatus(sessionObject, applyIssuerOwnedCredentialStatus(sessionObject.requestBody, {
        enabled: sessionRevocationEnabled(sessionObject) || bu6AlwaysPublishesStatusList(sessionObject.requestBody?.vct),
        allocate: () => issuedCredentialStatus(sessionObject, sessionObject.requestBody.vct),
      }));
      return handleCredentialGenerationBasedOnFormatDeferred(sessionObject, sessionIssuerUrl(getServerUrl(), sessionObject));
    });
    if (!reused) await persistDeferredSession(sessionObject, sessionId, flowType);

    const payload = withDpcCardDisplay({ credential }, sessionObject.requestBody.vct);
    res.set("Cache-Control", "no-store");
    if (encParams) {
      const jwe = await encryptCredentialResponseToJwe(payload, encParams, issuerConfig);
      res.type("application/jwt");
      return res.status(200).send(jwe);
    }

    if (slog) {
      try {
        slog("[DEFERRED] Credential ready", { transaction_id, attempt: pollState.attempt });
      } catch {}
    }
    return res.status(200).json(payload);
  } catch (error) {
    if (error.errorCode === "invalid_token") {
      return res.status(401).json({ error: "invalid_token", error_description: error.message });
    }

    if (error.errorCode === INVALID_ENCRYPTION_PARAMETERS) {
      return res.status(400).json({
        error: INVALID_ENCRYPTION_PARAMETERS,
        error_description: error.message,
      });
    }
    if (error.errorCode === "invalid_dpop_proof") {
      return res.status(400).json({
        error: "invalid_dpop_proof",
        error_description: error.message,
      });
    }
    if (sessionId) {
      logError(sessionId, "Deferred credential endpoint error", {
        error: error.message,
        stack: error.stack,
        transaction_id: req.body.transaction_id,
      }).catch(() => {});
    }
    return res.status(500).json({
      error: "server_error",
      error_description: error.message,
    });
  }
});

// *****************************************************************
// ************* NONCE ENDPOINT ************************************
// *****************************************************************

sharedRouter.post(protocolPaths("/nonce"), async (req, res) => {
  try {
    const newCNonce = generateNonce();
    await storeNonce(newCNonce, NONCE_EXPIRES_IN, req.params?.protocolProfile);

    res.set("Cache-Control", "no-store");
    res.status(200).json({
      c_nonce: newCNonce,
      c_nonce_expires_in: NONCE_EXPIRES_IN,
    });
  } catch (error) {
    console.error("Nonce endpoint error:", error);
    res.set("Cache-Control", "no-store");
    res.status(500).json({
      error: "server_error",
      error_description: ERROR_MESSAGES.STORAGE_FAILED,
    });
  }
});

// *****************************************************************
// ************* Notification ENDPOINT ********************************
// *****************************************************************

sharedRouter.post("/notification", async (req, res) => {
  let sessionId = null;

  try {
    const { notification_id, event, event_description } = req.body;

    // Validate required parameters
    if (!notification_id) {
      return res.status(400).json({
        error: "invalid_notification_request",
        error_description: "Missing required parameter: notification_id",
      });
    }

    if (!event) {
      return res.status(400).json({
        error: "invalid_notification_request",
        error_description: "Missing required parameter: event",
      });
    }

    const authParse = parseAndValidateResourceAuthorizationHeader(req.headers["authorization"]);
    if (!authParse.ok) {
      return res.status(authParse.status).json({
        error: authParse.error,
        error_description: authParse.error_description,
      });
    }

    const accessToken = authParse.accessToken;

    // Find session associated with the access token
    const sessionData = await getSessionFromToken(accessToken);
    const sessionObject = sessionData.sessionObject;
    const sessionKey = sessionData.sessionKey;

    if (!sessionObject) {
      return res.status(401).json({
        error: "invalid_token",
        error_description: "Invalid or expired access token",
      });
    }

    if (!isNotificationEventAllowedForSession(sessionObject, event)) {
      return res.status(400).json({ error: "invalid_notification_request", error_description: "Unsupported notification event" });
    }

    sessionId = extractSessionId(sessionKey);

    // Set session context for console interception to capture all logs
    if (sessionId) {
      req.sessionLoggingDomain = "issuance";
      bindSessionLoggingContext(req, res, sessionId);
    }

      // Log the notification event
    if (sessionId) {
      const logData = {
        notification_id,
        event,
        event_description: event_description || null
      };
      await logInfo(sessionId, `Notification received: ${event}`, logData).catch(() => {});
    }

    const storeSession = notificationStoreForFlow(sessionData.flowType);
    if (sessionObject.dcApi === true && sessionObject.dcApiState) {
      const updated = await updateDcApiIssuanceProgress(sessionKey, sessionData.flowType, {
        mode: "notification",
        notificationId: notification_id,
        event,
        eventDescription: typeof event_description === "string" ? event_description.slice(0, 256) : "",
      });
      if (updated !== 1) return res.status(400).json({ error: "invalid_notification_request", error_description: "notification_id is not associated with this issuance" });
    } else {
      if (event === "credential_failure" || event === "credential_deleted") sessionObject.status = "failed";
      else if (sessionObject.status !== "failed") sessionObject.status = "success";
      await storeSession(sessionKey, sessionObject);
    }


    // Successfully processed notification - return 204 No Content
    res.status(204).send();

  } catch (error) {
    if (error.errorCode === "invalid_token") {
      return res.status(401).json({ error: "invalid_token", error_description: error.message });
    }

    console.error("Notification endpoint error:", error);

    if (sessionId) {
      await logError(sessionId, "Notification endpoint error", {
        error: error.message,
        stack: error.stack
      }).catch(err => console.error("Failed to log notification error:", err));
    }

    // For unexpected server errors, return 500
    res.status(500).json({
      error: "server_error",
      error_description: error.message,
    });
  }
});

// *****************************************************************
// ************* STATUS ENDPOINT ***********************************
// *****************************************************************

sharedRouter.get("/issueStatus", async (req, res) => {
  try {
    const { sessionId } = req.query;
    
    if (!sessionId) {
      return res.status(400).json({
        error: "invalid_request",
        error_description: "Missing sessionId parameter",
      });
    }

    const existingPreAuthSession = await getPreAuthSession(sessionId);
    const perAuthStatus = existingPreAuthSession ? existingPreAuthSession.status : null;

    const codeFlowSession = await getCodeFlowSession(sessionId);
    const codeFlowStatus = codeFlowSession ? codeFlowSession.status : null;

    const session = existingPreAuthSession || codeFlowSession;
    const result = perAuthStatus || codeFlowStatus;
    const credentialStatus = publishedCredentialStatus(session);
    
    if (result) {
      res.json({
        status: result,
        reason: "ok",
        sessionId: sessionId,
        ...(credentialStatus ? { credentialStatus } : {}),
      });
    } else {
      res.json({
        status: "failed",
        reason: "not found",
        sessionId: sessionId,
      });
    }
  } catch (error) {
    console.error("Issue status endpoint error:", error);
    res.status(500).json({
      error: "server_error",
      error_description: error.message,
    });
  }
});

// *****************************************************************
// ************* HELPER FUNCTIONS **********************************
// *****************************************************************

async function validatePKCE(session, code_verifier, stored_code_challenge, sessionId = null) {
  if (!stored_code_challenge) {
    if (sessionId) {
      logError(sessionId, "PKCE validation failed: missing stored code challenge", {
        reason: "no_stored_code_challenge",
        hasCodeVerifier: !!code_verifier,
        hasStoredChallenge: false
      }).catch(() => {});
    }
    return false;
  }

  if (!code_verifier) {
    if (sessionId) {
      logError(sessionId, "PKCE validation failed: missing code verifier", {
        reason: "no_code_verifier",
        hasCodeVerifier: false,
        hasStoredChallenge: !!stored_code_challenge
      }).catch(() => {});
    }
    return false;
  }

  const tester = await base64UrlEncodeSha256(code_verifier);
  if (tester === stored_code_challenge) {
    if (sessionId) {
      logInfo(sessionId, "PKCE verification successful", {
        codeChallengeMatch: true
      }).catch(() => {});
    }
    return true;
  }

  if (sessionId) {
    logError(sessionId, "PKCE verification failed: code challenge mismatch", {
      reason: "challenge_mismatch",
      receivedChallenge: tester,
      expectedChallenge: stored_code_challenge,
      codeVerifierPresent: true,
      storedChallengePresent: true
    }).catch(() => {});
  }
  return false;
}

function getPersonaPart(inputString) {
  const personaKey = "persona=";
  const personaIndex = inputString.indexOf(personaKey);

  if (personaIndex === -1) {
    return null;
  }

  const parts = inputString.split(personaKey);
  return parts[1] || null;
}

export const publicKeyToPem = async (jwk) => {
  if (!jwk) {
    throw new Error("JWK is undefined or null.");
  }
  
  try {
    const publicKey = await jose.importJWK(jwk);
    const pem = await jose.exportSPKI(publicKey);
    return pem;
  } catch (err) {
    console.error("Error converting JWK to PEM:", err);
    console.error("Problematic JWK:", JSON.stringify(jwk));
    throw new Error(`Failed to convert JWK to PEM: ${err.message}`);
  }
};

// Initialize crypto components on module load
let cryptoComponents;
initializeCrypto()
  .then(components => {
    cryptoComponents = components;
    console.log("Cryptographic components initialized successfully");
  })
  .catch(error => {
    console.error("Failed to initialize cryptographic components:", error);
    process.exit(1);
  });

export default sharedRouter;
