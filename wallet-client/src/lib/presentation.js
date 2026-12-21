import { applyVerifierProofFault, isVerifierProofFault, verifierProofObservation } from "./verifierFaults.js";
import fetch from "node-fetch";
import crypto from "node:crypto";
import { computeTransactionDataHash } from "../../../utils/transactionDataHash.js";
import { jwtVerify, createLocalJWKSet, importJWK, importX509 } from "jose";
import {
  createProofJwt,
} from "./crypto.js";
import {
  getWalletCredentialByType,
  listWalletCredentialTypes,
} from "./cache.js";
import {
  buildMdocPresentation,
  isMdocCredential,
} from "../../utils/mdlVerification.js";
import { didKeyToJwks } from "../../utils/cryptoUtils.js";
import {
  extractCs03Request,
  loadLocalCs03Signer,
  selectMatchingCs03Signer,
  fetchCs03Documents,
  buildCs03SignatureObject,
  buildInlineCs03VpToken,
  buildOobCs03VpToken,
  sendCs03OobResponse,
} from "./cs03.js";
import {
  selectWalletCredentialTypeForDcql,
  selectWalletCredentialsForDcql,
  presentationFormatFromDcqlQuery,
} from "./dcqlCredentialSelection.js";
import {
  filterSdJwtByDcqlClaims,
  selectMinimumPresentation,
  sdJwtWithoutKbJwt,
} from "./sdJwtDisclosureSelection.js";
import { resolvePresentationKeyBinding } from "./presentationKeyBinding.js";
import {
  extractCredentialCnfJwkFromSdJwt,
  jwkPublicEquals,
} from "../../utils/sdJwtKeyBinding.js";
import {
  buildTs12ProofClaims,
  resolveTs12TransactionDataForCredential,
  assertTs12RequestDelivery,
  assertTs12ScaPresentationConstraints,
} from "./ts12Presentation.js";
import { isCompactJwe, isTs12PaymentRequestUri } from "../../utils/ts12PaymentUtils.js";
import { parseInvocationDeepLink } from "./openid4vpUri.js";
import {
  Cs02ValidationError,
  resolveCs02ValidationOptions,
  validateCs02DeepLink,
  fetchCs02AuthorizationRequestJwt,
  validateAndVerifyCs02AuthorizationRequest,
  createWalletAuthorizationEncryptionMaterial,
  decryptAuthorizationRequestJwe,
} from "./cs02RequestValidation.js";
import {
  validateCs02PresentationQuery,
  buildCs02VpTokenObject,
  resolveCs02KbJwtAudience,
} from "./cs02DcqlValidation.js";
import { makeSessionLogger } from "./logger.js";
import { enforceVerifierPresentationTrust } from "./trustFramework.js";

async function submitCs02PresentationErrorResponse(
  responseUri,
  { error, errorDescription, state },
) {
  if (!responseUri) return;
  const form = new URLSearchParams();
  form.append("error", error || "access_denied");
  if (errorDescription) form.append("error_description", errorDescription);
  if (state) form.append("state", state);
  await fetch(responseUri, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: form.toString(),
  }).catch(() => {});
}

function parseOpenId4VpDeepLink(deepLink, { cs02Options, log } = {}) {
  console.log("[present] Parsing deep link:", deepLink);
  if (cs02Options?.strict) {
    const parsed = validateCs02DeepLink(deepLink, cs02Options, log);
    console.log("[present] Parsed deep link (CS-02) →", {
      requestUri: parsed.requestUri,
      clientId: parsed.clientId,
      method: parsed.method,
    });
    return parsed;
  }

  let parsed;
  try {
    parsed = parseInvocationDeepLink(deepLink);
  } catch (error) {
    if (error?.code === "unsupported_scheme") {
      throw new Error("Unsupported request scheme");
    }
    throw error;
  }
  console.log("[present] Parsed deep link →", {
    requestUri: parsed.requestUri,
    clientId: parsed.clientId,
    method: parsed.method,
  });
  return parsed;
}

async function fetchAuthorizationRequestJwt(requestUri, method) {
  if (!requestUri) throw new Error("Missing request_uri in deep link");
  if (method && method.toLowerCase() === "post") {
    const offerEncryption = isTs12PaymentRequestUri(requestUri);
    const encryptionMaterial = offerEncryption
      ? await createWalletAuthorizationEncryptionMaterial()
      : null;
    const form = new URLSearchParams();
    if (encryptionMaterial) {
      form.set("wallet_metadata", JSON.stringify(encryptionMaterial.walletMetadata));
    }
    console.log("[present] Fetching request JWT via POST:", requestUri);
    const res = await fetch(requestUri, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: form.toString(),
    });
    const text = await res.text().catch(() => "");
    console.log(
      "[present] POST request_uri status:",
      res.status,
      "body.len=",
      text?.length,
    );
    if (!res.ok)
      throw new Error(
        `Auth request POST error ${res.status}${text ? ": " + text : ""}`,
      );
    if (isCompactJwe(text)) {
      if (!encryptionMaterial?.privateKey) {
        throw new Error("Encrypted authorization request received but no wallet encryption key is available");
      }
      const requestJwt = await decryptAuthorizationRequestJwe(text, encryptionMaterial.privateKey);
      return { requestJwt, encrypted: true };
    }
    return { requestJwt: text, encrypted: false };
  }
  console.log("[present] Fetching request JWT via GET:", requestUri);
  const res = await fetch(requestUri);
  const text = await res.text().catch(() => "");
  console.log(
    "[present] GET request_uri status:",
    res.status,
    "body.len=",
    text?.length,
  );
  if (!res.ok) throw new Error(`Auth request GET error ${res.status}`);
  return { requestJwt: text, encrypted: isCompactJwe(text) };
}

function decodeJwt(token) {
  const parts = token.split(".");
  if (parts.length < 2) throw new Error("Invalid JWT");
  const payload = JSON.parse(
    Buffer.from(parts[1], "base64url").toString("utf8"),
  );
  const header = JSON.parse(
    Buffer.from(parts[0], "base64url").toString("utf8"),
  );
  console.log(
    "[present] Decoded request JWT header.alg=",
    header.alg,
    "payload.keys=",
    Object.keys(payload),
  );
  return { header, payload };
}

async function fetchJson(url, description) {
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`${description} fetch error ${res.status}`);
  }
  return res.json();
}

async function resolveDidDocument(did) {
  if (did.startsWith("did:web:")) {
    const withoutPrefix = did.replace(/^did:web:/, "");
    const parts = withoutPrefix.split(":");
    const host = parts.shift();
    const path = parts.length ? "/" + parts.join("/") : "";
    const urls = [
      `https://${host}/.well-known/did.json`,
      `https://${host}${path}/did.json`,
    ];
    for (const url of urls) {
      try {
        const res = await fetch(url);
        if (res.ok) return res.json();
      } catch {}
    }
    throw new Error("did:web resolution failed");
  }
  if (did.startsWith("did:jwk:")) {
    try {
      const json = JSON.parse(Buffer.from(did.substring("did:jwk:".length), "base64url").toString("utf8"));
      return { verificationMethod: [{ id: did + "#0", type: "JsonWebKey2020", publicKeyJwk: json }] };
    } catch {
      throw new Error("did:jwk decode failed");
    }
  }
  if (did.startsWith("did:key:")) {
    const jwks = await didKeyToJwks(did);
    const first = Array.isArray(jwks?.keys) && jwks.keys.length ? jwks.keys[0] : null;
    if (!first) throw new Error("did:key resolution returned no keys");
    return { verificationMethod: [{ id: did + "#0", type: "JsonWebKey2020", publicKeyJwk: first }] };
  }
  throw new Error("Unsupported DID method");
}

async function verifyJwtWithDid(jwt, header, didOrIss) {
  const did = (header?.kid && header.kid.startsWith("did:")) ? header.kid.split("#")[0] : didOrIss;
  if (!did || !String(did).startsWith("did:")) {
    throw new Error("No DID available for verification");
  }
  const doc = await resolveDidDocument(String(did));
  const vms = doc.verificationMethod || [];
  let lastErr = null;
  for (const vm of vms) {
    if (!vm?.publicKeyJwk) continue;
    try {
      const key = await importJWK(vm.publicKeyJwk, header?.alg || "ES256");
      return await jwtVerify(jwt, key, { clockTolerance: 300 });
    } catch (error) {
      lastErr = error;
    }
  }
  throw lastErr || new Error("DID verification failed");
}

async function verifyAuthorizationRequestJwt(requestJwt, { expectedClientId }) {
  const { header, payload } = decodeJwt(requestJwt);
  if (!header?.alg || header.alg === "none") {
    throw new Error("Authorization request JWT must be signed");
  }
  if (expectedClientId && payload?.client_id && payload.client_id !== expectedClientId) {
    throw new Error("Authorization request client_id does not match deep link client_id");
  }

  const metadataCandidates = [];
  const inlineClientMetadata = payload.client_metadata || payload.clientMetadata;
  if (inlineClientMetadata && typeof inlineClientMetadata === "object") {
    metadataCandidates.push(inlineClientMetadata);
  }
  if (payload.client_metadata_uri) {
    const remoteMetadata = await fetchJson(payload.client_metadata_uri, "client_metadata_uri");
    if (remoteMetadata && typeof remoteMetadata === "object") {
      metadataCandidates.push(remoteMetadata);
    }
  }

  const verificationAttempts = [];

  if (Array.isArray(header?.x5c) && header.x5c.length > 0) {
    verificationAttempts.push({ x5cSignatureVerified: true, verify: async () => {
      const pem = `-----BEGIN CERTIFICATE-----\n${header.x5c[0].match(/.{1,64}/g).join("\n")}\n-----END CERTIFICATE-----\n`;
      const certKey = await importX509(pem, header.alg || "ES256");
      return jwtVerify(requestJwt, certKey, { clockTolerance: 300 });
    }});
  }

  for (const metadata of metadataCandidates) {
    if (metadata?.jwks?.keys?.length) {
      verificationAttempts.push({ x5cSignatureVerified: false, verify: async () => jwtVerify(requestJwt, createLocalJWKSet(metadata.jwks), { clockTolerance: 300 }) });
    }
    if (metadata?.jwks_uri) {
      verificationAttempts.push({ x5cSignatureVerified: false, verify: async () => {
        const jwks = await fetchJson(metadata.jwks_uri, "jwks_uri");
        return jwtVerify(requestJwt, createLocalJWKSet(jwks), { clockTolerance: 300 });
      }});
    }
    if (Array.isArray(metadata?.x5c) && metadata.x5c.length > 0) {
      verificationAttempts.push({ x5cSignatureVerified: false, verify: async () => {
        const pem = `-----BEGIN CERTIFICATE-----\n${metadata.x5c[0].match(/.{1,64}/g).join("\n")}\n-----END CERTIFICATE-----\n`;
        const certKey = await importX509(pem, header.alg || "ES256");
        return jwtVerify(requestJwt, certKey, { clockTolerance: 300 });
      }});
    }
  }

  const didCandidate =
    (header?.kid && String(header.kid).startsWith("did:") && String(header.kid).split("#")[0]) ||
    (payload?.client_id && String(payload.client_id).startsWith("did:") && String(payload.client_id)) ||
    (expectedClientId && String(expectedClientId).startsWith("did:") && String(expectedClientId));
  if (didCandidate) {
    verificationAttempts.push({ x5cSignatureVerified: false, verify: async () => verifyJwtWithDid(requestJwt, header, didCandidate) });
  }

  if (verificationAttempts.length === 0) {
    throw new Error("Authorization request JWT verification failed: no verifier trust material available");
  }

  let lastError = null;
  for (const attempt of verificationAttempts) {
    try {
      const verified = await attempt.verify();
      return {
        header: verified.protectedHeader || header,
        payload: verified.payload,
        x5cSignatureVerified: attempt.x5cSignatureVerified,
      };
    } catch (error) {
      lastError = error;
    }
  }
  throw lastError || new Error("Authorization request JWT verification failed");
}

function buildPresentationSubmission(presentationDefinition, credentialFormat) {
  if (!presentationDefinition) return undefined;
  console.log(
    "[present] Building presentation_submission from definition:",
    presentationDefinition.id,
  );
  console.log(
    "[present] Input descriptors:",
    presentationDefinition.input_descriptors?.length || 0,
  );

  const inputDescriptors = presentationDefinition.input_descriptors || [];
  const format = credentialFormat || inferRootFormat(presentationDefinition);
  const descriptorMap = inputDescriptors.map((d) => ({
    id: d.id,
    format,
    path: "$.vp_token",
  }));

  console.log(
    "[present] Descriptor map:",
    JSON.stringify(descriptorMap, null, 2),
  );

  // The verifier expects JSON string in some handlers; keep as string to be safe
  const submission = {
    definition_id: presentationDefinition.id || "pd",
    descriptor_map: descriptorMap,
  };
  console.log(
    "[present] Built presentation_submission:",
    JSON.stringify(submission, null, 2),
  );
  return JSON.stringify(submission);
}

function inferRootFormat(presentationDefinition) {
  // Infer format from presentation definition
  const fmt = presentationDefinition.format || {};
  if (fmt["mso_mdoc"]) return "mso_mdoc"; // mdoc format
  if (fmt["dc+sd-jwt"]) return "dc+sd-jwt";
  if (fmt["vc+sd-jwt"]) return "vc+sd-jwt";
  if (fmt["jwt_vc_json"]) return "jwt_vc_json";
  return "dc+sd-jwt";
}

function attachKbJwtToSdJwt(sdJwt, kbJwt) {
  if (!sdJwt || typeof sdJwt !== "string")
    throw new Error("Invalid sd-jwt to present");
  // Trim any trailing '~' to avoid creating empty disclosure segments
  let token = sdJwt;
  while (token.endsWith("~")) token = token.slice(0, -1);
  const parts = token.split("~");
  // kb-jwt is a JWT (has dots) and is appended as the last segment.
  const hasKbJwt = parts.slice(1).some((p) => p.includes("."));
  if (hasKbJwt) return token; // already present
  return `${token}~${kbJwt}`;
}

export function buildCs02TransactionDataProofClaims(transactionData, credentialQuery) {
  if (!Array.isArray(transactionData) || transactionData.length === 0) return null;
  if (credentialQuery) {
    transactionData = transactionData.filter((entry) => {
      const decoded = JSON.parse(Buffer.from(entry, "base64url").toString("utf8"));
      return !decoded.credential_ids || decoded.credential_ids.includes(credentialQuery.id);
    });
    const hasApproval = transactionData.some((entry) => JSON.parse(Buffer.from(entry, "base64url").toString("utf8")).type === "https://cloudsignatureconsortium.org/2025/qes-approval");
    if (hasApproval && !credentialQuery.meta?.vct_values?.includes("urn:webuild:itb:test:qes-approval:1")) {
      throw new Cs02ValidationError("Credential is not issued for QES approval", "invalid_transaction_data");
    }
  }
  const hashes = transactionData.map((entry) => {
    if (typeof entry !== "string" || entry.length === 0) {
      throw new Cs02ValidationError("transaction_data entries must be non-empty strings", "invalid_request");
    }
    return computeTransactionDataHash(entry);
  });
  const approval = transactionData.filter((entry) =>
    JSON.parse(Buffer.from(entry, "base64url").toString("utf8")).type ===
      "https://cloudsignatureconsortium.org/2025/qes-approval");
  if (approval.some((entry) => JSON.parse(Buffer.from(entry, "base64url").toString("utf8")).hashAlgorithmOID !== "2.16.840.1.101.3.4.2.1")) {
    throw new Cs02ValidationError("Unsupported QES approval hash algorithm", "invalid_transaction_data");
  }
  if (approval.length > 1) throw new Cs02ValidationError("Only one QES approval request is supported", "invalid_transaction_data");
  return {
    transaction_data_hashes: hashes,
    transaction_data_hashes_alg: "sha-256",
    ...(approval.length ? { "org.cloudsignatureconsortium.dm.1.qesApproval":
      crypto.createHash("sha256").update(approval[0], "utf8").digest("base64") } : {}),
  };
}

async function buildJwtVpToken({
  credentialJwt,
  privateJwk,
  publicJwk,
  issuer,
  audience,
  nonce,
  alg = "ES256",
}) {
  const { SignJWT } = await import("jose");
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    iss: issuer,
    aud: audience,
    iat: now,
    nbf: now - 5,
    exp: now + 300,
    jti: Buffer.from(crypto.randomBytes(16)).toString("base64url"),
    nonce,
    vp: {
      "@context": ["https://www.w3.org/2018/credentials/v1"],
      type: ["VerifiablePresentation"],
      verifiableCredential: [credentialJwt],
    },
  };
  const key = await importJWK(privateJwk, alg);
  return new SignJWT(payload)
    .setProtectedHeader({ alg, typ: "openid4vp+jwt", jwk: publicJwk })
    .sign(key);
}

function extractCredentialString(credentialEnvelope) {
  if (!credentialEnvelope) return null;
  if (typeof credentialEnvelope === "string") return credentialEnvelope;
  if (typeof credentialEnvelope === "object") {
    console.log(
      "[present] Credential envelope keys:",
      Object.keys(credentialEnvelope),
    );
    console.log(
      "[present] Credential envelope types:",
      Object.fromEntries(
        Object.entries(credentialEnvelope).map(([k, v]) => [k, typeof v]),
      ),
    );
    // Common OID4VCI response: { credential: "<sd-jwt>" }
    if (typeof credentialEnvelope.credential === "string")
      return credentialEnvelope.credential;
    // Handle { credentials: { ... } } structure
    if (
      credentialEnvelope.credentials &&
      typeof credentialEnvelope.credentials === "object"
    ) {
      console.log(
        "[present] Found credentials object, keys:",
        Object.keys(credentialEnvelope.credentials),
      );
      // Look for SD-JWT, JWT, or mdoc in credentials object
      for (const [key, value] of Object.entries(
        credentialEnvelope.credentials,
      )) {
        console.log(
          "[present] credentials[" + key + "] type:",
          typeof value,
          "value:",
          typeof value === "string" ? value : JSON.stringify(value),
        );
        if (
          typeof value === "string" &&
          (value.includes("~") || value.split(".").length >= 3)
        ) {
          console.log("[present] Found token in credentials." + key);
          return value;
        }
        // If it's an object, look deeper
        if (typeof value === "object" && value !== null) {
          console.log(
            "[present] credentials[" + key + "] object keys:",
            Object.keys(value),
          );
          for (const [subKey, subValue] of Object.entries(value)) {
            if (typeof subValue === "string") {
              // Check for SD-JWT, JWT, or mdoc (base64 string)
              if (
                subValue.includes("~") ||
                subValue.split(".").length >= 3 ||
                isMdocCredential(subValue)
              ) {
                console.log(
                  "[present] Found token in credentials." + key + "." + subKey,
                );
                return subValue;
              }
            }
          }
        }
      }
    }
    // Try to find first string value that looks like token
    for (const v of Object.values(credentialEnvelope)) {
      if (
        typeof v === "string" &&
        (v.includes("~") || v.split(".").length >= 3 || isMdocCredential(v))
      )
        return v;
    }
  }
  return null;
}

async function buildPresentableVpTokenForSelection({
  selection,
  payload,
  clientId,
  responseUri,
  verifierBase,
  nonce,
  keyPath,
  presentationDefinition,
  cs02Options,
  proofFault,
  minimum = false,
  slog,
}) {
  const { selectedType, matchedQuery, stored } = selection;
  let vpToken = selection.token || extractCredentialString(stored?.credential);
  if (!stored?.credential || !vpToken) {
    throw new Cs02ValidationError(
      "Unable to extract presentable credential token from wallet cache",
      "access_denied",
    );
  }

  assertTs12ScaPresentationConstraints({
    log: slog,
    dcqlQuery: payload?.dcql_query,
    stored,
    clientId,
  });

  const isMdoc = isMdocCredential(vpToken);
  const isSdJwt = !isMdoc && typeof vpToken === "string" && vpToken.includes("~");
  let presentationContext = null;
  if (isSdJwt && matchedQuery && minimum) {
    const selected = selectMinimumPresentation(vpToken, matchedQuery);
    vpToken = selected.sdJwt;
    presentationContext = selected.presentationContext;
  } else if (isSdJwt && matchedQuery) {
    const before = vpToken;
    vpToken = filterSdJwtByDcqlClaims(vpToken, matchedQuery);
    try {
      slog("[present] SD-JWT filtered by DCQL", {
        beforeDisclosures: sdJwtWithoutKbJwt(before).disclosures.length,
        afterDisclosures: sdJwtWithoutKbJwt(vpToken).disclosures.length,
        dcqlId: matchedQuery.id,
      });
    } catch {}
  }

  const {
    privateJwk,
    publicJwk,
    didJwk,
    alg: presentationAlg,
    source: presentationKeySource,
  } = await resolvePresentationKeyBinding({ stored, keyPath });
  if (cs02Options?.strict && isSdJwt) {
    const credentialCnfJwk = extractCredentialCnfJwkFromSdJwt(vpToken);
    if (!credentialCnfJwk) {
      throw new Cs02ValidationError(
        "SD-JWT-VC is missing cnf.jwk required for key binding",
        "invalid_credential",
      );
    }
    if (!jwkPublicEquals(credentialCnfJwk, publicJwk)) {
      throw new Cs02ValidationError(
        "Stored presentation key does not match the SD-JWT-VC cnf.jwk",
        "invalid_credential",
      );
    }
  }
  try {
    slog("[present] presentation key selected", {
      source: presentationKeySource,
      alg: presentationAlg,
      credentialQueryId: matchedQuery?.id,
    });
  } catch {}

  const kbAudience = cs02Options?.strict
    ? resolveCs02KbJwtAudience(payload, clientId)
    : clientId || responseUri || verifierBase;
  if (!kbAudience) {
    throw new Cs02ValidationError(
      "Unable to determine audience for key-binding JWT",
      "invalid_client",
    );
  }

  const ts12Context = matchedQuery
    ? resolveTs12TransactionDataForCredential({
      transactionData: payload?.transaction_data,
      credentialQueryId: matchedQuery.id,
      stored,
    })
    : null;

  let kbJwt = await createProofJwt({
    privateJwk,
    publicJwk,
    audience: kbAudience,
    nonce,
    issuer: didJwk,
    typ: isSdJwt ? "kb+jwt" : "openid4vp-proof+jwt",
    alg: presentationAlg,
    sdJwt: isSdJwt ? vpToken : undefined,
    extraPayloadClaims: {
      ...(buildCs02TransactionDataProofClaims(payload?.transaction_data, matchedQuery) || {}),
      ...(ts12Context
      ? buildTs12ProofClaims({
        encodedTransactionData: ts12Context.encodedTransactionData,
        responseMode: payload?.response_mode || "direct_post",
      })
      : {}),
    },
  });

  if (cs02Options?.strict && isSdJwt) {
    const kbPayload = decodeJwt(kbJwt).payload;
    const kbHeader = decodeJwt(kbJwt).header;
    if (kbHeader.typ !== "kb+jwt") {
      throw new Cs02ValidationError("KB-JWT must use typ kb+jwt", "invalid_request");
    }
    if (kbPayload.nonce !== nonce) {
      throw new Cs02ValidationError("KB-JWT nonce does not match authorization request", "invalid_request");
    }
    if (kbPayload.aud !== kbAudience) {
      throw new Cs02ValidationError("KB-JWT audience must be the verifier client_id", "invalid_client");
    }
    if (!kbPayload.sd_hash) {
      throw new Cs02ValidationError("KB-JWT must include sd_hash for SD-JWT-VC", "invalid_request");
    }
    if (!kbPayload.iat) {
      throw new Cs02ValidationError("KB-JWT must include iat", "invalid_request");
    }
  }

  if (proofFault) {
    if (!isSdJwt || !matchedQuery || presentationAlg !== "ES256") throw new Error("verifier proof fault requires ES256 SD-JWT DCQL presentation");
    kbJwt = await applyVerifierProofFault(kbJwt, proofFault, privateJwk);
  }

  if (isMdoc) {
    let docType = selectedType || "org.iso.18013.5.1.mDL";
    if (matchedQuery?.meta?.doctype_value) {
      docType = matchedQuery.meta.doctype_value;
    } else if (presentationDefinition?.input_descriptors?.[0]?.id) {
      const descriptorId = presentationDefinition.input_descriptors[0].id;
      if (descriptorId.includes(".") || descriptorId.includes(":")) {
        docType = descriptorId;
      }
    }
    vpToken = await buildMdocPresentation(vpToken, {
      docType,
      clientId,
      responseUri,
      verifierGeneratedNonce: nonce,
      devicePrivateJwk: stored?.keyBinding?.privateJwk || privateJwk,
      presentationDefinition,
      dcqlCredentialQuery: matchedQuery,
    });
  } else if (typeof vpToken === "string" && vpToken.includes("~")) {
    vpToken = attachKbJwtToSdJwt(vpToken, kbJwt);
  } else {
    vpToken = await buildJwtVpToken({
      credentialJwt: vpToken,
      privateJwk,
      publicJwk,
      issuer: didJwk,
      audience: kbAudience,
      nonce,
      alg: presentationAlg,
    });
  }

  return {
    vpToken,
    presentationContext,
    responseSigner: {
      privateJwk,
      publicJwk,
      didJwk,
      presentationAlg,
    },
  };
}

async function buildCs02StrictPresentation({
  payload,
  clientId,
  responseUri,
  verifierBase,
  nonce,
  keyPath,
  credentialType,
  presentationDefinition,
  cs02Options,
  proofFault,
  minimum = false,
  slog,
}) {
  validateCs02PresentationQuery(payload, cs02Options, slog);
  const dcqlSelections = await selectWalletCredentialsForDcql({
    dcqlQuery: payload.dcql_query,
    listWalletCredentialTypes,
    getWalletCredentialByType,
    extractCredentialString,
    slog,
  });
  if (dcqlSelections.length === 0) {
    throw new Cs02ValidationError(
      "No credential satisfies the verifier DCQL query",
      "access_denied",
    );
  }
  if (proofFault && dcqlSelections.length !== 1) throw new Error("verifier proof fault requires exactly one credential");
  if (
    credentialType &&
    dcqlSelections.some((selection) => selection.selectedType !== credentialType)
  ) {
    throw new Cs02ValidationError(
      `Request credential type "${credentialType}" does not match the credential type selected for DCQL`,
      "access_denied",
    );
  }

  const grouped = new Map();
  let responseSigner = null;
  let presentationContext = null;
  for (const selection of dcqlSelections) {
    const presentationResult = await buildPresentableVpTokenForSelection({
      selection,
      payload,
      clientId,
      responseUri,
      verifierBase,
      nonce,
      keyPath,
      presentationDefinition,
      cs02Options,
      proofFault,
      minimum,
      slog,
    });
    if (minimum && !presentationResult.presentationContext) {
      throw new Error("minimum presentation requires requested disclosures");
    }
    if (presentationResult.presentationContext) {
      const next = presentationResult.presentationContext;
      presentationContext = presentationContext ? {
        minimum: true,
        requested: presentationContext.requested + next.requested,
        presented: presentationContext.presented + next.presented,
        withheld: presentationContext.withheld + next.withheld,
        unrequested: presentationContext.unrequested + next.unrequested,
      } : next;
    }
    if (!responseSigner) {
      responseSigner = presentationResult.responseSigner;
    }
    const credQueryId = selection.matchedQuery.id;
    if (!grouped.has(credQueryId)) {
      grouped.set(credQueryId, {
        multiple: selection.matchedQuery.multiple === true,
        presentations: [],
      });
    }
    grouped.get(credQueryId).presentations.push(presentationResult.vpToken);
  }

  return {
    vpTokenValue: buildCs02VpTokenObject(
      Array.from(grouped.entries()).map(([credQueryId, value]) => ({
        credQueryId,
        presentations: value.presentations,
        multiple: value.multiple,
      })),
    ),
    presentation_submission: undefined,
    presentationContext,
    responseSigner,
  };
}

export async function performPresentation(
  { deepLink, verifierBase, credentialType, keyPath, proofFault, minimum = false },
  logSessionId,
) {
  const slog = logSessionId ? makeSessionLogger(logSessionId) : () => {};
  const cs02Options = resolveCs02ValidationOptions(process.env);
  if (proofFault && (process.env.ITB_FAULTS_ENABLED !== "true" || !isVerifierProofFault(proofFault) || !cs02Options.strict)) throw new Error("invalid verifier proof fault");
  let presentationResponseUri = null;
  let presentationState = null;
  try {
    try {
      slog("[PRESENTATION] [START] Presentation flow", {
        deepLink,
        verifierBase,
        credentialType,
      });
    } catch {}
    const { requestUri, clientId, method, url: deepLinkUrl } = parseOpenId4VpDeepLink(deepLink, {
      cs02Options,
      log: slog,
    });
    try {
      slog("[PRESENTATION] Parsed deep link", { requestUri, clientId, method, cs02Strict: cs02Options.strict });
    } catch {}

    let requestJwt;
    let header;
    let payload;
    let x5cSignatureVerified = false;
    let effectiveClientMetadata = null;
    let requestEncrypted = false;
    if (cs02Options.strict) {
      const requestWalletNonce = method === "post"
        ? crypto.randomBytes(16).toString("base64url")
        : null;
      const fetched = await fetchCs02AuthorizationRequestJwt(
        requestUri,
        method,
        { ...cs02Options, walletNonce: requestWalletNonce },
        slog,
      );
      requestJwt = fetched.requestJwt;
      requestEncrypted = Boolean(fetched.encrypted);
      ({ header, payload, effectiveClientMetadata } = await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
        deepLinkClientId: clientId,
        deepLinkUrl,
        expectedWalletNonce: fetched.walletNonce,
        options: cs02Options,
        log: slog,
      }));
      x5cSignatureVerified =
        clientId?.startsWith("x509_hash:") ||
        clientId?.startsWith("x509_san_dns:") ||
        clientId?.startsWith("verifier_attestation:");
      try {
        slog("[PRESENTATION] CS-02 JAR validated", {
          alg: header?.alg,
          typ: header?.typ,
          client_id: payload?.client_id,
          response_type: payload?.response_type,
        });
      } catch {}
    } else {
      const fetched = await fetchAuthorizationRequestJwt(requestUri, method);
      requestJwt = fetched.requestJwt;
      requestEncrypted = Boolean(fetched.encrypted);
      ({ header, payload, x5cSignatureVerified } = await verifyAuthorizationRequestJwt(requestJwt, {
        expectedClientId: clientId,
      }));
    }

    // Only use the response destination after request validation and signature verification.
    presentationResponseUri = payload.response_uri;
    presentationState = payload.state;

    assertTs12RequestDelivery({ method, encrypted: requestEncrypted, payload });

    await enforceVerifierPresentationTrust({
      sessionId: logSessionId,
      requestHeader: header,
      requestPayload: payload,
      trustEvidenceBound: x5cSignatureVerified,
    });

    let responseMode =
      payload.response_mode || (cs02Options.strict ? "direct_post.jwt" : "direct_post");
    if (proofFault && responseMode !== "direct_post.jwt") throw new Error("verifier proof fault requires direct_post.jwt");
    const responseUri = payload.response_uri; // our routes embed this
    // If the response_uri suggests direct_post.jwt, force that mode for compatibility
    if (responseUri && /direct_post\.jwt/i.test(responseUri)) {
      console.log(
        "[present] Forcing response_mode to direct_post.jwt based on response_uri",
      );
      responseMode = "direct_post.jwt";
    }
    const nonce = payload.nonce;
    const state = payload.state;
    const presentationDefinition = payload.presentation_definition;
    console.log("[present] Request payload summary →", {
      responseMode,
      hasResponseUri: !!responseUri,
      hasNonce: !!nonce,
      hasPD: !!presentationDefinition,
      state,
    });
    try {
      slog("[present] request payload", {
        responseMode,
        hasResponseUri: !!responseUri,
        hasNonce: !!nonce,
        hasPD: !!presentationDefinition,
        state,
      });
    } catch {}

    // Validate transaction_data vs DCQL query, if present
    // Per OpenID4VP 5.1.2.8.2.2, credential_ids in transaction_data MUST match
    // the id fields from the DCQL credential query.
    const dcqlQuery = payload.dcql_query;
    const txData = payload.transaction_data;
    if (
      dcqlQuery &&
      Array.isArray(dcqlQuery.credentials) &&
      Array.isArray(txData) &&
      txData.length > 0
    ) {
      const dcqlIds = dcqlQuery.credentials
        .map((c) => c && c.id)
        .filter((id) => typeof id === "string" && id.length > 0);

      if (dcqlIds.length > 0) {
        for (const entry of txData) {
          if (typeof entry !== "string") continue;
          try {
            const decoded = JSON.parse(
              Buffer.from(entry, "base64url").toString("utf8"),
            );
            if (Array.isArray(decoded.credential_ids)) {
              if (decoded.credential_ids.length === 0) {
                throw new Error(
                  "credential_ids in transaction_data must be a non-empty array per OpenID4VP 5.1.2.8.2.2",
                );
              }
              const invalid = decoded.credential_ids.filter(
                (id) => !dcqlIds.includes(id),
              );
              if (invalid.length > 0) {
                throw new Error(
                  `Invalid credential_ids in transaction_data: ${invalid.join(
                    ", ",
                  )}. credential_ids must match id fields from dcql_query.credentials[].id. Expected one of: ${dcqlIds.join(
                    ", ",
                  )}, Found: ${decoded.credential_ids.join(", ")}`,
                );
              }
            }
          } catch (e) {
            // Use structured logging for transaction_data validation failures
            try {
              slog("[PRESENTATION] [ERROR] Invalid transaction_data entry", {
                error: e?.message || String(e),
                dcqlCredentialIds: dcqlIds,
                rawEntry: typeof entry === "string" ? entry : null,
              });
            } catch {}
            // Also emit to console for local debugging
            console.log(
              "[present] Warning: could not decode/validate transaction_data entry:",
              e?.message || String(e),
            );
            // Treat decoding/validation errors as fatal so the wallet
            // does not act on an invalid authorization request.
            throw e;
          }
        }
      }
    }

    if (!responseUri) throw new Error("Missing response_uri in request");
    if (!nonce) throw new Error("Missing nonce in request");

    const resolvedClientMetadata =
      effectiveClientMetadata || payload.client_metadata || payload.clientMetadata || {};

    const cs03Request = extractCs03Request(payload);
    if (cs03Request) {
      if ((responseMode || "direct_post") !== "direct_post") {
        throw new Error("CS-03 wallet flow currently supports response_mode=direct_post only");
      }

      const signer = selectMatchingCs03Signer({
        credentialQueries: cs03Request.credentialQueries,
        signer: loadLocalCs03Signer(),
      });
      const credentialIds = cs03Request.credentialQueries
        .map((cred) => cred.id)
        .filter((id) => typeof id === "string" && id.length > 0);
      if (credentialIds.length === 0) {
        throw new Error("CS-03 request does not contain credential query ids");
      }

      if (minimum) throw new Error("minimum presentation requires requested disclosures");
      const signatureRequests = Array.isArray(cs03Request.qesRequest.signatureRequests)
        ? cs03Request.qesRequest.signatureRequests
        : [];
      if (signatureRequests.length === 0) {
        throw new Error("CS-03 qesRequest.signatureRequests is required");
      }

      try {
        slog("[present] CS-03 request detected", {
          credentialIds,
          signatureRequestCount: signatureRequests.length,
          hasResponseURI: !!signatureRequests[0]?.responseURI,
        });
      } catch {}

      const documents = await fetchCs03Documents(signatureRequests);
      const qesResponse = buildCs03SignatureObject({ signer, documents });
      const responseURI = signatureRequests[0]?.responseURI;
      const vpTokenValue = responseURI
        ? buildOobCs03VpToken({ credentialIds })
        : buildInlineCs03VpToken({ credentialIds, qesResponse });

      if (responseURI) {
        await sendCs03OobResponse(responseURI, qesResponse, {
          clientId,
          clientMetadata: resolvedClientMetadata || null,
        });
        try {
          slog("[present] CS-03 OOB qesResponse sent", {
            responseURI,
            signatureCount: qesResponse.signatureObject?.length || 0,
          });
        } catch {}
      }

      const body = {
        vp_token: vpTokenValue,
        ...(state ? { state } : {}),
      };
      const formParams = new URLSearchParams();
      formParams.append("vp_token", JSON.stringify(vpTokenValue));
      if (state) {
        formParams.append("state", state);
      }
      const bodyContent = formParams.toString();
      const contentType = "application/x-www-form-urlencoded";

      const presRequestId = `pres_req_${Date.now()}_${Math.random().toString(36).slice(2, 9)}`;
      const logBody = {
        ...body,
        vp_token: Object.fromEntries(
          Object.keys(vpTokenValue).map((key) => [key, vpTokenValue[key]]),
        ),
      };

      try {
        slog("[PRESENTATION] [REQUEST] Sending CS-03 response to verifier", {
          requestId: presRequestId,
          method: "POST",
          url: responseUri,
          contentType,
          headers: { "content-type": contentType },
          body: logBody,
        });
      } catch {}

      const res = await fetch(responseUri, {
        method: "POST",
        headers: { "content-type": contentType },
        body: bodyContent,
      });
      const resText = await res.text().catch(() => "");
      let responseBody = null;
      try {
        responseBody = resText ? JSON.parse(resText) : null;
      } catch {}

      try {
        slog("[PRESENTATION] [RESPONSE] Verifier response", {
          requestId: presRequestId,
          url: responseUri,
          status: res.status,
          statusText: res.statusText,
          headers: Object.fromEntries(res.headers.entries()),
          body: responseBody || resText,
        });
      } catch {}

      if (!res.ok) {
        throw new Error(
          `Verifier direct_post error ${res.status}${resText ? `: ${resText}` : ""}`,
        );
      }

      return {
        status: "ok",
        mode: responseURI ? "cs03_oob" : "cs03_inline",
        credentialIds,
        verifierStatus: res.status,
        response: responseBody || resText,
      };
    }

    let cs02PresentationResult = null;
    let responseSigner = null;
    if (cs02Options.strict) {
      cs02PresentationResult = await buildCs02StrictPresentation({
        payload,
        clientId,
        responseUri,
        verifierBase,
        nonce,
        keyPath,
        credentialType,
        presentationDefinition,
        cs02Options,
        proofFault,
        minimum,
        slog,
      });
    }

    let vpTokenValue;
    let presentation_submission;
    let presentationContext = null;

    if (cs02PresentationResult) {
      vpTokenValue = cs02PresentationResult.vpTokenValue;
      presentation_submission = cs02PresentationResult.presentation_submission;
      responseSigner = cs02PresentationResult.responseSigner;
      presentationContext = cs02PresentationResult.presentationContext || null;
    } else {
    // Determine which wallet credential to use: DCQL first, then PEX / heuristics
    const hasDcqlCredentials =
      payload.dcql_query &&
      Array.isArray(payload.dcql_query.credentials) &&
      payload.dcql_query.credentials.length > 0;

    let selectedType = null;
    let matchedDcqlQuery = null;
    if (hasDcqlCredentials) {
      const pick = await selectWalletCredentialTypeForDcql({
        dcqlQuery: payload.dcql_query,
        listWalletCredentialTypes,
        getWalletCredentialByType,
        extractCredentialString,
        slog,
      });
      if (!pick) {
        throw new Error(
          "No stored credential matches the verifier DCQL query (format and meta: doctype_value / vct_values).",
        );
      }
      if (credentialType && pick.selectedType !== credentialType) {
        throw new Error(
          `Request credential type "${credentialType}" does not match the credential type selected for DCQL ("${pick.selectedType}").`,
        );
      }
      selectedType = pick.selectedType;
      matchedDcqlQuery = pick.matchedQuery;
      try {
        slog("[present] DCQL-selected credential", {
          selectedType,
          dcqlId: matchedDcqlQuery?.id,
          format: matchedDcqlQuery?.format,
        });
      } catch {}
    } else {
      selectedType = credentialType;
      if (!selectedType) {
        const candidateTypes = await listWalletCredentialTypes();
        try {
          slog("[present] wallet types", { count: candidateTypes.length });
        } catch {}
        console.log(
          "[present] Available wallet credential types:",
          candidateTypes,
        );
        if (candidateTypes.length === 0)
          throw new Error("No credentials available in wallet cache");
        const defText = JSON.stringify(presentationDefinition || {});
        selectedType =
          candidateTypes.find((t) => defText.includes(t)) || candidateTypes[0];
      }
    }
    console.log("[present] Selected credential type:", selectedType);
    try {
      slog("[present] selected type", { selectedType });
    } catch {}

    const stored = await getWalletCredentialByType(selectedType);
    console.log(
      "[present] Stored credential found:",
      !!stored,
      "has.credential=",
      !!stored?.credential,
    );
    try {
      slog("[present] stored credential", {
        found: !!stored,
        hasCredential: !!stored?.credential,
      });
    } catch {}
    if (!stored || !stored.credential)
      throw new Error("Credential not found in wallet cache");

    assertTs12ScaPresentationConstraints({
      log: slog,
      dcqlQuery: payload?.dcql_query,
      stored,
      clientId,
    });

    // Extract the credential token from the wallet cache
    let vpToken = extractCredentialString(stored.credential);
    console.log(
      "[present] Extracted credential string present=",
      typeof vpToken === "string",
      vpToken ? (vpToken.includes("~") ? "sd-jwt" : "jwt/other") : "none",
    );
    try {
      slog("[present] token extracted", { present: !!vpToken });
    } catch {}
    if (!vpToken)
      throw new Error(
        "Unable to extract presentable credential token from wallet cache",
      );

    // Check if this is an mdoc credential or SD-JWT
    const isMdoc = isMdocCredential(vpToken);
    const isSdJwt =
      !isMdoc && typeof vpToken === "string" && vpToken.includes("~");
    console.log(
      "[present] Credential type detected:",
      isMdoc ? "mdoc" : isSdJwt ? "sd-jwt" : "jwt",
    );
    try {
      slog("[present] credential type", { isMdoc, isSdJwt });
    } catch {}

    if (isSdJwt && matchedDcqlQuery && minimum) {
      const selected = selectMinimumPresentation(vpToken, matchedDcqlQuery);
      vpToken = selected.sdJwt;
      presentationContext = selected.presentationContext;
    } else if (isSdJwt && matchedDcqlQuery) {
      const before = vpToken;
      vpToken = filterSdJwtByDcqlClaims(vpToken, matchedDcqlQuery);
      try {
        slog("[present] SD-JWT filtered by DCQL", {
          beforeDisclosures: sdJwtWithoutKbJwt(before).disclosures.length,
          afterDisclosures: sdJwtWithoutKbJwt(vpToken).disclosures.length,
          dcqlId: matchedDcqlQuery.id,
        });
      } catch {}
    }

    // Build key-binding JWT with the same key the issuer bound into the credential.
    const {
      privateJwk,
      publicJwk,
      didJwk,
      alg: presentationAlg,
      source: presentationKeySource,
    } = await resolvePresentationKeyBinding({ stored, keyPath });
    try {
      slog("[present] presentation key selected", {
        source: presentationKeySource,
        alg: presentationAlg,
      });
    } catch {}
    const kbAudience = clientId || responseUri || verifierBase;
    if (!kbAudience) {
      throw new Error(
        "Unable to determine audience for key-binding JWT (missing client_id/response_uri)",
      );
    }
    const kbJwt = await createProofJwt({
      privateJwk,
      publicJwk,
      audience: kbAudience,
      nonce,
      issuer: didJwk,
      typ: isSdJwt ? "kb+jwt" : "openid4vp-proof+jwt",
      alg: presentationAlg,
      sdJwt: isSdJwt ? vpToken : undefined,
      extraPayloadClaims: {
        ...(buildCs02TransactionDataProofClaims(payload?.transaction_data, matchedDcqlQuery) || {}),
        ...(matchedDcqlQuery
        ? (() => {
          const ts12Context = resolveTs12TransactionDataForCredential({
            transactionData: payload?.transaction_data,
            credentialQueryId: matchedDcqlQuery.id,
            stored,
          });
          return ts12Context
            ? buildTs12ProofClaims({
              encodedTransactionData: ts12Context.encodedTransactionData,
              responseMode: payload?.response_mode || "direct_post",
            })
            : null;
        })()
        : {}),
      },
    });
    responseSigner = {
      privateJwk,
      publicJwk,
      didJwk,
      presentationAlg,
    };
    console.log("[present] Built kbJwt len:", kbJwt.length);
    try {
      slog("[present] kbJwt created", { length: kbJwt.length });
    } catch {}

    // Debug: decode kbJwt to verify nonce (and optionally sd_hash presence)
    try {
      const kbPayload = decodeJwt(kbJwt).payload;
      console.log(
        "[present] kbJwt payload nonce:",
        kbPayload.nonce,
        "expected:",
        nonce,
        "has sd_hash:",
        !!kbPayload.sd_hash,
      );
      try {
        slog("[present] kbJwt payload", {
          hasNonce: !!kbPayload?.nonce,
          hasSdHash: !!kbPayload?.sd_hash,
        });
      } catch {}
    } catch (e) {
      console.log("[present] Could not decode kbJwt for debugging:", e.message);
      try {
        slog("[present] kbJwt decode failed", {
          error: e?.message || String(e),
        });
      } catch {}
    }

    if (isMdoc) {
      // For mdoc, construct proper DeviceResponse structure
      console.log("[present] Processing mdoc credential for presentation");
      try {
        slog("[present] processing mdoc");
      } catch {}

      // Determine docType from DCQL meta, credential type, presentation definition, or descriptor ID
      let docType = selectedType || "org.iso.18013.5.1.mDL"; // Use selected credential type as default
      if (matchedDcqlQuery?.meta?.doctype_value) {
        docType = matchedDcqlQuery.meta.doctype_value;
      } else if (presentationDefinition?.input_descriptors?.[0]?.id) {
        const descriptorId = presentationDefinition.input_descriptors[0].id;

        // If descriptor ID looks like a docType (has dots/colons), use it directly
        if (descriptorId.includes(".") || descriptorId.includes(":")) {
          docType = descriptorId;
        }
        // Otherwise, try to infer from known patterns
        else if (descriptorId.includes("pid") || descriptorId.includes("PID")) {
          docType = "urn:eu.europa.ec.eudi:pid:1";
        } else if (
          descriptorId.includes("mdl") ||
          descriptorId.includes("mDL")
        ) {
          docType = "org.iso.18013.5.1.mDL";
        }
      }

      console.log(
        "[present] Using docType:",
        docType,
        "from selectedType:",
        selectedType,
      );
      try {
        slog("[present] docType", { docType, selectedType });
      } catch {}

      // Build a proper DeviceResponse bound to the OpenID4VP session transcript.
      vpToken = await buildMdocPresentation(vpToken, {
        docType,
        clientId,
        responseUri,
        verifierGeneratedNonce: nonce,
        devicePrivateJwk: stored?.keyBinding?.privateJwk || privateJwk,
        presentationDefinition,
        dcqlCredentialQuery: matchedDcqlQuery,
      });
      console.log("[present] Built DeviceResponse, length:", vpToken.length);
      try {
        slog("[present] DeviceResponse built", { length: vpToken.length });
      } catch {}
    } else if (typeof vpToken === "string" && vpToken.includes("~")) {
      // For SD-JWT, ensure the key-binding JWT is appended if missing
      const before = vpToken;
      vpToken = attachKbJwtToSdJwt(vpToken, kbJwt);
      if (before !== vpToken) {
        console.log("[present] Appended kbJwt to SD-JWT");
        try {
          slog("[present] kbJwt appended");
        } catch {}
      } else {
        console.log("[present] SD-JWT already had kbJwt attached");
        try {
          slog("[present] kbJwt already attached");
        } catch {}
      }
    } else {
      // For plain JWT credentials, present a signed JWT VP so the verifier
      // receives the request nonce inside the submitted vp_token.
      vpToken = await buildJwtVpToken({
        credentialJwt: vpToken,
        privateJwk,
        publicJwk,
        issuer: didJwk,
        audience: kbAudience,
        nonce,
        alg: presentationAlg,
      });
      console.log("[present] Wrapped JWT VC in JWT VP");
      try {
        slog("[present] jwt-vc wrapped as jwt_vp");
      } catch {}
    }

    // Descriptor format for presentation_submission: use DCQL when available
    const credentialFormat = matchedDcqlQuery
      ? presentationFormatFromDcqlQuery(matchedDcqlQuery)
      : isMdoc
        ? "mso_mdoc"
        : vpToken.includes("~")
          ? "dc+sd-jwt"
          : "jwt_vp";
    console.log(
      "[present] Credential format for submission:",
      credentialFormat,
    );
    try {
      slog("[present] credential format", { format: credentialFormat });
    } catch {}

    presentation_submission = buildPresentationSubmission(
      presentationDefinition,
      credentialFormat,
    );
    if (presentation_submission) {
      console.log(
        "[present] Built presentation_submission len:",
        presentation_submission.length,
      );
      try {
        slog("[present] submission built", {
          length: presentation_submission.length,
        });
      } catch {}
    }

    // Build vp_token according to OpenID4VP 1.0 Section 8.1:
    // When DCQL is used, vp_token is a JSON object mapping credential query IDs
    // to arrays of presentations. When multiple is omitted or false, the array
    // contains exactly one presentation, e.g.:
    // { "vp_token": { "example_credential_id": ["eyJhb...YMetA"] }, ... }
    if (
      dcqlQuery &&
      Array.isArray(dcqlQuery.credentials) &&
      dcqlQuery.credentials.length > 0
    ) {
      // DCQL query is present - build vp_token as an object mapping credential query IDs to arrays of presentations
      const vpTokenObject = {};
      const responseCredentialQueries = matchedDcqlQuery
        ? [matchedDcqlQuery]
        : dcqlQuery.credentials;
      for (const credQuery of responseCredentialQueries) {
        if (credQuery && credQuery.id && typeof credQuery.id === "string") {
          // Use the credential query ID as the key; value is always an array of presentation string(s)
          if (credQuery.multiple === true) {
            vpTokenObject[credQuery.id] = [vpToken];
          } else {
            vpTokenObject[credQuery.id] = [vpToken]; // single presentation as one-element array
          }
        }
      }
      // If we found at least one credential query ID, use the object format
      if (Object.keys(vpTokenObject).length > 0) {
        vpTokenValue = vpTokenObject;
        console.log("[present] Built vp_token as DCQL object", {
          credentialIds: Object.keys(vpTokenObject),
        });
        try {
          slog("[present] vp_token DCQL format", {
            credentialIds: Object.keys(vpTokenObject),
          });
        } catch {}
      } else {
        // Fallback: no valid credential query IDs found, use string format
        vpTokenValue = vpToken;
        console.log(
          "[present] No valid credential query IDs in DCQL, using string format",
        );
        try {
          slog("[present] vp_token fallback to string");
        } catch {}
      }
    } else {
      // No DCQL query - use string format (legacy/compatibility)
      vpTokenValue = vpToken;
      console.log("[present] No DCQL query, using string format for vp_token");
      try {
        slog("[present] vp_token string format");
      } catch {}
    }

    } // end legacy compatibility presentation path

    if (minimum && (!presentationContext || presentationContext.unrequested !== 0)) {
      throw new Error("minimum presentation requires requested disclosures");
    }
    const withPresentationContext = (result) => presentationContext ? { ...result, presentationContext } : result;

    // Send the credential token (SD-JWT, mdoc DeviceResponse, or JWT VC)
    // Per OpenID4VP spec:
    // - direct_post: application/x-www-form-urlencoded with vp_token (+ optional presentation_submission)
    // - direct_post.jwt: application/x-www-form-urlencoded with 'response' containing a JWE/JWT
    let body;
    let bodyContent;
    let contentType;

    if (presentation_submission) {
      // Use presentation_submission format
      body = {
        vp_token: vpTokenValue,
        presentation_submission, // Send as JSON string (as expected by verifier)
        ...(state ? { state } : {}),
      };
      console.log("[present] Using presentation_submission format");
      try {
        slog("[present] using submission format");
      } catch {}
    } else {
      // Direct format
      body = {
        vp_token: vpTokenValue,
        ...(state ? { state } : {}),
      };
      console.log("[present] Using direct format");
      try {
        slog("[present] using direct format");
      } catch {}
    }

    if ((responseMode || "direct_post") === "direct_post.jwt") {
      // OpenID4VP 1.0 Section 8.3 uses an unsigned encrypted JWT whose
      // plaintext is the Authorization Response JSON object.
      try {
        const clientMetadata = resolvedClientMetadata;
        const jwks =
          clientMetadata.jwks ||
          (clientMetadata.jwks_uri
            ? await (await fetch(clientMetadata.jwks_uri)).json()
            : null);
        const encKey = jwks?.keys?.find(
          (k) =>
            k?.use === "enc" && k?.kty === "EC" && k?.crv === "P-256" &&
            typeof k?.kid === "string" && k.kid.length > 0 &&
            ["ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW"].includes(k?.alg),
        );
        if (!encKey) {
          throw new Error("Verifier did not provide an ECDH-ES P-256 encryption JWK with alg and kid");
        }

        // JWE plaintext contains top-level Authorization Response parameters.
        let presentationSubmissionObj = undefined;
        if (presentation_submission) {
          try {
            presentationSubmissionObj = JSON.parse(presentation_submission);
          } catch {}
        }
        const jwtPayload = {
          vp_token: vpTokenValue, // Use the DCQL-formatted vp_token value (object or string)
          ...(presentationSubmissionObj
            ? { presentation_submission: presentationSubmissionObj }
            : {}),
          ...(state ? { state } : {}),
          ...(nonce ? { nonce } : {}),
        };

        const { importJWK, EncryptJWT } = await import("jose");
        const advertisedEncs = clientMetadata.encrypted_response_enc_values_supported;
        const enc = Array.isArray(advertisedEncs) && advertisedEncs.length > 0
          ? (advertisedEncs.includes("A256GCM") ? "A256GCM" : advertisedEncs[0])
          : "A128GCM";
        const publicKey = await importJWK(encKey, encKey.alg);
        const responseJwtOrJwe = await new EncryptJWT(jwtPayload)
          .setProtectedHeader({ alg: encKey.alg, enc, kid: encKey.kid })
          .encrypt(publicKey);

        const formParams = new URLSearchParams();
        formParams.append("response", responseJwtOrJwe);
        if (state) formParams.append("state", state);
        bodyContent = formParams.toString();
        contentType = "application/x-www-form-urlencoded";
      } catch (e) {
        const errorParams = new URLSearchParams();
        errorParams.append("error", "invalid_request");
        errorParams.append(
          "error_description",
          `Unable to generate encrypted direct_post.jwt response: ${e.message}`,
        );
        if (state) errorParams.append("state", state);
        bodyContent = errorParams.toString();
        contentType = "application/x-www-form-urlencoded";
      }
    }

    if (!bodyContent) {
      // Default: direct_post
      const formParams = new URLSearchParams();
      // When vp_token is an object (DCQL format), serialize it as JSON string
      if (typeof vpTokenValue === "object" && vpTokenValue !== null) {
        formParams.append("vp_token", JSON.stringify(vpTokenValue));
      } else {
        formParams.append("vp_token", vpTokenValue);
      }
      if (presentation_submission) {
        formParams.append("presentation_submission", presentation_submission);
      }
      if (state) {
        formParams.append("state", state);
      }
      bodyContent = formParams.toString();
      contentType = "application/x-www-form-urlencoded";
    }

    const presRequestId = `pres_req_${Date.now()}_${Math.random().toString(36).slice(2, 9)}`;
    console.log(
      "[present] Posting to response_uri:",
      responseUri,
      "body.keys=",
      Object.keys(body),
    );

    try {
      slog("[PRESENTATION] [REQUEST] Sending to verifier", {
        requestId: presRequestId,
        method: "POST",
        url: responseUri,
        contentType,
        headers: { "content-type": contentType },
        body,
      });
    } catch {}

    const res = await fetch(responseUri, {
      method: "POST",
      headers: { "content-type": contentType },
      body: bodyContent,
    });
    const resText = await res.text().catch(() => "");
    let responseBody = null;
    try {
      responseBody = resText ? JSON.parse(resText) : null;
    } catch {}

    console.log(
      "[present] Verifier response status:",
      res.status,
      "body.len=",
      resText?.length,
    );
    try {
      slog("[PRESENTATION] [RESPONSE] Verifier response", {
        requestId: presRequestId,
        url: responseUri,
        status: res.status,
        statusText: res.statusText,
        headers: Object.fromEntries(res.headers.entries()),
        body: responseBody || resText,
      });
    } catch {}
    console.log(
      "[present] Sent vp_token:",
      typeof vpTokenValue === "object"
        ? JSON.stringify(vpTokenValue, null, 2)
        : vpTokenValue.substring(0, 100) + "...",
    );
    console.log(
      "[present] Sent presentation_submission:",
      presentation_submission,
    );
    console.log(
      "[present] presentation_submission type:",
      typeof presentation_submission,
    );
    console.log("[present] Full request body:", JSON.stringify(body, null, 2));
    if (proofFault) return { observation: { ...verifierProofObservation(proofFault, res.status, responseBody), session: logSessionId } };
    if (!res.ok) {
      // Compatibility fallback for some verifiers expecting JWE payload object instead of JWT inside direct_post.jwt

      if ((responseMode || "direct_post") === "direct_post.jwt" && !cs02Options.strict) {
        try {
          console.log(
            "[present] direct_post.jwt failed (" +
              res.status +
              ") – retrying with payload-object JWE fallback",
          );
          const clientMetadata = resolvedClientMetadata;
          const jwks =
            clientMetadata.jwks ||
            (clientMetadata.jwks_uri
              ? await (await fetch(clientMetadata.jwks_uri)).json()
              : null);
          const encKey = jwks?.keys?.find(
            (k) =>
              (k.use === "enc" || !k.use) &&
              (k.kty === "EC" || k.kty === "OKP" || k.kty === "RSA"),
          );
          if (encKey) {
            const { importJWK, EncryptJWT } = await import("jose");
            const alg = encKey.alg || "ECDH-ES+A256KW";
            const supportedEnc = Array.isArray(
              clientMetadata.encrypted_response_enc_values_supported,
            )
              ? clientMetadata.encrypted_response_enc_values_supported
              : [];
            const preferredEnc = supportedEnc.find((e) =>
              [
                "A256GCM",
                "A192GCM",
                "A128GCM",
                "A256CBC-HS512",
                "A192CBC-HS384",
                "A128CBC-HS256",
              ].includes(e),
            );
            const enc = preferredEnc || "A256GCM";
            const publicKey = await importJWK(
              encKey,
              alg.startsWith("ECDH-ES") ? "ECDH-ES" : undefined,
            );
            const fallbackPayload = {
              vp_token: vpTokenValue,
              ...(presentation_submission
                ? {
                    presentation_submission: JSON.parse(
                      presentation_submission,
                    ),
                  }
                : {}),
              ...(state ? { state } : {}),
            };
            // Build a JWE with JSON payload (so jwtDecrypt returns { payload })
            const jwe = await new EncryptJWT(fallbackPayload)
              .setProtectedHeader({ alg, enc, kid: encKey.kid })
              .encrypt(publicKey);
            const formParams2 = new URLSearchParams();
            formParams2.append("response", jwe);
            try {
              slog("[present] sending fallback to verifier", {
                responseUri,
                hasResponse: true,
                responseLength: jwe?.length,
              });
            } catch {}
            const res2 = await fetch(responseUri, {
              method: "POST",
              headers: { "content-type": "application/x-www-form-urlencoded" },
              body: formParams2.toString(),
            });
            const res2Text = await res2.text().catch(() => "");
            console.log(
              "[present] Fallback verifier response status:",
              res2.status,
              "body.len=",
              res2Text?.length,
            );
            if (!res2.ok) {
              let parsed2 = null;
              try {
                parsed2 = JSON.parse(res2Text);
              } catch {}
              throw new Error(
                `Verifier response error ${res2.status}${parsed2 ? ": " + JSON.stringify(parsed2) : res2Text ? ": " + res2Text : ""}`,
              );
            }
            try {
              return withPresentationContext(JSON.parse(res2Text));
            } catch {
              return withPresentationContext({ status: "ok" });
            }
          }
        } catch (e) {
          console.log(
            "[present] Fallback attempt failed:",
            e?.message || String(e),
          );
        }
      }

      let parsed = null;
      try {
        parsed = JSON.parse(resText);
      } catch {}
      try {
        slog("[PRESENTATION] [ERROR] Verifier response error", {
          status: res.status,
          error: parsed || resText,
        });
      } catch {}
      throw new Error(
        `Verifier response error ${res.status}${parsed ? ": " + JSON.stringify(parsed) : resText ? ": " + resText : ""}`,
      );
    }
    const result = (() => {
      try {
        return JSON.parse(resText);
      } catch {
        return { status: "ok" };
      }
    })();
    try {
      slog("[PRESENTATION] [COMPLETE] Presentation flow", {
        success: true,
        verifierResponse: result,
      });
    } catch {}
    if (typeof result?.redirect_uri === "string" && result.redirect_uri.length > 0) {
      try {
        await fetch(result.redirect_uri);
      } catch {}
    }
    return withPresentationContext(result);
  } catch (e) {
    if (cs02Options.strict && presentationResponseUri) {
      await submitCs02PresentationErrorResponse(presentationResponseUri, {
        error: e instanceof Cs02ValidationError ? e.errorCode : "server_error",
        errorDescription: e instanceof Cs02ValidationError ? e.message : e?.message || String(e),
        state: presentationState,
      });
    }
    try {
      const errorPayload =
        e instanceof Cs02ValidationError
          ? { status: 400, error: e.errorCode, error_description: e.message }
          : { status: 500, error: e.message };
      slog("[PRESENTATION] [ERROR] ", errorPayload);
    } catch(e2) {console.log("[present] Error:", e2);}
    throw e;
  }
}

export async function resolveDeepLinkFromEndpoint(verifierBase, path) {
  const url = new URL(
    (verifierBase || "http://localhost:3000").replace(/\/$/, "") + path,
  );
  console.log("[present] Resolving deepLink from:", url.toString());
  const res = await fetch(url.toString());
  if (!res.ok) throw new Error(`Fetch VP request error ${res.status}`);
  const body = await res.json();
  // Expect { deepLink } shape
  if (body.deepLink) return body.deepLink;
  // Some endpoints return { request: jwt } or raw JWT; build openid4vp link ourselves if needed
  if (body.request) {
    // No request_uri; not supported here
    throw new Error(
      "Received inline request JWT; provide openid4vp deep link instead",
    );
  }
  throw new Error("Unexpected response from verifier when fetching VP request");
}
