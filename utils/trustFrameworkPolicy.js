import { verifyRulebookJwksCredential } from '../trust/rulebookJwks.js';
import { defaultRulebookResolver } from '../trust/rulebookResolver.js';
import { decodeJwt, decodeProtectedHeader } from "jose";
import { certificateFingerprint, certificateFromX5c, certificatesFromX5c } from "../trust/crypto.js";
import { createTrustResolver } from "../trust/resolver.js";
import { loadTrustProfile } from "../trust/profile.js";
import { loadTrustSnapshot } from "../trust/loader.js";
import { X509Certificate } from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createWalletContext, sessionTrustPolicy } from "./sessionContext.js";
import { createAuthenticatedSnapshotCache } from "../trust/snapshotCache.js";

const WEBUILD_PROFILE = "webuild-wp4-pilot";
const DEFAULT_TRUST_PROFILE_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../data/trust/webuild-wp4-pilot.json");
let testResolver = null;
let runtimeResolverPromise = null;
const trustSnapshotCache = createAuthenticatedSnapshotCache();

export function normalizeTrustFrameworkFlag(value) {
  return value === true || value === "true";
}

export function trustFrameworkSessionProps(input = {}) {
  const enabled = normalizeTrustFrameworkFlag(input.trustFramework ?? input.trust_framework);
  const selectedMode = input.trustValidationMode ?? input.trust_validation_mode ?? "pilot";
  if (!new Set(["pilot", "cs18-draft"]).has(selectedMode)) {
    const error = new Error("trustValidationMode must be pilot or cs18-draft");
    error.status = 400;
    error.errorCode = "invalid_request";
    throw error;
  }
  if (!enabled) {
    if (selectedMode !== "pilot") {
      const error = new Error("trustValidationMode requires trustFramework=true");
      error.status = 400;
      error.errorCode = "invalid_request";
      throw error;
    }
    return {};
  }
  return { trustPolicy: { mode: "webuild", profile: WEBUILD_PROFILE, validationMode: selectedMode } };
}

export function walletTrustDirective(value, { replace = false, trustValidationMode = "pilot" } = {}) {
  if (!["pilot", "cs18-draft"].includes(trustValidationMode)) {
    const error = new Error("trustValidationMode must be pilot or cs18-draft");
    error.errorCode = "invalid_request";
    throw error;
  }
  if (trustValidationMode === "cs18-draft" && value !== true && value !== "true") {
    const error = new Error("trustValidationMode requires trustFramework=true");
    error.errorCode = "invalid_request";
    throw error;
  }
  if (value === true || value === "true") {
    const policy = trustFrameworkSessionProps({ trustFramework: true, trustValidationMode }).trustPolicy;
    return { action: "enable", trustPolicy: policy, trustEnabled: true };
  }
  if (replace || value === false || value === "false") {
    return { action: "disable", trustPolicy: null, trustEnabled: false };
  }
  return { action: "leave" };
}

export function applyWalletTrustDirective(existing, directive, { sessionId, flow, status } = {}) {
  if (!directive || directive.action === "leave") return existing ?? null;
  const base = { ...(existing || {}) };
  const legacy = {
    ...base,
    sessionId: sessionId ?? base.sessionId,
    status: status ?? base.status ?? "pending",
  };
  if (directive.trustPolicy) legacy.trustPolicy = directive.trustPolicy;
  else delete legacy.trustPolicy;
  return createWalletContext({
    sessionContext: base.sessionContext,
    id: legacy.sessionId ?? null,
    flow: flow ?? base.sessionContext?.flow ?? null,
    status: legacy.status,
    trustPolicy: directive.trustPolicy,
    trustEnabled: directive.trustEnabled,
  }).withWalletSession(legacy).toSession(legacy);
}

export function revocationSessionProps(input = {}) {
  const value = input.revocation ?? input.revocable ?? input.revocation_enabled;
  if (value === undefined || value === null || value === "") return {};
  if (value === true || value === "true" || value === "1") return { revocationEnabled: true };
  if (value === false || value === "false" || value === "0") return { revocationEnabled: false };
  throw new Error("revocation must be a boolean");
}

export function issueRevokedSessionProps(input = {}) {
  const value = input.issueRevoked ?? input.issue_revoked;
  if (value === undefined || value === null || value === "") return {};
  if (value === true || value === "true" || value === "1") return { issueRevoked: true };
  if (value === false || value === "false" || value === "0") return { issueRevoked: false };
  throw new Error("issueRevoked must be a boolean");
}

export function issuanceSessionProps(input = {}) {
  return { ...trustFrameworkSessionProps(input), ...revocationSessionProps(input), ...issueRevokedSessionProps(input), walletAttestationProfile: resolveWalletAttestationProfile(input.walletAttestationProfile ?? input.wallet_attestation_profile) };
}

export function resolveWalletAttestationProfile(value) {
  if (value === undefined || value === null) return "auto";
  const normalized = String(value).trim().toLowerCase();
  if (["auto", "cs04", "cs05"].includes(normalized)) return normalized;
  const error = new Error("walletAttestationProfile must be auto, cs04, or cs05");
  error.status = 400;
  error.errorCode = "invalid_request";
  throw error;
}

export function isTrustFrameworkSession(session) {
  const trustPolicy = sessionTrustPolicy(session);
  return trustPolicy?.mode === "webuild" && typeof trustPolicy?.profile === "string";
}

export function trustDecisionAccepted(decision) {
  return decision?.trusted === true || decision?.accepted === true;
}

export function resolveVerifierCredentialContext({ format, vct = null, doctype = null } = {}) {
  const resolved = defaultRulebookResolver.local({ vct, doctype, format });
  const names = { "ITB-QES-approval": "qes-approval", PID: "pid", QEAA: "qeaa", "PuB-EAA": "pub-eaa", "non-qualified-EAA": "eaa" };
  return { role: resolved?.role || null, credentialType: resolved ? names[resolved.legalCategory] : format === "mso_mdoc" ? "mdoc" : "unknown" };
}

export function setTrustResolverForTests(resolver) {
  testResolver = resolver;
}

export function clearTrustResolverForTests() {
  testResolver = null;
  runtimeResolverPromise = null;
}

async function runtimeTrustResolver() {
  if (testResolver) return testResolver;
  runtimeResolverPromise ||= (async () => {
    const profile = await loadTrustProfile(process.env.TRUST_PROFILE_PATH || DEFAULT_TRUST_PROFILE_PATH);
    if (process.env.TRUST_LOTL_SIGNER_FINGERPRINTS) {
      profile.bootstrap.loTLSignerFingerprints = process.env.TRUST_LOTL_SIGNER_FINGERPRINTS.split(",").map((value) => value.trim()).filter(Boolean);
    }
    if (process.env.TRUST_ALLOW_EMBEDDED_LOTL_X5C === "true") {
      profile.bootstrap.loTLSignerFingerprints = [];
      profile.network.allowEmbeddedX5cBootstrapForTests = true;
      console.warn("[TRUST] UNSAFE test-only LoTL bootstrap enabled: trusting embedded x5c");
    }
    return createTrustResolver({
      profile,
      snapshotProvider: ({ profile: selectedProfile, request }) => {
        const mode = request.policy?.validationMode || request.validationMode || "pilot";
        const cacheKey = JSON.stringify({
          profileId: selectedProfile.id,
          lotl: selectedProfile.lotl,
          pins: selectedProfile.bootstrap?.loTLSignerFingerprints || [],
          mode,
          role: request.role,
        });
        return trustSnapshotCache.get(cacheKey, () => loadTrustSnapshot({ profile: selectedProfile, listTypes: [request.role] }));
      },
    });
  })();
  return runtimeResolverPromise;
}

export async function checkWalletProviderTrust({ session, attestationJwt = null, payload = null, header = null, operation = "verify-wia" }) {
  if (!isTrustFrameworkSession(session)) return null;
  const trustPolicy = sessionTrustPolicy(session);
  try {
    const resolvedPayload = payload || (attestationJwt ? decodeJwt(attestationJwt) : null);
    const resolvedHeader = header || (attestationJwt ? decodeProtectedHeader(attestationJwt) : null);
    if (!resolvedPayload || !resolvedHeader?.x5c?.length) {
      return {
        trusted: false,
        state: "not_trusted",
        reasonCode: "ANCHOR_MISMATCH",
        evidence: { role: "wallet-provider", operation, issuer: resolvedPayload?.iss || null, trustPolicy },
      };
    }
    const certPem = certificateFromX5c(resolvedHeader.x5c);
    const resolver = await runtimeTrustResolver();
    return resolver.resolve({
      framework: trustPolicy.profile,
      role: "wallet-provider",
      operation,
      presentedIdentity: {
        certificateFingerprint: certificateFingerprint(certPem),
        certificateChain: certificatesFromX5c(resolvedHeader.x5c),
      },
      credentialContext: { attestationType: operation, ...(operation === "verify-wia" ? { walletName: resolvedPayload.wallet_name ?? null } : {}) },
      policy: { requireRevocation: false, validationMode: trustPolicy.validationMode || "pilot" },
    });
  } catch (error) {
    return {
      trusted: false,
      state: "indeterminate",
      reasonCode: "TRUST_EVALUATION_INDETERMINATE",
      evidence: { role: "wallet-provider", operation, trustPolicy, error: error.message },
    };
  }
}

export async function checkVerifierCredentialTrust({
  session,
  payload,
  header = null,
  certificatePem = null,
  certificateChain = null,
  format = "dc+sd-jwt",
  vct = null,
  doctype = null,
  role = null,
  scopeEvidence = null,
  operation = "verify-credential",
  credentialSignatureVerified = false,
  credentialJwt = null,
  rpUrl = process.env.RP_URL,
  trustEvidenceBound = true,
  rulebookResolver = defaultRulebookResolver,
} = {}) {
  if (!isTrustFrameworkSession(session)) return null;
  const trustPolicy = sessionTrustPolicy(session);
  let context = { role, credentialType: vct || doctype || "unknown" };
  let rulebookEvidence = {};
  try {
    const rulebook = await rulebookResolver.resolve({ vct, doctype, format, payload: payload || {} });
    if (rulebook) {
      context = { role: rulebook.role, credentialType: vct || doctype };
      rulebookEvidence = { rulebookPolicy: rulebook.policy, legalCategory: rulebook.legalCategory,
        vctChain: rulebook.chain, trustMechanism: rulebook.mechanism,
        credentialSignatureVerified: credentialSignatureVerified === true };
      if (rulebook.legalCategory === "non-qualified-EAA") {
        if (operation === "verify-credential" && rulebook.mechanism === "vct-jwks") {
          const decision = await verifyRulebookJwksCredential({ credentialJwt, format, rulebookResolver, expectedVct: vct, expectedIssuer: payload?.iss, rpUrl });
          return { ...decision, evidence: { ...rulebookEvidence, ...decision.evidence, operation, role: rulebook.role, trustPolicy } };
        }
        const mayStore = operation === "wallet-store-credential" && rulebook.walletStoreUnchecked;
        const verified = credentialSignatureVerified === true;
        return {
          accepted: mayStore && verified, trusted: false,
          state: mayStore && verified ? "not_checked" : "not_trusted",
          reasonCode: !verified && mayStore ? "CREDENTIAL_SIGNATURE_UNVERIFIED"
            : mayStore ? "NON_QUALIFIED_EAA_ROOT_NOT_CHECKED" : "RULEBOOK_TRUST_ANCHOR_UNAVAILABLE",
          evidence: { ...rulebookEvidence, operation, format, vct, doctype, role: rulebook.role,
            issuerAuthorization: "not_checked", trustPolicy },
        };
      }
    }
    if (!context.role) return {
      trusted: false, state: "not_trusted", reasonCode: "UNSUPPORTED_ROLE",
      evidence: { operation, format, vct, doctype, trustPolicy, issuerAuthorization: "not_checked",
        error: "No local rulebook policy exists for this credential context" },
    };
    if (operation === "wallet-store-credential" && !trustEvidenceBound) return {
      trusted: false, state: "not_trusted", reasonCode: "CREDENTIAL_SIGNATURE_UNVERIFIED",
      evidence: { ...rulebookEvidence, operation, trustEvidenceBound: false, issuerAuthorization: "not_checked" },
    };
    const certificate = certificatePem || (header?.x5c?.length ? certificateFromX5c(header.x5c) : null);
    const resolvedCertificateChain = certificateChain || (header?.x5c?.length ? certificatesFromX5c(header.x5c) : certificate ? [certificate] : []);
    let certificateSubject = null;
    if (certificate) {
      try {
        certificateSubject = new X509Certificate(certificate).subject
          .split("\n")
          .map((part) => part.trim())
          .find((part) => part.startsWith("CN="))
          ?.slice(3) || null;
      } catch {}
    }
    const issuer = payload?.iss || certificateSubject;
    if (!issuer || !certificate) {
      return {
        trusted: false,
        state: "not_trusted",
        reasonCode: "ANCHOR_MISMATCH",
        evidence: {
          ...rulebookEvidence,
          issuerAuthorization: "not_checked",
          role: context.role,
          operation,
          format,
          vct,
          doctype,
          issuer: issuer || null,
          hasX5c: !!certificate,
          trustPolicy,
        },
      };
    }
    const resolver = await runtimeTrustResolver();
    const decision = await resolver.resolve({
      framework: trustPolicy.profile,
      role: context.role,
      operation,
      presentedIdentity: {
        issuer,
        entityId: issuer,
        certificateFingerprint: certificateFingerprint(certificate),
        certificateChain: resolvedCertificateChain,
      },
      credentialContext: {
        format,
        vct,
        doctype,
        scopeEvidence,
      },
      policy: { requireRevocation: false, validationMode: trustPolicy.validationMode || "pilot" },
    });
    return { ...decision, evidence: { ...decision.evidence, ...rulebookEvidence,
      issuerAuthorization: trustDecisionAccepted(decision) ? "checked" : "failed" } };
  } catch (error) {
    return {
      trusted: false,
      accepted: false,
      state: error.code?.startsWith("RULEBOOK_") && !error.code.endsWith("UNAVAILABLE") ? "not_trusted" : "indeterminate",
      reasonCode: error.code?.startsWith("VCT_") || error.code?.startsWith("RULEBOOK_") ? error.code : "TRUST_EVALUATION_INDETERMINATE",
      evidence: {
        ...rulebookEvidence,
        issuerAuthorization: "not_checked",
        role: context.role,
        operation,
        format,
        vct,
        doctype,
        trustPolicy,
        error: error.message,
      },
    };
  }
}

export async function checkAccessCertificateTrust({
  session,
  certificatePem,
  certificateChain = null,
  entityId = null,
  role = "wrpac-provider",
  operation = "verify-access-certificate",
} = {}) {
  if (!isTrustFrameworkSession(session)) return null;
  const trustPolicy = sessionTrustPolicy(session);
  if (!certificatePem) {
    return {
      trusted: false,
      state: "not_trusted",
      reasonCode: "ANCHOR_MISMATCH",
      evidence: { role, operation, entityId, trustPolicy, error: "Access certificate is missing" },
    };
  }
  const presentedChain = certificateChain?.length ? certificateChain : [certificatePem];
  try {
    const resolver = await runtimeTrustResolver();
    const decision = await resolver.resolve({
      framework: trustPolicy.profile,
      role,
      operation,
      presentedIdentity: {
        entityId,
        certificateFingerprint: certificateFingerprint(certificatePem),
        certificateChain: presentedChain,
      },
      credentialContext: { certificateType: role },
      policy: { requireRevocation: false, validationMode: trustPolicy.validationMode || "pilot" },
    });
    return decision;
  } catch (error) {
    return {
      trusted: false,
      state: "indeterminate",
      reasonCode: "TRUST_EVALUATION_INDETERMINATE",
      evidence: { role, operation, entityId, trustPolicy, error: error.message },
    };
  }
}

export async function loadConfiguredAccessCertificate(role = "wrprc-provider", env = process.env) {
  const path = role === "wrprc-provider" ? env.TRUST_WRPRC_CERT_PATH : env.TRUST_WRPAC_CERT_PATH;
  if (!path) return null;
  return fs.readFile(path, "utf8");
}

export async function recordVerifierTrustDecision({ session, decision, store, sessionKey, sessionId, slog }) {
  if (!session || !decision) return;
  session.trustDecision = {
    trusted: decision.trusted,
    ...(decision.accepted !== undefined ? { accepted: decision.accepted } : {}),
    state: decision.state,
    reasonCode: decision.reasonCode,
    evidence: decision.evidence,
    evaluatedAt: new Date().toISOString(),
  };
  await store(sessionKey, session);
  try { slog?.("[TRUST] Verifier credential trust decision", session.trustDecision); } catch {}
  void sessionId;
}

export async function recordTrustDecision({ session, decision, store, sessionKey, sessionId, slog }) {
  if (!session || !decision) return;
  session.trustDecision = {
    trusted: decision.trusted,
    ...(decision.accepted !== undefined ? { accepted: decision.accepted } : {}),
    state: decision.state,
    reasonCode: decision.reasonCode,
    evidence: decision.evidence,
    evaluatedAt: new Date().toISOString(),
  };
  await store(sessionKey, session);
  try { slog?.("[TRUST] Wallet Provider trust decision", session.trustDecision); } catch {}
  void sessionId;
}

export async function recordTrustFailure({ session, store, sessionKey, sessionId, slog, operation, error }) {
  await recordTrustDecision({
    session,
    store,
    sessionKey,
    sessionId,
    slog,
    decision: {
      trusted: false,
      state: "indeterminate",
      reasonCode: "TRUST_EVALUATION_INDETERMINATE",
      evidence: {
        role: "wallet-provider",
        operation,
        error,
        trustPolicy: session?.trustPolicy,
      },
    },
  });
}
