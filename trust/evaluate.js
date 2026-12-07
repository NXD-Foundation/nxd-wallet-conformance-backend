import { X509Certificate } from "node:crypto";
import { certificateFingerprint, validateCertificatePath } from "./crypto.js";
import { listTypeProfile } from "./profile.js";
import { TRUST_REASON_CODES } from "./errors.js";

const STRICT_ISSUANCE_SERVICE_TYPES = Object.freeze({
  "pid-provider": "http://uri.etsi.org/19602/SvcType/PID/Issuance",
  "wallet-provider": "http://uri.etsi.org/19602/SvcType/WalletSolution/Issuance",
  "wrpac-provider": "http://uri.etsi.org/19602/SvcType/WRPAC/Issuance",
  "wrprc-provider": "http://uri.etsi.org/19602/SvcType/WRPRC/Issuance",
  "pub-eaa-provider": "http://uri.etsi.org/19602/SvcType/PubEAA/Issuance",
  "qeaa-provider": "http://uri.etsi.org/TrstSvc/Svctype/EAA/Q",
});

function certificateEvidence(pem) {
  try {
    const certificate = new X509Certificate(pem);
    return { fingerprint: certificateFingerprint(pem), subject: certificate.subject,
      issuer: certificate.issuer, serialNumber: certificate.serialNumber,
      validFrom: certificate.validFrom, validTo: certificate.validTo, ca: certificate.ca };
  } catch (error) {
    return { error: error.message };
  }
}

function candidateEvidence(list, presentedIdentity, evaluationTime, validationMode) {
  return list.entities.map((entity) => ({
    entityId: entity.id, name: entity.name,
    services: (entity.services || []).map((service) => {
      let path;
      try {
        if (presentedIdentity.certificateChain?.length && service.certificatePems?.length) {
          validateCertificatePath({ certificateChain: presentedIdentity.certificateChain,
            anchorCertificates: service.certificatePems, evaluationTime, validationMode });
          path = { valid: true };
        } else path = { valid: false, error: "Presented chain or listed anchor certificates missing" };
      } catch (error) {
        path = { valid: false, reasonCode: error.reasonCode, error: error.message };
      }
      return { type: service.type, name: service.name, status: service.status,
        fingerprints: service.certificates, certificates: (service.certificatePems || []).map(certificateEvidence), path };
    }),
  }));
}

function chainsToService(service, presentedIdentity, evaluationTime, validationMode) {
  if (!presentedIdentity.certificateChain?.length || !service.certificatePems?.length) return false;
  try {
    validateCertificatePath({ certificateChain: presentedIdentity.certificateChain,
      anchorCertificates: service.certificatePems, evaluationTime, validationMode });
    return true;
  } catch {
    return false;
  }
}

function identityMatches(entity, presentedIdentity, fingerprint, evaluationTime, validationMode) {
  if (!presentedIdentity) return true;
  const values = [presentedIdentity.entityId, presentedIdentity.issuer, presentedIdentity.name].filter(Boolean);
  if (values.includes(entity.id) || values.includes(entity.name)) return true;
  if (fingerprint) {
    const chainFingerprints = (presentedIdentity.certificateChain || []).map((certificatePem) => certificateFingerprint(certificatePem));
    return entity.services?.some((service) =>
      service.certificates?.includes(fingerprint)
      || service.certificates?.includes(presentedIdentity.certificateFingerprint)
      || service.certificates?.some((fingerprint) => chainFingerprints.includes(fingerprint))
      || chainsToService(service, presentedIdentity, evaluationTime, validationMode),
    ) || false;
  }
  return false;
}

function result(snapshot, trusted, reasonCode, extra = {}) {
  return {
    trusted,
    state: trusted ? "trusted" : reasonCode === TRUST_REASON_CODES.TRUST_EVALUATION_INDETERMINATE ? "indeterminate" : "not_trusted",
    reasonCode,
    evidence: {
      profileId: snapshot.profileId,
      lotl: { url: snapshot.lotl.source.url, format: snapshot.lotl.format, sequence: snapshot.lotl.scheme.sequence, signerFingerprint: snapshot.lotl.signer.fingerprint, bootstrapMode: snapshot.lotl.signer.bootstrapMode || "pinned" },
      ...extra,
    },
  };
}

function listCandidates(snapshot, role) {
  const configured = snapshot.lists?.[role];
  return Array.isArray(configured) ? configured : configured ? [configured] : [];
}

function listEvidence(list) {
  return {
    url: list?.source?.url || null,
    format: list?.format || null,
    sequence: list?.scheme?.sequence || null,
    issueTime: list?.scheme?.issueTime || null,
    nextUpdate: list?.scheme?.nextUpdate || null,
    signerFingerprint: list?.signer?.fingerprint || null,
  };
}

export function evaluateTrust({ snapshot, role, operation = null, presentedIdentity = {}, credentialContext = {}, evaluationTime = new Date(), acceptedStatuses = snapshot.profile.acceptedStatuses, validationMode = "pilot" }) {
  listTypeProfile(snapshot.profile, role);
  const lists = listCandidates(snapshot, role);
  const pointerFailures = snapshot.listFailures?.[role] || [];
  if (!lists.length) {
    return result(snapshot, false, pointerFailures.length ? TRUST_REASON_CODES.TRUST_EVALUATION_INDETERMINATE : TRUST_REASON_CODES.POINTER_NOT_FOUND, { role, operation, credentialContext, pointerFailures });
  }
  const [leafCertificate] = presentedIdentity.certificateChain || [];
  const fingerprint = presentedIdentity.certificatePem
    ? certificateFingerprint(presentedIdentity.certificatePem)
    : presentedIdentity.certificateFingerprint || (leafCertificate && certificateFingerprint(leafCertificate));
  const strictServiceType = validationMode === "cs18-draft" ? STRICT_ISSUANCE_SERVICE_TYPES[role] : null;
  if (validationMode === "cs18-draft" && !strictServiceType) {
    return result(snapshot, false, TRUST_REASON_CODES.UNSUPPORTED_ROLE, { role, operation, credentialContext, error: "No strict CS-18 service mapping is defined for this role" });
  }
  const diagnostics = {
    validationMode, evaluationTime: new Date(evaluationTime).toISOString(),
    presentedIdentity: { entityId: presentedIdentity.entityId, issuer: presentedIdentity.issuer,
      name: presentedIdentity.name, fingerprint,
      certificateChain: (presentedIdentity.certificateChain || []).map(certificateEvidence) },
  };
  const negatives = [];
  for (const list of lists) {
    const entity = list.entities.find((candidate) => identityMatches(candidate, presentedIdentity, fingerprint, evaluationTime, validationMode));
    if (!entity) {
      negatives.push(result(snapshot, false, TRUST_REASON_CODES.ENTITY_NOT_LISTED, { role, operation, credentialContext, list: listEvidence(list), candidates: candidateEvidence(list, presentedIdentity, evaluationTime, validationMode) }));
      continue;
    }
    const service = entity.services.find((candidate) => {
      if (Object.hasOwn(credentialContext, "walletName") &&
        (typeof credentialContext.walletName !== "string" || !credentialContext.walletName.trim() || candidate.name !== credentialContext.walletName)) return false;
      if ((strictServiceType || credentialContext.serviceType) && candidate.type !== (strictServiceType || credentialContext.serviceType)) return false;
      const chainFingerprints = (presentedIdentity.certificateChain || []).map((certificatePem) => certificateFingerprint(certificatePem));
      if (fingerprint && !candidate.certificates.some((cert) => cert === fingerprint || cert === presentedIdentity.certificateFingerprint || chainFingerprints.includes(cert))
        && !chainsToService(candidate, presentedIdentity, evaluationTime, validationMode)) return false;
      return true;
    });
    if (!service) {
      negatives.push(result(snapshot, false, fingerprint ? TRUST_REASON_CODES.ANCHOR_MISMATCH : TRUST_REASON_CODES.IDENTITY_MISMATCH, { role, entity: entity.id, operation, credentialContext, list: listEvidence(list) }));
      continue;
    }
    if (service.status && !acceptedStatuses.includes(service.status)) {
      negatives.push(result(snapshot, false, TRUST_REASON_CODES.ENTITY_STATUS_INVALID, { role, entity: entity.id, service: service.type, status: service.status, operation, credentialContext, list: listEvidence(list) }));
      continue;
    }
    let certificatePath = null;
    try {
      if (presentedIdentity.certificateChain?.length && service.certificatePems?.length) {
        certificatePath = validateCertificatePath({ certificateChain: presentedIdentity.certificateChain, anchorCertificates: service.certificatePems, evaluationTime,
          requireDigitalSignature: true,
          validationMode,
          allowMissingKeyUsageForListedLeaf: validationMode !== "cs18-draft" && role === "wrprc-provider" });
      }
    } catch (error) {
      negatives.push(result(snapshot, false, error.reasonCode || TRUST_REASON_CODES.CERTIFICATE_PATH_INVALID, { role, entity: entity.id, service: service.type, operation, credentialContext, list: listEvidence(list) }));
      continue;
    }
    const scope = credentialContext.scopeEvidence;
    if (scope?.trusted === false) {
      negatives.push(result(snapshot, false, TRUST_REASON_CODES.CREDENTIAL_SCOPE_INVALID, { role, entity: entity.id, service: service.type, operation, credentialContext, scope, list: listEvidence(list) }));
      continue;
    }
    return result(snapshot, true, "TRUSTED", { role, entity: entity.id, service: service.type, status: service.status || "implicitly-valid", operation, credentialContext, certificatePath, scope: scope || { status: "unverified" }, ...diagnostics, list: listEvidence(list), pointerFailures });
  }
  const selected = negatives.find((candidate) => candidate.reasonCode !== TRUST_REASON_CODES.ENTITY_NOT_LISTED) || negatives[0];
  return { ...selected, evidence: { ...selected.evidence, ...diagnostics, pointerFailures, listEvaluations: negatives.map(({ reasonCode, evidence }) => ({ reasonCode, ...evidence })), evaluatedLists: lists.map(listEvidence) } };
}
