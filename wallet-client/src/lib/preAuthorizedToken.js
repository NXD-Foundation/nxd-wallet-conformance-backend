import { requestWithDpopNonce } from "./dpopNonce.js";

export function buildPreAuthorizedTokenPayload({
  walletClientId,
  preAuthorizedCode,
  txCode,
  credentialSelection,
  legacyBodyClientAssertionJwt,
}) {
  return {
    grant_type: "urn:ietf:params:oauth:grant-type:pre-authorized_code",
    "pre-authorized_code": preAuthorizedCode,
    client_id: walletClientId,
    ...(txCode ? { tx_code: txCode } : {}),
    ...(credentialSelection.includeAuthorizationDetails
      ? { authorization_details: JSON.stringify(credentialSelection.authorizationDetails) }
      : {}),
    ...(legacyBodyClientAssertionJwt
      ? {
          client_assertion: legacyBodyClientAssertionJwt,
          client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        }
      : {}),
  };
}

export function isTokenFault(value) {
  return value === "wrong-tx-code" || value === "missing-tx-code" || value === "missing-wia";
}

export function tokenProbe(payload, fault, enabled) {
  if (!enabled || !isTokenFault(fault) || typeof payload.tx_code !== "string" || !payload.tx_code) {
    throw new Error("invalid token test setup");
  }
  if (fault === "missing-wia") return { ...payload };
  const { tx_code: pin, ...rest } = payload;
  if (fault === "missing-tx-code") return rest;
  const first = /[0-9]/.test(pin[0]) ? String((Number(pin[0]) + 1) % 10) : pin[0] === "A" ? "B" : "A";
  return { ...rest, tx_code: first + pin.slice(1) };
}

// Never store the returned token or the raw error body in probe evidence.
export function tokenObservation(status, text, fault) {
  let body;
  try { body = JSON.parse(text); } catch { return { outcome: "error", status }; }
  if (body?.access_token) return { outcome: "accepted", status };
  if (fault === "missing-wia") {
    return [400, 401].includes(status) && body?.error === "invalid_client"
      ? { outcome: "rejected", status, error: body.error } : { outcome: "error", status };
  }
  if (status === 400 && typeof body?.error === "string") {
    return { outcome: "rejected", status, error: body.error };
  }
  return { outcome: "error", status };
}

export async function sendMissingWiaProbe({ enabled, url, payload, binding, postForm, request = requestWithDpopNonce }) {
  if (!enabled || !url || !payload || !binding?.privateJwk || !binding?.publicJwk || typeof postForm !== "function") {
    throw new Error("invalid token test setup");
  }
  return request({ url, namespace: "as", state: binding.nonceState,
    privateJwk: binding.privateJwk, publicJwk: binding.publicJwk,
    send: proof => postForm(url, payload, proof, {}) });
}
