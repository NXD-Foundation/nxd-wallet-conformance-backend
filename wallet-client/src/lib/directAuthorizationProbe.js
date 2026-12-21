import { isTokenFault } from "./preAuthorizedToken.js";
import { isVerifierProofFault } from "./verifierFaults.js";

export function isDirectAuthorizationFault(value) {
  return value === "bypass-par";
}

// The probe sends the authorization parameters on the front channel and omits request_uri.
export function directAuthorizationRequestUrl(endpoint, params) {
  if (!endpoint || !params || Object.hasOwn(params, "request_uri")) throw new Error("invalid authorization test setup");
  const url = new URL(endpoint);
  for (const [key, value] of Object.entries(params)) {
    if (value != null && value !== "") url.searchParams.set(key, String(value));
  }
  if (url.searchParams.has("request_uri") || !url.searchParams.get("response_type") || !url.searchParams.get("code_challenge")) {
    throw new Error("invalid authorization test setup");
  }
  return url.toString();
}

// A redirect or authorization code means the issuer accepted the direct request.
export function authorizationObservation(status, text) {
  let body = null;
  try { body = JSON.parse(text); } catch { body = null; }
  if ((status >= 300 && status < 400) || body?.code || body?.redirect_uri) return { outcome: "accepted", status };
  if (status === 400 && body?.error === "invalid_request") return { outcome: "rejected", status, error: "invalid_request" };
  return { outcome: "error", status };
}

export function sessionFaultAllowed(fault, { enabled, presentation, pin } = {}) {
  if (fault === undefined) return true;
  if (enabled !== true) return false;
  if (presentation) return isVerifierProofFault(fault);
  if (isTokenFault(fault)) return Boolean(pin);
  return isDirectAuthorizationFault(fault) && !pin;
}
