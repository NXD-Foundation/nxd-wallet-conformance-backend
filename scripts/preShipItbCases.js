export const PID = "urn:eu.europa.ec.eudi:pid:1";
export const MDOC = "urn:eu.europa.ec.eudi:pid:1:mso_mdoc";

const CLIENT_ID = /^x509_hash:[A-Za-z0-9_-]{43}$/;
const COUNTERPART_STOP = /registrar_dataset|WRPRC|verifier_info/i;
const UNSUPPORTED_SCHEME = /unsupported (request scheme|deeplink scheme|invocation)/i;

/**
 * CTS v1.1 trust-framework cases in pre-ship order.
 * SD-JWT presentations run while the VCI-001 PID is stored.
 * VP-007 runs while the VCI-005 mdoc is stored.
 * Later issuance of the same credential type comes after those presentations.
 */
import { inventory, validateInventory } from "./interopInventory.js";
import { expectedGrantTypes, minimumUrl, selectedAuthorizationServer } from "../utils/minimumIssuer.js";
const preAuthorizedGrant = "urn:ietf:params:oauth:grant-type:pre-authorized_code";

function runnerCase({ id, request, control, fault, error, classification, capability, stage, actor }) {
  return { id, ...request, ...(control && { control }), ...(fault && { fault, error }),
    ...(classification && { classification }), ...(capability && { capability }),
    ...(stage && { stage }), ...(actor && { actor }) };
}

const active = inventory.cases.filter(c => c.local);
export const CASES = active.filter(c => c.suite === "CTS-1.1").map(runnerCase);
export const minimumCases = active.filter(c => c.request?.profile && !c.producerFault).map(runnerCase);
export const producerCases = active.filter(c => c.producerFault).map(c => ({ ...runnerCase(c), producerFault: c.producerFault }));
export const issuerCases = active.filter(c => c.walletProfile && !c.trust).map(c => ({
  ...CASES.find(entry => entry.id === c.control), ...runnerCase(c), walletProfile: c.walletProfile,
}));
export const tokenCases = active.filter(c => c.fault).map(c => ({
  ...CASES.find(entry => entry.id === c.control), ...runnerCase(c),
}));
export const presentationCases = active.filter(c => c.trust).map(c => {
  const baseline = CASES.find(entry => entry.id === c.control);
  return { ...baseline, ...runnerCase(c), requestFault: c.requestFault, path: c.path || baseline.path,
    ...(c.walletProfile && { walletProfile: c.walletProfile }) };
});
export const verifierCases = active.filter(c => c.vendorFault).map(c => {
  const baseline = CASES.find(entry => entry.id === c.control);
  return { ...baseline, ...runnerCase(c), fault: c.vendorFault, actor: "verifier", stage: "response", error: c.error };
});
validateInventory(inventory, [...CASES, ...minimumCases, ...producerCases, ...issuerCases, ...tokenCases, ...presentationCases, ...verifierCases]);

export function selectCases(ids, {trust, faults}) {
  const additional = trust ? [...presentationCases.filter(c => !c.requestFault || faults), ...(faults ? verifierCases : [])]
    : [...minimumCases, ...issuerCases, ...(faults ? [...producerCases, ...tokenCases] : [])];
  // Trust presentations need the PID before the later mdoc and legacy issuance cases.
  const available = [...CASES];
  available.splice(trust ? CASES.findIndex(c => c.id === "VCI-005") : CASES.length, 0, ...additional);
  if (!ids) return available;
  const needed = new Set(ids);
  for (const entry of [...available].reverse()) {
    if (needed.has(entry.id) && entry.control) needed.add(entry.control);
  }
  const selected = available.filter(c => needed.has(c.id));
  if (!selected.length || selected.length !== needed.size) {
    throw new Error("Unknown or disabled case selection: " + ids.join(", "));
  }
  return selected;
}

export function caseRequest(testCase, sessionId, { trustFramework = true } = {}) {
  const params = new URLSearchParams();
  params.set("credentialType", testCase.credentialType);
  params.set("sessionId", sessionId);
  if (testCase.profile) {
    params.set("issuer_profile", testCase.profile);
    params.set("flow", testCase.pin ? "pre_authorized_code" : "authorization_code");
    if (testCase.pin) params.set("tx_code_required", "true");
  }
  if (testCase.requestFault || testCase.producerFault) params.set("fault", testCase.requestFault || testCase.producerFault);
  if (trustFramework) params.set("trustFramework", "true");
  if (testCase.kind === "issue" || testCase.kind === "producer") params.set("signatureType", "x509");
  if (testCase.responseMode) params.set("response_mode", testCase.responseMode);
  if (testCase.invocationScheme) params.set("invocation_scheme", testCase.invocationScheme);
  return params;
}

export function checkInvocationLink({ deepLink, sessionId, issuer, scheme, method, requestPath, requestFault }) {
  let url;
  try {
    url = new URL(deepLink);
  } catch {
    return { ok: false, reason: "deepLink is not a URL" };
  }
  if (url.protocol !== `${scheme}:` || url.hostname !== "" || url.pathname !== "") {
    return { ok: false, reason: `expected ${scheme}://? and received ${deepLink}` };
  }
  const names = [...url.searchParams.keys()];
  const requestUri = url.searchParams.get("request_uri");
  const clientId = url.searchParams.get("client_id");
  const retrieval = url.searchParams.get("request_uri_method");
  const expectedUri = `${issuer.replace(/\/$/, "")}${requestPath}/${sessionId}`;
  if (requestUri !== expectedUri) {
    return { ok: false, reason: `request_uri ${requestUri || ""}` };
  }
  const dnsTest = requestFault === "client-id-x509-san-dns";
  if (dnsTest ? clientId !== "x509_san_dns:" + new URL(issuer).hostname : !CLIENT_ID.test(clientId || "")) {
    return { ok: false, reason: `client_id ${clientId || ""}` };
  }
  if (method === "post") {
    if (names.length !== 3 || retrieval !== "post") {
      return { ok: false, reason: "expected request_uri, client_id, and request_uri_method=post" };
    }
  } else if (retrieval != null && retrieval !== "get") {
    return { ok: false, reason: `request_uri_method ${retrieval}` };
  } else if (names.some((name) => !["request_uri", "client_id", "request_uri_method"].includes(name))) {
    return { ok: false, reason: `unexpected query ${names.join("&")}` };
  }
  return { ok: true };
}

export function walletSessionBody({ deepLink, sessionId, issuer, pin, trustFramework = true }) {
  const body = {
    deepLink,
    sessionId,
    trustFramework,
    issuer,
    verifier: issuer,
  };
  if (pin) body.pin = pin;
  return body;
}

export function judgeIssueStatus(body) {
  if (body?.status === "success") return { result: "pass" };
  return { result: "fail", detail: body?.reason || body?.status || "missing issue status" };
}

export function judgeVerificationStatus(body) {
  if (body?.status === "success" && body.claims != null) return { result: "pass" };
  if (body?.status === "success") return { result: "fail", detail: "verification succeeded without claims" };
  return { result: "fail", detail: body?.reason || body?.status || "missing verification status" };
}

export function classifyWalletFailure(testCase, text, { trustFramework = true } = {}) {
  const detail = String(text || "wallet request failed");
  if (testCase.optional && UNSUPPORTED_SCHEME.test(detail)) {
    return { result: "skipped", detail };
  }
  if (trustFramework && COUNTERPART_STOP.test(detail)) {
    return { result: "counterpart-stop", detail };
  }
  return { result: "fail", detail };
}

// A declared false capability excludes the case. A failed attempt never becomes not-applicable.
export function judgeApplicability(entry, capabilities = {}) {
  if (!entry?.capability || !Object.hasOwn(capabilities, entry.capability)) return null;
  return capabilities[entry.capability] === false ? "not-applicable" : null;
}

// Historical cases stay runnable and do not count as current positive evidence.
export function runPassed(cases, results, capabilities = {}) {
  const scored = cases.filter(c => c.classification !== "historical");
  const passed = new Set(results.filter(r => r.result === "pass").map(r => r.id));
  const optional = new Set(scored.filter(c => c.optional).map(c => c.id));
  const excluded = entry => judgeApplicability(entry, capabilities) === "not-applicable";
  const applicable = scored.filter(c => !optional.has(c.id) && !excluded(c));
  const dispositioned = scored.every(c => excluded(c)
    ? results.some(r => r.id === c.id && r.result === "not-applicable")
    : optional.has(c.id) || passed.has(c.id));
  const clean = results.every(r => {
    const entry = cases.find(c => c.id === r.id);
    if (entry?.classification === "historical") return true;
    if (!entry) return r.result === "pass";
    if (r.result === "pass") return true;
    if (r.result === "not-applicable") return excluded(entry);
    return r.result === "skipped" && optional.has(r.id);
  });
  const explained = applicable.length ? applicable.every(c => passed.has(c.id)) : scored.some(excluded);
  return scored.length > 0 && dispositioned && clean && explained;
}

export function judgeRejection(expected, control, events) {
  if (control !== "pass") return "error";
  if (expected.fixture === "expired" || expected.fixture === "malformed") return "error";
  const keys = ["run", "id", "session", "attempt", "actor", "stage"];
  if (![...keys, "rule"].every(k => expected[k] != null && expected[k] !== "")) return "error";
  const matched = events.filter(event => keys.every(k => event[k] === expected[k]));
  if (matched.some(e => e.outcome === "accepted")) return "fail";
  const rejected = matched.filter(e => e.outcome === "rejected" && e.rule === expected.rule);
  if (!rejected.length) return "inconclusive";
  if (expected.error && rejected.some(e => e.error !== expected.error)) return "fail";
  return "pass";
}

export function judgeMinimumPresentation(result) {
  const context = result?.presentationContext;
  if (!context) return "error";
  const counts = [context.requested, context.presented, context.withheld];
  if (context.minimum !== true || context.unrequested !== 0) return "fail";
  if (counts.some((count) => !Number.isInteger(count) || count < 0) || context.requested !== context.presented) return "fail";
  return "pass";
}

export function judgeMinimumIssuance(entry, issuer, result) {
  const context = result?.issuanceContext;
  if (!context || !result.credentials?.[0]?.credential) return "inconclusive";
  if (entry.id === "MIN-VCI-003" && (entry.profile !== "minimum-preauth" || entry.pin || entry.control !== "MIN-VCI-001")) return "error";
  const credentialIssuer = minimumUrl(issuer, entry.profile);
  const authorizationServer = selectedAuthorizationServer(issuer, entry.profile);
  const grant = entry.pin ? preAuthorizedGrant : "authorization_code";
  const grants = context.advertisedGrants;
  const expectedGrants = expectedGrantTypes(entry.profile);
  const sameGrants = Array.isArray(grants) && grants.length === expectedGrants.length && expectedGrants.every((item, index) => grants[index] === item);
  const selectedSeparately = (authorizationServer !== credentialIssuer) === (entry.profile === "single-as" || entry.profile === "multiple-as");
  return context.configurationId === entry.credentialType && context.credentialIssuer === credentialIssuer &&
    context.authorizationServer === authorizationServer && context.grant === grant && sameGrants && selectedSeparately &&
    !context.refreshToken?.present && !result.notification_id ? "pass" : "fail";
}

export function judgeWalletRejection(entry, body, session, run, control) {
  if (body?.status === "ok") return "fail";
  const evidence = body?.state?.observation;
  if (body?.state?.status !== "failed" || !evidence) return "inconclusive";
  const attempt = { id: entry.id, attempt: 1, run };
  return judgeRejection({ ...attempt, actor: "wallet", stage: "request", session, rule: entry.requestFault },
    control, [{ ...evidence, ...attempt }]);
}

// Producer assertions concern the retrieved offer, not the wallet's response.
export function judgeProducerOffer(fault, metadata, offer) {
  if (!metadata || !offer) return "inconclusive";
  const servers = metadata.authorization_servers;
  const grants = offer.grants && Object.entries(offer.grants);
  if (!Array.isArray(servers) || !Array.isArray(grants) || grants.length !== 1 ||
      offer.credential_issuer !== metadata.credential_issuer || servers.includes(metadata.credential_issuer) ||
      !Array.isArray(offer.credential_configuration_ids) || offer.credential_configuration_ids.length !== 1 ||
      offer.credential_configuration_ids[0] !== PID || new Set(servers).size !== servers.length) return "fail";
  const [grantType, grant] = grants[0];
  if (grantType !== "authorization_code" || typeof grant?.issuer_state !== "string" || !grant.issuer_state) return "fail";
  const selected = grant.authorization_server;
  if (fault === "grant-authorization-server") return servers.length === 1 && selected === servers[0] ? "pass" : "fail";
  if (fault === "grant-as-outside-list") return servers.length === 2 && selected === "https://unlisted.invalid" && !servers.includes(selected) ? "pass" : "fail";
  if (fault === "grant-as-missing") return servers.length === 2 && selected === undefined ? "pass" : "fail";
  return "error";
}
