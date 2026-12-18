export const minimumPid = "urn:eu.europa.ec.eudi:pid:1";
const preAuthorized = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
const profiles = ["minimum", "minimum-preauth", "single-as", "multiple-as"];
const authorizationRoutes = {
  minimum: ["minimum"],
  "minimum-preauth": ["minimum-preauth"],
  "single-as": ["single-as-server"],
  "multiple-as": ["multiple-as-first", "multiple-as-second"],
};

export function isMinimum(id) {
  return profiles.includes(id);
}

export function authorizationServerIds(profile) {
  const routes = authorizationRoutes[profile];
  if (!routes) throw new Error("Unknown protocol profile");
  return routes;
}

export function profileForAuthorizationServer(id) {
  return profiles.find(profile => authorizationRoutes[profile].includes(id)) || null;
}

export function minimumUrl(base, id) {
  if (!isMinimum(id) && !profileForAuthorizationServer(id)) throw new Error("Unknown protocol profile");
  return base.replace(/\/+$/, "") + "/issuer/" + id;
}

export function advertisedAuthorizationServers(base, profile) {
  return authorizationServerIds(profile).map(id => minimumUrl(base, id));
}

export function selectedAuthorizationServer(base, profile) {
  const servers = advertisedAuthorizationServers(base, profile);
  return profile === "multiple-as" ? servers[1] : servers[0];
}

export function expectedGrantTypes(profile) {
  if (!isMinimum(profile)) throw new Error("Unknown protocol profile");
  return profile === "minimum" ? ["authorization_code"] : ["authorization_code", preAuthorized];
}

export function minimumCredentialMetadata(issuer) {
  return {
    credential_issuer: issuer,
    credential_endpoint: issuer + "/credential",
    nonce_endpoint: issuer + "/nonce",
    credential_configurations_supported: {
      [minimumPid]: {
        scope: minimumPid,
        vct: minimumPid,
        format: "dc+sd-jwt",
        cryptographic_binding_methods_supported: ["jwk"],
        proof_types_supported: { jwt: { proof_signing_alg_values_supported: ["ES256"] } },
      },
    },
  };
}

export function minimumAuthorizationMetadata(base, id) {
  const profile = profileForAuthorizationServer(id);
  if (!profile) throw new Error("Unknown authorization server");
  const issuer = minimumUrl(base, id);
  return {
    issuer,
    authorization_endpoint: issuer + "/authorize",
    token_endpoint: issuer + "/token_endpoint",
    pushed_authorization_request_endpoint: issuer + "/par",
    response_types_supported: ["code"],
    grant_types_supported: expectedGrantTypes(profile),
    code_challenge_methods_supported: ["S256"],
    dpop_signing_alg_values_supported: ["ES256"],
    token_endpoint_auth_methods_supported: ["attest_jwt_client_auth"],
    client_attestation_signing_alg_values_supported: ["ES256"],
    client_attestation_pop_signing_alg_values_supported: ["ES256"],
  };
}

export function protocolIssuer(base, session) {
  return isMinimum(session?.protocolProfile) ? minimumUrl(base, session.protocolProfile) : base;
}

export function sessionAuthorizationServer(base, session) {
  return session?.authorizationServerProfile ? minimumUrl(base, session.authorizationServerProfile) : protocolIssuer(base, session);
}

export function matchesCredentialIssuer(req, session) {
  const routeId = req.params?.protocolProfile;
  if (!routeId) return !session?.protocolProfile;
  return routeId === session?.protocolProfile && isMinimum(routeId);
}

export function matchesAuthorizationServer(req, session) {
  const routeId = req.params?.protocolProfile;
  if (!routeId) return !session?.protocolProfile;
  return Boolean(session?.authorizationServerProfile) && routeId === session.authorizationServerProfile;
}

const routePattern = [...new Set(profiles.flatMap(profile => [profile, ...authorizationRoutes[profile]]))]
  .sort((left, right) => right.length - left.length).join("|");

export function protocolPaths(endpoint) {
  return [endpoint, "/issuer/:protocolProfile(" + routePattern + ")" + endpoint];
}
