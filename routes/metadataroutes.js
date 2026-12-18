import { isMinimum, minimumUrl, minimumCredentialMetadata, minimumAuthorizationMetadata, profileForAuthorizationServer, advertisedAuthorizationServers } from "../utils/minimumIssuer.js";
import express from "express";
import fs from "fs";
import { pemToJWK } from "../utils/cryptoUtils.js";
import { signIssuerMetadataWithWrpac } from "../utils/issuerMetadataSigning.js";
import { getIssuerProfile, profileIssuerUrl } from "../utils/issuerProfiles.js";
import { PROXY_PATH } from "../utils/routeUtils.js";
import { buildStrictCs02ClientMetadata } from "../utils/cs02TrustPolicy.js";
const metadataRouter = express.Router();

// Public artwork referenced by credential display metadata.
metadataRouter.use("/credential-assets", express.static("./data/img/credentials", {
  dotfiles: "deny",
  index: false,
  maxAge: "1h",
}));

function getServerURL() {
  return process.env.SERVER_URL || "http://localhost:3000";
}

const privateKey = fs.readFileSync("./private-key.pem", "utf-8");
const publicKeyPem = fs.readFileSync("./public-key.pem", "utf-8");

const issuerConfig = JSON.parse(
  fs.readFileSync("./data/issuer-config.json", "utf-8")
);
const oauthConfig = JSON.parse(
  fs.readFileSync("./data/oauth-config.json", "utf-8")
);

function loadVerifierClientMetadata() {
  return JSON.parse(fs.readFileSync("./data/verifier-config.json", "utf-8"));
}

function normalizeVerifierMetadataProfile(value) {
  const normalized = String(value || "").trim().toLowerCase();
  if (normalized === "cs02" || normalized === "we-build-cs02") return "cs02";
  if (normalized === "cs03" || normalized === "we-build-cs03") return "cs03";
  if (normalized === "compat" || normalized === "compatibility") return "compat";
  return "";
}

function resolvePublishedVerifierMetadata({ pathName, profile, responseMode }) {
  const broadMetadata = loadVerifierClientMetadata();
  const normalizedProfile = normalizeVerifierMetadataProfile(profile);

  if (pathName.endsWith("/cs02") || normalizedProfile === "cs02") {
    return buildStrictCs02ClientMetadata(broadMetadata, responseMode);
  }

  // CS-03 and compatibility currently share the broad deployment capability set.
  // Keep them explicit so same-deployment profile separation is visible in routing.
  if (pathName.endsWith("/cs03") || normalizedProfile === "cs03") {
    return broadMetadata;
  }

  return broadMetadata;
}

// Load defaultSigningKid from issuer-config.json, similar to credGenerationUtils.js
let issuerConfigValues = {};
try {
  const issuerConfigRaw = fs.readFileSync("./data/issuer-config.json", "utf-8");
  issuerConfigValues = JSON.parse(issuerConfigRaw);
} catch (err) {
  console.warn("Could not load ./data/issuer-config.json for defaultSigningKid in metadataroutes, using defaults.", err);
}
const defaultSigningKid = issuerConfigValues.default_signing_kid || "aegean#authentication-key";

const jwks = pemToJWK(publicKeyPem, "public");

function acceptsSignedIssuerMetadata(req) {
  const accept = req.get("accept") || "";
  return accept
    .split(",")
    .map((entry) => entry.trim().toLowerCase().split(";", 1)[0])
    .includes("application/jwt");
}


/**
 * Credential Issuer metadata
 */

metadataRouter.get(
  [
    "/.well-known/openid-credential-issuer",
    "/.well-known/openid-credential-issuer/:suffix(*)",
    "/openid-credential-issuer/:suffix(*)",
  ],
  async (req, res) => {
    const rawSuffix = req.params?.suffix || "";
    const normalizedSuffix = rawSuffix.replace(/^\/+/, "");

    // Avoid duplicating the public issuer path even when PROXY_PATH is unset.
    const serverURL = getServerURL();
    const publicPath = new URL(serverURL).pathname.replace(/^\/+|\/+$/g, "");
    const prefix = [publicPath, "issuer"].filter(Boolean).join("/") + "/";
    const profileId = normalizedSuffix.startsWith(prefix) ? normalizedSuffix.slice(prefix.length) : null;
    if (isMinimum(profileId)) {
      if (Object.hasOwn(req.query, "fault")) return res.sendStatus(400);
      const issuer = minimumUrl(serverURL, profileId);
      const metadata = minimumCredentialMetadata(issuer);
      if (profileId === "single-as" || profileId === "multiple-as") metadata.authorization_servers = advertisedAuthorizationServers(serverURL, profileId);
      return sendIssuerMetadata(req, res, metadata);
    }
    if (profileId !== null && !getIssuerProfile(profileId)) return res.sendStatus(404);
    const profile = profileId !== null ? getIssuerProfile(profileId) : null;
    if (profile && process.env.ISSUER_PROFILES_ENABLED !== "true") return res.status(503).json({ error: "temporarily_unavailable", error_description: "Issuer profiles are not enabled" });
    const issuerBase = profile ? profileIssuerUrl(serverURL, profileId) : (normalizedSuffix && normalizedSuffix !== PROXY_PATH && normalizedSuffix !== publicPath) ? `${serverURL}/${normalizedSuffix}` : serverURL;
    const issuerConfig = structuredClone(JSON.parse(fs.readFileSync("./data/issuer-config.json", "utf-8")));

    issuerConfig.credential_issuer = issuerBase;
    issuerConfig.authorization_servers = [serverURL];
    const endpointBase = profile ? serverURL : issuerBase;
    issuerConfig.credential_endpoint = endpointBase + "/credential";
    issuerConfig.deferred_credential_endpoint = endpointBase + "/credential_deferred";
    issuerConfig.nonce_endpoint = endpointBase + "/nonce";
    issuerConfig.notification_endpoint = endpointBase + "/notification";
    if (profile) issuerConfig.credential_configurations_supported = Object.fromEntries(Object.entries(issuerConfig.credential_configurations_supported || {}).filter(([id]) => profile.credentialConfigurationIds.includes(id)));

    // OID4VCI §8.2: Credential Request encryption MUST be used when the Wallet
    // includes credential_response_encryption (to prevent substitution). Advertise
    // credential_request_encryption in metadata (§12.2.4) when response encryption
    // is supported (EUDI wallet library also expects both).
    if (issuerConfig.credential_response_encryption && !issuerConfig.credential_request_encryption) {
      const encJwk = { ...jwks, kid: `${defaultSigningKid}-agreement`, use: "enc", alg: "ECDH-ES" };
      issuerConfig.credential_request_encryption = {
        jwks: { keys: [encJwk] },
        enc_values_supported: issuerConfig.credential_response_encryption.enc_values_supported || ["A256GCM"],
        encryption_required: false,
      };
    }

    if (issuerConfig.batch_credential_endpoint) {
      console.warn("Warning: batch_credential_endpoint is part of issuerConfig but removed from spec draft -14. Consider removing from data/issuer-config.json");
    }

    return sendIssuerMetadata(req, res, issuerConfig, profileId);
  }
);

async function sendIssuerMetadata(req, res, issuerConfig, profileId = null) {
    if (acceptsSignedIssuerMetadata(req)) {
      try {
        const signedMetadata = await signIssuerMetadataWithWrpac(issuerConfig, profileId);
        return res.type("application/jwt").send(signedMetadata);
      } catch (error) {
        console.error("Unable to produce signed Credential Issuer metadata:", error.message);
        return res.status(503).json({
          error: "temporarily_unavailable",
          error_description: "Signed Credential Issuer metadata is unavailable",
        });
      }
    }

    res.type("application/json").send(issuerConfig);
}

/**
 * Authorization Server Metadata
 */
metadataRouter.get(
  [
    "/.well-known/oauth-authorization-server",
    "/.well-known/oauth-authorization-server/:suffix(*)",
    "/oauth-authorization-server/:suffix(*)",
    "/openid-configuration/:suffix(*)",
    "/.well-known/openid-configuration",
    "/.well-known/openid-configuration/:suffix(*)",
    "/oauth-authorization-server/rfc-issuer", //this is required in case the issuer is behind a reverse proxy: see https://www.rfc-editor.org/rfc/rfc8414.html
  ],
  async (req, res) => {
    const serverURL = getServerURL();
    const suffix = req.params.suffix || "";
    const id = suffix.split("/").at(-1);
    const prefix = new URL(serverURL).pathname.replace(/^\/+|\/+$/g, "");
    if (profileForAuthorizationServer(id)) {
      if (suffix !== [prefix, "issuer", id].filter(Boolean).join("/")) return res.sendStatus(404);
      if (Object.hasOwn(req.query, "fault")) return res.sendStatus(400);
      return res.json(minimumAuthorizationMetadata(serverURL, id));
    }
    if (suffix && suffix !== prefix && req.path.includes("oauth-authorization-server")) return res.sendStatus(404);
    res.json({
      ...oauthConfig,
      issuer: serverURL,
      authorization_endpoint: serverURL + "/authorize",
      pushed_authorization_request_endpoint: serverURL + "/par",
      token_endpoint: serverURL + "/token_endpoint",
      jwks_uri: serverURL + "/jwks",
    });
  }
);




metadataRouter.get(["/", "/jwks"], (req, res) => {
  res.json({
    keys: [
      { ...jwks, kid: defaultSigningKid, use: "sig" },
      { ...jwks, kid: `${defaultSigningKid}-agreement`, use: "enc" },
    ],
  });
});

metadataRouter.get(["/client-metadata", "/client-metadata/cs02", "/client-metadata/cs03"], (req, res) => {
  const responseMode =
    typeof req.query.response_mode === "string" && req.query.response_mode
      ? req.query.response_mode
      : "direct_post";
  const metadata = resolvePublishedVerifierMetadata({
    pathName: req.path,
    profile: req.query.profile,
    responseMode,
  });
  res.type("application/json").send(metadata);
});


/*
*If the iss value contains a path component, any terminating / MUST 
be removed before inserting /.well-known/ and the well-known URI suffix between the host component and the path component.
*/
metadataRouter.get(
  ["/.well-known/jwt-vc-issuer", "/.well-known/jwt-vc-issuer/rfc-issuer", "/jwt-vc-issuer/rfc-issuer",
    "/.well-known/jwt-vc-issuer/:suffix(*)", "/jwt-vc-issuer/:suffix(*)"],
  
  /*
  issuer:  REQUIRED. The Issuer identifier, which MUST be identical to the iss value in the JWT. 
  jwks_uri: OPTIONAL. URL string referencing the Issuer's JSON Web Key (JWK) Set [RFC7517] 
document which contains the Issuer's public keys. The value of this field MUST point to a valid JWK Set document.
  jwks : OPTIONAL. Issuer's JSON Web Key Set [RFC7517] document value, 
which contains the Issuer's public keys. The value of this field MUST be a JSON object containing a valid JWK Set.
  */
  
  async (req, res) => {
    const serverURL = getServerURL();
    const suffix = req.params.suffix;
    const profile = suffix?.split("/").at(-1);
    if (suffix && (!isMinimum(profile) || "/" + suffix !== new URL(minimumUrl(serverURL, profile)).pathname)) {
      return res.sendStatus(404);
    }
    const metadata ={
      issuer: suffix ? minimumUrl(serverURL, profile) : serverURL,
      jwks : {
        keys: [
          { ...jwks, kid: defaultSigningKid, use: "sig" },
          { ...jwks, kid: `${defaultSigningKid}-agreement`, use: "enc" },
        ]
      }

    }

    res.type("application/json").send(metadata);
  }
);

metadataRouter.get(
  ["/.well-known/vct/:vct(*)", "/vct/:vct(*)"],
  async (req, res) => {
    const requestedVct = decodeURIComponent(req.params.vct || "");
    const supported = issuerConfig.credential_configurations_supported || {};
    const configEntry =
      supported[requestedVct] ||
      Object.values(supported).find((entry) => entry?.vct === requestedVct);

    if (!configEntry) {
      return res.status(404).json({ error: "Unknown vct" });
    }

    const metadata = {
      vct: configEntry.vct || requestedVct,
      name:
        configEntry.credential_metadata?.display?.[0]?.name ||
        configEntry.vct ||
        requestedVct,
      description:
        configEntry.credential_metadata?.display?.[0]?.name ||
        "TS12 SCA attestation",
    };

    if (configEntry.category) {
      metadata.category = configEntry.category;
    }
    if (configEntry.extends) {
      metadata.extends = configEntry.extends;
    }
    if (configEntry.transaction_data_types) {
      metadata.transaction_data_types = configEntry.transaction_data_types;
    }

    res.type("application/json").send(metadata);
  },
);



export default metadataRouter;
