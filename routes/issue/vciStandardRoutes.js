import { isMinimum, minimumUrl, minimumPid, selectedAuthorizationServer, authorizationServerIds, advertisedAuthorizationServers } from "../../utils/minimumIssuer.js";
import express from "express";
import { v4 as uuidv4 } from "uuid";
import {
  SERVER_URL,
  getSessionId,
  getCredentialType,
  getSignatureType,
  URL_SCHEMES,
  createCodeFlowSession,
  createBaseSession,
  createPreAuthSessionData,
  generateQRCode,
  createCodeFlowCredentialOfferResponse,
  createPreAuthCredentialOfferUri,
  createCredentialOfferResponse,
  createCredentialOfferConfig,
  bindSessionLoggingContext,
  handleRouteError,
} from "../../utils/routeUtils.js";
import {
  getCodeFlowSession,
  storeCodeFlowSession,
  getPreAuthSession,
  storePreAuthSession,
  logInfo,
  logError,
} from "../../services/cacheServiceRedis.js";
import { makeSessionLogger, logHttpRequest, logHttpResponse } from "../../utils/sessionLogger.js";
import { issuanceSessionProps } from "../../utils/trustFrameworkPolicy.js";
import { getIssuerProfile, assertProfileCredential, profileIssuerUrl } from "../../utils/issuerProfiles.js";

const vciStandardRouter = express.Router();

vciStandardRouter.use((req, res, next) => {
  req.sessionLoggingDomain = "issuance";
  next();
});

/**
 * Standardized VCI Offer Endpoint
 * 
 * Maps standardized parameters to existing issuance logic:
 * - flow: authorization_code | pre_authorized_code
 * - tx_code_required: true | false
 * - credential_type: e.g., urn:eu.europa.ec.eudi:pid:1, org.iso.18013.5.1.mDL
 * - credential_format: sd-jwt | mso_mdoc
 * - signature_type: x509 | jwk | kid-jwk | did-web
 */
vciStandardRouter.get("/vci/offer", async (req, res) => {
  let sessionId;
  let slog = null;
  let requestId = null;
  
  try {
    // Extract standardized parameters
    sessionId = req.query.session_id || getSessionId(req);
    slog = makeSessionLogger(sessionId);
    bindSessionLoggingContext(req, res, sessionId);

    const flow = req.query.flow || "authorization_code";
    const txCodeRequired = req.query.tx_code_required === "true";
    const credentialType = req.query.credential_type || getCredentialType(req);
    const credentialFormat = req.query.credential_format || "sd-jwt";
    const signatureType = req.query.signature_type || getSignatureType(req);
    const profileId = req.query.issuer_profile;
    if (profileId) {
      const minimum = isMinimum(profileId);
      const allowedFaults = { "single-as": ["grant-authorization-server"], "multiple-as": ["grant-as-outside-list", "grant-as-missing"] };
      const fault = req.query.fault;
      if (Object.hasOwn(req.query, "fault") && (process.env.ITB_FAULTS_ENABLED !== "true" || typeof fault !== "string" || !allowedFaults[profileId]?.includes(fault))) {
        return res.status(400).json({ error: "invalid_request" });
      }
      if (minimum && (credentialType !== minimumPid ||
          credentialFormat !== "sd-jwt" || (flow === "pre_authorized_code" && (profileId === "minimum" || !txCodeRequired)))) {
        return res.status(400).json({ error: "invalid_request" });
      }
      if (!minimum && process.env.ISSUER_PROFILES_ENABLED !== "true") return res.status(503).json({ error: "temporarily_unavailable", error_description: "Issuer profiles are not enabled" });
      try { if (!minimum) assertProfileCredential(profileId, credentialType); } catch (error) { return res.status(400).json({ error: "invalid_request", error_description: error.message }); }
      if (!["authorization_code", "pre_authorized_code"].includes(flow)) return res.status(400).json({ error: "invalid_request", error_description: "Unsupported flow" });
      if (signatureType !== "x509") return res.status(400).json({ error: "invalid_request", error_description: "Profile issuance requires x509 signing" });
      const binding = minimum
        ? { protocolProfile: profileId, credentialIssuer: minimumUrl(SERVER_URL, profileId), authorizationServer: selectedAuthorizationServer(SERVER_URL, profileId), authorizationServerProfile: authorizationServerIds(profileId).at(-1) }
        : { issuerProfile: profileId };
      const extras = { ...issuanceSessionProps(req.query), ...binding, ...(fault && { offerFault: fault }), credentialConfigurationId: credentialType, requestedCredentialConfigurationIds: [credentialType] };
      const session = flow === "authorization_code"
        ? createCodeFlowSession("x509_san_dns", "code", true, false, "x509", extras)
        : createPreAuthSessionData({ signatureType: "x509", credentialType, txCodeRequired, additionalProps: extras });
      if (flow === "authorization_code") await storeCodeFlowSession(sessionId, session);
      else await storePreAuthSession(sessionId, session);
      const offerUrl = `${SERVER_URL}/issuer/${encodeURIComponent(profileId)}/offer/${encodeURIComponent(sessionId)}`;
      const deepLink = `${URL_SCHEMES.STANDARD}?credential_offer_uri=${encodeURIComponent(offerUrl)}`;
      return res.json(await createCredentialOfferResponse(deepLink, sessionId, txCodeRequired ? session.expectedTxCode : undefined));
    }

    requestId = logHttpRequest(slog, "GET", "/vci/offer", req.headers, req.query);
    try { slog("[ISSUER] [VCI] [START] Processing standardized VCI offer request", { flow, txCodeRequired, credentialType, credentialFormat, signatureType }); } catch {}

    // Map signature_type to internal format
    let internalSignatureType = signatureType;
    if (signatureType === "did-web") {
      internalSignatureType = "did:web";
    } else if (signatureType === "kid-jwk") {
      internalSignatureType = "kid-jwk";
    }

    // Handle authorization code flow
    if (flow === "authorization_code") {
      // For authorization code flow, we need to create a code flow session
      // The client_id_scheme is determined by signature_type
      let clientIdScheme = "redirect_uri"; // default
      if (signatureType === "x509") {
        clientIdScheme = "x509_san_dns";
      } else if (signatureType === "did-web") {
        clientIdScheme = "did:web";
      } else if (signatureType === "did:jwk") {
        clientIdScheme = "did:jwk";
      }

      const sessionData = createCodeFlowSession(
        clientIdScheme,
        "code",
        true, // isDynamic
        false, // isDeferred
        internalSignatureType,
        issuanceSessionProps(req.query)
      );
      
      await storeCodeFlowSession(sessionId, sessionData);

      // Allow caller to control wallet invocation scheme for authorization_code offers.
      // Default: openid-credential-offer://
      // If url_scheme=haip, use haip:// as required by HAIP profile.
      const invocationScheme =
        req.query.url_scheme === "haip" ? URL_SCHEMES.HAIP : URL_SCHEMES.STANDARD;

      const credentialOffer = createCodeFlowCredentialOfferResponse(
        sessionId,
        credentialType,
        clientIdScheme,
        true, // includeCredentialType
        invocationScheme
      );
      
      const encodedQR = await generateQRCode(credentialOffer, sessionId);
      
      const response = {
        qr: encodedQR,
        deepLink: credentialOffer,
        sessionId,
      };

      if (slog) {
        logHttpResponse(slog, requestId, "/vci/offer", 200, "OK", res.getHeaders(), response);
        try { slog("[ISSUER] [VCI] Authorization code flow offer generated", { hasQR: !!encodedQR, deepLinkLength: credentialOffer?.length }); } catch {}
      }

      return res.json(response);
    }
    // Handle pre-authorized code flow
    else if (flow === "pre_authorized_code") {
      const sessionData = createPreAuthSessionData({
        signatureType: internalSignatureType,
        txCodeRequired,
        additionalProps: issuanceSessionProps(req.query),
      });

      await storePreAuthSession(sessionId, sessionData);

      // Determine endpoint path based on tx_code_required
      const endpointPath = txCodeRequired
        ? "/credential-offer-tx-code"
        : "/credential-offer-no-code";

      const credentialOffer = createPreAuthCredentialOfferUri(
        sessionId,
        credentialType,
        endpointPath
      );

      const response = await createCredentialOfferResponse(
        credentialOffer,
        sessionId,
        txCodeRequired ? sessionData.expectedTxCode : undefined
      );

      if (slog) {
        logHttpResponse(slog, requestId, "/vci/offer", 200, "OK", res.getHeaders(), response);
        try { slog("[ISSUER] [VCI] Pre-authorized code flow offer generated", { txCodeRequired, hasQR: !!response.qr, deepLinkLength: response.deepLink?.length }); } catch {}
      }

      return res.json(response);
    } else {
      throw new Error(
        `Invalid flow parameter. Received: '${flow}', expected: 'authorization_code' or 'pre_authorized_code'`
      );
    }
  } catch (error) {
    if (slog) {
      try { slog("[ISSUER] [VCI] [ERROR] Error in standardized VCI offer endpoint", { error: error.message }); } catch {}
      logHttpResponse(slog, requestId, "/vci/offer", 500, "Internal Server Error", res.getHeaders(), { error: error.message });
    }
    handleRouteError(error, "vci/offer", res, sessionId);
  }
});

vciStandardRouter.get("/issuer/:profile/offer/:id", async (req, res) => {
  const { profile, id } = req.params;
  const minimum = isMinimum(profile);
  if (minimum && Object.hasOwn(req.query, "fault")) return res.sendStatus(400);
  if (!minimum && (!getIssuerProfile(profile) || process.env.ISSUER_PROFILES_ENABLED !== "true")) return res.sendStatus(404);
  const preAuth = await getPreAuthSession(id);
  const session = preAuth || await getCodeFlowSession(id);
  if (!session || (minimum ? session.protocolProfile : session.issuerProfile) !== profile) return res.sendStatus(404);
  if (minimum && session.credentialConfigurationId !== minimumPid) return res.sendStatus(400);
  try { if (!minimum) assertProfileCredential(profile, session.credentialConfigurationId); } catch { return res.sendStatus(400); }
  const config = createCredentialOfferConfig(session.credentialConfigurationId, id, preAuth?.txCodeRequired === true, preAuth ? undefined : "authorization_code");
  config.credential_issuer = minimum ? minimumUrl(SERVER_URL, profile) : profileIssuerUrl(SERVER_URL, profile);
  const grant = Object.values(config.grants)[0];
  if (profile === "multiple-as") grant.authorization_server = selectedAuthorizationServer(SERVER_URL, profile);
  if (session.offerFault === "grant-authorization-server") grant.authorization_server = advertisedAuthorizationServers(SERVER_URL, profile)[0];
  if (session.offerFault === "grant-as-outside-list") grant.authorization_server = "https://unlisted.invalid";
  if (session.offerFault === "grant-as-missing") delete grant.authorization_server;
  return res.json(config);
});

/**
 * Credential offer configuration endpoint for authorization code flow
 * This endpoint is called by wallets to retrieve the credential offer configuration
 */
vciStandardRouter.get("/credential-offer-code-sd-jwt/:id", (req, res) => {
  const sessionId = req.params.id;
  try {
    bindSessionLoggingContext(req, res, sessionId);
    const credentialType = getCredentialType(req);
    const config = createCredentialOfferConfig(
      credentialType,
      sessionId,
      false, // includeTxCode
      "authorization_code"
    );
    res.json(config);
  } catch (error) {
    handleRouteError(error, "credential-offer-code-sd-jwt", res, sessionId);
  }
});

/**
 * Credential offer configuration endpoint for pre-authorized flow with tx-code
 */
vciStandardRouter.get("/credential-offer-tx-code/:id", (req, res) => {
  const sessionId = req.params.id;
  try {
    bindSessionLoggingContext(req, res, sessionId);
    const credentialType = getCredentialType(req);
    const config = createCredentialOfferConfig(
      credentialType,
      sessionId,
      true // includeTxCode
    );
    res.json(config);
  } catch (error) {
    handleRouteError(error, "credential-offer-tx-code", res, sessionId);
  }
});

/**
 * Credential offer configuration endpoint for pre-authorized flow without tx-code
 */
vciStandardRouter.get("/credential-offer-no-code/:id", async (req, res) => {
  const sessionId = req.params.id;
  try {
    bindSessionLoggingContext(req, res, sessionId);
    const credentialType = getCredentialType(req);

    // Check if session exists
    const sessionData = await getPreAuthSession(sessionId);
    if (!sessionData) {
      return res.status(404).json({
        error: "invalid_request",
        error_description: "Session not found",
      });
    }

    const config = createCredentialOfferConfig(
      credentialType,
      sessionId,
      false // includeTxCode
    );
    res.json(config);
  } catch (error) {
    handleRouteError(error, "credential-offer-no-code", res, sessionId);
  }
});

export default vciStandardRouter;
