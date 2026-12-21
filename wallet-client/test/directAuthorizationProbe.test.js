import { expect } from "chai";
import { createAuthorizationCodeIssuance } from "../src/lib/authorizationCodeIssuance.js";
import {
  authorizationObservation,
  directAuthorizationRequestUrl,
  sessionFaultAllowed,
} from "../src/lib/directAuthorizationProbe.js";
import { WALLET_PROFILES } from "../src/lib/profile.js";
import { cs01AuthorizationServerMetadata, cs01IssuerMetadata, CS01_CLIENT_ID } from "./fixtures/cs01Fixtures.js";

describe("direct authorization probe", () => {
  const previous = process.env.ITB_FAULTS_ENABLED;
  afterEach(() => {
    if (previous === undefined) delete process.env.ITB_FAULTS_ENABLED;
    else process.env.ITB_FAULTS_ENABLED = previous;
  });

  it("builds one front-channel authorization request and records only invalid_request", () => {
    const url = new URL(directAuthorizationRequestUrl("https://issuer.example/authorize", {
      response_type: "code", client_id: "wallet", code_challenge: "challenge", code_challenge_method: "S256",
    }));
    expect(url.searchParams.get("request_uri")).to.equal(null);
    expect(url.searchParams.get("response_type")).to.equal("code");
    expect(url.searchParams.get("code_challenge")).to.equal("challenge");
    expect(() => directAuthorizationRequestUrl("https://issuer.example/authorize", { request_uri: "urn:par", response_type: "code", code_challenge: "challenge" })).to.throw(/invalid authorization test setup/);
    expect(authorizationObservation(400, '{"error":"invalid_request"}')).to.deep.include({ outcome: "rejected", error: "invalid_request" });
    expect(authorizationObservation(302, "")).to.include({ outcome: "accepted" });
    expect(authorizationObservation(200, '{"code":"issued"}')).to.include({ outcome: "accepted" });
    expect(authorizationObservation(400, '{"error":"invalid_client"}').outcome).to.equal("error");
    expect(authorizationObservation(500, "nope").outcome).to.equal("error");
  });

  it("accepts the bypass only as an enabled authorization-code probe without a transaction code", () => {
    expect(sessionFaultAllowed(undefined, { enabled: false })).to.equal(true);
    expect(sessionFaultAllowed("bypass-par", { enabled: false, pin: undefined })).to.equal(false);
    expect(sessionFaultAllowed("bypass-par", { enabled: true, pin: "1234" })).to.equal(false);
    expect(sessionFaultAllowed("bypass-par", { enabled: true, presentation: true })).to.equal(false);
    expect(sessionFaultAllowed("bypass-par", { enabled: true })).to.equal(true);
    expect(sessionFaultAllowed("wrong-tx-code", { enabled: true })).to.equal(false);
    expect(sessionFaultAllowed("wrong-tx-code", { enabled: true, pin: "1234" })).to.equal(true);
    expect(sessionFaultAllowed("wrong-proof-nonce", { enabled: true, presentation: true })).to.equal(true);
  });

  it("sends the direct authorization request once and does not call PAR", async () => {
    process.env.ITB_FAULTS_ENABLED = "true";
    const calls = [];
    const flow = createAuthorizationCodeIssuance({
      discoverAuthorizationServerMetadata: async () => cs01AuthorizationServerMetadata,
      httpPostFormWithAttestationChallengeRetry: async () => { calls.push("par"); return { ok: true, status: 201, parsedBody: { request_uri: "urn:par" } }; },
      httpPostJson: async () => ({ ok: true }),
      validateAndStoreCredential: async () => {},
      issueCredentialTargets: async () => ({ credentials: [] }),
      wrapIssuanceResult: (credential) => credential,
      sleep: async () => {},
      fetchImpl: async (url) => {
        calls.push(url);
        return { status: 400, text: async () => '{"error":"invalid_request","error_description":"A pushed authorization request is required"}' };
      },
    });
    const observed = await flow.runAuthorizationCodeIssuance({
      profile: WALLET_PROFILES.WEBUILD_CS01,
      walletClientId: CS01_CLIENT_ID,
      apiBase: cs01IssuerMetadata.credential_issuer,
      issuerMeta: { ...cs01IssuerMetadata },
      configurationId: "VerifiableIdCard",
      redirectUri: "https://wallet.example/oauth/callback",
      fault: "bypass-par",
    }, "session-bypass");
    expect(calls.some((entry) => entry === "par")).to.equal(false);
    const sent = new URL(calls[0]);
    expect(sent.pathname).to.equal("/authorize");
    expect(sent.searchParams.has("request_uri")).to.equal(false);
    expect(sent.searchParams.get("client_id")).to.equal(CS01_CLIENT_ID);
    expect(observed).to.deep.equal({
      actor: "issuer", stage: "authorization", rule: "bypass-par", session: "session-bypass",
      outcome: "rejected", status: 400, error: "invalid_request",
    });
    delete process.env.ITB_FAULTS_ENABLED;
    try {
      await flow.runAuthorizationCodeIssuance({
        profile: WALLET_PROFILES.WEBUILD_CS01, walletClientId: CS01_CLIENT_ID,
        apiBase: cs01IssuerMetadata.credential_issuer, issuerMeta: { ...cs01IssuerMetadata },
        configurationId: "VerifiableIdCard", redirectUri: "https://wallet.example/oauth/callback", fault: "bypass-par",
      }, "session-disabled");
      expect.fail("disabled probe must not send");
    } catch (error) {
      expect(error.message).to.match(/invalid authorization test setup/);
    }
  });
});
