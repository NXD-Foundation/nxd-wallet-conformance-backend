import { expect } from "chai";
import { createWalletContext } from "../utils/sessionContext.js";
import fs from "node:fs/promises";
import sinon from "sinon";
import { certificateFromX5c } from "../trust/crypto.js";
import { loadVerifierP12 } from "../utils/cryptoUtils.js";
import {
  clearTrustResolverForTests,
  checkWalletProviderTrust,
  checkVerifierCredentialTrust,
  checkAccessCertificateTrust,
  loadConfiguredAccessCertificate,
  applyWalletTrustDirective,
  isTrustFrameworkSession,
  issuanceSessionProps,
  walletTrustDirective,
  recordTrustDecision,
  setTrustResolverForTests,
  trustFrameworkSessionProps,
  resolveVerifierCredentialContext,
} from "../utils/trustFrameworkPolicy.js";

describe("Phase 3 Wallet Provider trust policy", () => {
  it("maps only the configured mock QES approval version to the pilot PID issuer list", () => {
    const context = version => resolveVerifierCredentialContext({
      format: "dc+sd-jwt", vct: `urn:webuild:itb:test:qes-approval:${version}`,
    });
    expect(context(1)).to.deep.equal({ role: "pid-provider", credentialType: "qes-approval" });
    expect(context(2).role).to.equal(null);
  });

  afterEach(() => clearTrustResolverForTests());

  it("copies an already-revoked issuance flag onto the session", () => {
    expect(issuanceSessionProps({ revocation: "true", issueRevoked: "true" })).to.include({
      revocationEnabled: true,
      issueRevoked: true,
    });
    expect(issuanceSessionProps({ issueRevoked: "false" })).to.deep.equal({ issueRevoked: false, walletAttestationProfile: "auto" });
  });

  it("normalizes the explicit request flag into a session policy", () => {
    expect(trustFrameworkSessionProps({ trustFramework: true })).to.deep.equal({
      trustPolicy: { mode: "webuild", profile: "webuild-wp4-pilot", validationMode: "pilot" },
    });
    expect(trustFrameworkSessionProps({ trustFramework: false })).to.deep.equal({});
    expect(isTrustFrameworkSession({ trustPolicy: { mode: "webuild", profile: "webuild-wp4-pilot" } })).to.equal(true);
  });

  it("selects only the opt-in CS-18 draft mode and requires trust enforcement", () => {
    expect(trustFrameworkSessionProps({ trustFramework: true, trustValidationMode: "cs18-draft" }).trustPolicy)
      .to.deep.equal({ mode: "webuild", profile: "webuild-wp4-pilot", validationMode: "cs18-draft" });
    expect(() => trustFrameworkSessionProps({ trustValidationMode: "cs18-draft" })).to.throw("requires trustFramework=true");
    expect(() => trustFrameworkSessionProps({ trustFramework: true, trustValidationMode: "future" })).to.throw("trustValidationMode");
    expect(() => walletTrustDirective(false, { trustValidationMode: "cs18-draft" })).to.throw("requires trustFramework=true");
  });

  it("replaces session trust from the request and clears it on an explicit false", () => {
    const trusted = {
      sessionId: "s1",
      status: "pending",
      trustPolicy: { mode: "webuild", profile: "webuild-wp4-pilot" },
      trustDecision: { trusted: true, reasonCode: "TRUSTED" },
    };
    trusted.sessionContext = createWalletContext({
      id: "s1",
      flow: "issuance",
      trustPolicy: trusted.trustPolicy,
      trustDecision: trusted.trustDecision,
    }).toJSON();

    expect(walletTrustDirective("yes").action).to.equal("leave");
    expect(walletTrustDirective(true).action).to.equal("enable");
    expect(walletTrustDirective("false").action).to.equal("disable");
    expect(walletTrustDirective(undefined, { replace: true }).action).to.equal("disable");

    const left = applyWalletTrustDirective(trusted, walletTrustDirective("yes"), { sessionId: "s1", flow: "issuance" });
    expect(left).to.equal(trusted);

    const cleared = applyWalletTrustDirective(trusted, walletTrustDirective(false), { sessionId: "s1", flow: "issuance" });
    expect(isTrustFrameworkSession(cleared)).to.equal(false);
    expect(cleared.trustPolicy).to.equal(undefined);
    expect(cleared.sessionContext.trust.decisions[0].reasonCode).to.equal("TRUSTED");

    const replaced = applyWalletTrustDirective(trusted, walletTrustDirective(undefined, { replace: true }), { sessionId: "s1", flow: "issuance" });
    expect(isTrustFrameworkSession(replaced)).to.equal(false);
  });

  it("resolves Wallet Provider identity from the WIA/KA x5c certificate", async () => {
    const resolve = sinon.stub().resolves({ trusted: true, state: "trusted", reasonCode: "TRUSTED", evidence: { entity: "Test Wallet Provider" } });
    setTrustResolverForTests({ resolve });
    const cert = await fs.readFile("tests/fixtures/trust/webuild-wp4/keys/pid.crt", "utf8");
    const certB64 = Buffer.from(cert.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64").toString("base64");
    const session = { trustPolicy: { mode: "webuild", profile: "webuild-wp4-pilot" } };
    const result = await checkWalletProviderTrust({
      session,
      payload: { iss: "wallet-provider.example" },
      header: { x5c: [certB64] },
      operation: "verify-wia",
    });
    expect(result.trusted).to.equal(true);
    expect(resolve.calledOnce).to.equal(true);
    expect(resolve.firstCall.args[0].role).to.equal("wallet-provider");
    expect(resolve.firstCall.args[0].presentedIdentity.certificateFingerprint).to.match(/^[a-f0-9]{64}$/);
  });

  it("records the decision and reason in the issuance session", async () => {
    const session = { trustPolicy: { mode: "webuild", profile: "webuild-wp4-pilot" } };
    const store = sinon.stub().resolves();
    await recordTrustDecision({
      session,
      decision: { trusted: false, state: "indeterminate", reasonCode: "BOOTSTRAP_UNTRUSTED", evidence: { role: "wallet-provider" } },
      store,
      sessionKey: "session-1",
      slog: sinon.stub(),
    });
    expect(session.trustDecision).to.include({ trusted: false, reasonCode: "BOOTSTRAP_UNTRUSTED" });
    expect(store.calledOnceWith("session-1", session)).to.equal(true);
  });

  it("maps verifier credential context to an explicit WP4 role", () => {
    expect(resolveVerifierCredentialContext({ format: "dc+sd-jwt", vct: "urn:eu.europa.ec.eudi:pid:1" }))
      .to.deep.equal({ role: "pid-provider", credentialType: "pid" });
    expect(resolveVerifierCredentialContext({ format: "mso_mdoc", doctype: "urn:eu.europa.ec.eudi:pid:1" }).role)
      .to.equal("pid-provider");
    expect(resolveVerifierCredentialContext({ format: "dc+sd-jwt", vct: "unknown" }).role).to.equal(null);
  });

  it("requires the actual issuer JWT for JWKS authorization even when a caller reports a valid signature", async () => {
    const resolve = sinon.stub().resolves({ trusted: true });
    setTrustResolverForTests({ resolve });
    const decision = await checkVerifierCredentialTrust({
      session: { trustPolicy: { mode: "webuild", profile: "webuild-wp4-pilot" } },
      vct: "https://webuildconsortium.eu/sca/sca-user/1.0", payload: { category: "eaa:eu:non-qualified" }, credentialSignatureVerified: true,
    });
    expect(decision).to.include({ accepted: false, trusted: false, reasonCode: "RULEBOOK_CREDENTIAL_REQUIRED" });
    expect(decision.evidence).to.include({ credentialSignatureVerified: true, issuerAuthorization: "not_checked" });
    expect(resolve.called).to.equal(false);
  });

  it("uses the SCA-IBAN instance category and does not fall back to another provider list", async () => {
    const resolve = sinon.stub().resolves({ trusted: false, reasonCode: "ENTITY_NOT_LISTED", evidence: {} });
    setTrustResolverForTests({ resolve });
    const certificatePem = await fs.readFile("tests/fixtures/trust/webuild-wp4/keys/pid.crt", "utf8");
    const decision = await checkVerifierCredentialTrust({
      session: { trustPolicy: { mode: "webuild", profile: "webuild-wp4-pilot" } }, certificatePem,
      vct: "https://webuildconsortium.eu/sca/sca-iban/1.0", payload: { attestation_legal_category: "QEAA" }, credentialSignatureVerified: true,
      role: "pub-eaa-provider",
    });
    expect(decision.reasonCode).to.equal("ENTITY_NOT_LISTED");
    expect(resolve.calledOnce).to.equal(true);
    expect(resolve.firstCall.args[0].role).to.equal("qeaa-provider");
    expect(decision.evidence.legalCategory).to.equal("QEAA");
  });

  it("enforces verifier issuer trust only for an opted-in session", async () => {
    const resolve = sinon.stub().resolves({ trusted: true, state: "trusted", reasonCode: "TRUSTED", evidence: {} });
    setTrustResolverForTests({ resolve });
    const cert = await fs.readFile("tests/fixtures/trust/webuild-wp4/keys/pid.crt", "utf8");
    const certB64 = Buffer.from(cert.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64").toString("base64");
    const result = await checkVerifierCredentialTrust({
      session: { trustPolicy: { mode: "webuild", profile: "webuild-wp4-pilot" } },
      payload: { iss: "pid-provider.example", vct: "urn:eu.europa.ec.eudi:pid:1" },
      header: { x5c: [certB64] },
      format: "dc+sd-jwt",
      vct: "urn:eu.europa.ec.eudi:pid:1",
    });
    expect(result.trusted).to.equal(true);
    expect(resolve.firstCall.args[0].role).to.equal("pid-provider");
    expect(await checkVerifierCredentialTrust({ payload: { iss: "unlisted" } })).to.equal(null);
  });

  it("uses the mdoc issuer certificate when no JWT issuer claim exists", async () => {
    const resolve = sinon.stub().resolves({ trusted: true, state: "trusted", reasonCode: "TRUSTED", evidence: {} });
    setTrustResolverForTests({ resolve });
    const certificatePem = await fs.readFile("tests/fixtures/trust/webuild-wp4/keys/pid.crt", "utf8");
    const result = await checkVerifierCredentialTrust({
      session: { trustPolicy: { mode: "webuild", profile: "webuild-wp4-pilot" } },
      certificatePem,
      format: "mso_mdoc",
      doctype: "urn:eu.europa.ec.eudi:pid:1",
    });
    expect(result.trusted).to.equal(true);
    expect(resolve.firstCall.args[0].role).to.equal("pid-provider");
    expect(resolve.firstCall.args[0].presentedIdentity.certificateFingerprint).to.match(/^[a-f0-9]{64}$/);
  });

  it("accepts an explicit wallet credential role and forwards registration scope evidence", async () => {
    const resolve = sinon.stub().resolves({ trusted: true, state: "trusted", reasonCode: "TRUSTED", evidence: {} });
    setTrustResolverForTests({ resolve });
    const certificatePem = await fs.readFile("tests/fixtures/trust/webuild-wp4/keys/pid.crt", "utf8");
    await checkVerifierCredentialTrust({
      session: { trustPolicy: { mode: "webuild", profile: "webuild-wp4-pilot" } },
      payload: { iss: "issuer.example" },
      certificatePem,
      certificateChain: [certificatePem],
      role: "pub-eaa-provider",
      format: "mso_mdoc",
      doctype: "eu.europa.ec.av.1",
      scopeEvidence: { verified: true, credentialTypes: ["eu.europa.ec.av.1"] },
    });
    expect(resolve.firstCall.args[0].role).to.equal("pub-eaa-provider");
    expect(resolve.firstCall.args[0].credentialContext.scopeEvidence).to.deep.equal({ verified: true, credentialTypes: ["eu.europa.ec.av.1"] });
    expect(resolve.firstCall.args[0].presentedIdentity.certificateChain).to.have.length(1);
  });

  it("resolves an opted-in verifier access certificate as WRPAC", async () => {
    const resolve = sinon.stub().resolves({ trusted: true, state: "trusted", reasonCode: "TRUSTED", evidence: {} });
    setTrustResolverForTests({ resolve });
    const certificatePem = await fs.readFile("tests/fixtures/trust/webuild-wp4/keys/pid.crt", "utf8");
    const result = await checkAccessCertificateTrust({
      session: { trustPolicy: { mode: "webuild", profile: "webuild-wp4-pilot" } },
      certificatePem,
      entityId: "x509_san_dns:verifier.example",
    });
    expect(result.trusted).to.equal(true);
    expect(resolve.firstCall.args[0].role).to.equal("wrpac-provider");
    expect(resolve.firstCall.args[0].presentedIdentity.entityId).to.equal("x509_san_dns:verifier.example");
  });

  it("passes an access-certificate chain to the resolver for CA-anchor matching", async () => {
    const resolve = sinon.stub().resolves({ trusted: true, state: "trusted", reasonCode: "TRUSTED", evidence: {} });
    setTrustResolverForTests({ resolve });
    const leaf = await fs.readFile("tests/fixtures/trust/webuild-wp4/keys/pid.crt", "utf8");
    const anchor = await fs.readFile("tests/fixtures/trust/webuild-wp4/keys/lotl.crt", "utf8");
    await checkAccessCertificateTrust({
      session: { trustPolicy: { mode: "webuild", profile: "webuild-wp4-pilot" } },
      certificatePem: leaf,
      certificateChain: [leaf, anchor],
    });
    expect(resolve.firstCall.args[0].presentedIdentity.certificateChain).to.deep.equal([leaf, anchor]);
  });

  it("keeps a LoTE rejection for a PID Issuer CA 02 chain when trust is enforced", async () => {
    // Regression: the WE-BUILD Verifier certificate chains to PID Issuer CA 02,
    // and a hardcoded preprod anchor used to accept it after ENTITY_NOT_LISTED.
    const resolve = sinon.stub().resolves({ trusted: false, state: "not_trusted", reasonCode: "ENTITY_NOT_LISTED", evidence: {} });
    setTrustResolverForTests({ resolve });
    const certificatePem = certificateFromX5c(loadVerifierP12().certChain);
    const result = await checkAccessCertificateTrust({
      session: { trustPolicy: { mode: "webuild", profile: "webuild-wp4-pilot" } },
      certificatePem,
      role: "wrpac-provider",
      operation: "verify-issuer-metadata",
    });
    expect(result).to.include({ trusted: false, reasonCode: "ENTITY_NOT_LISTED" });
  });

  it("does not apply the preprod CA alternative to an unrelated access certificate", async () => {
    const resolve = sinon.stub().resolves({ trusted: false, state: "not_trusted", reasonCode: "ENTITY_NOT_LISTED", evidence: {} });
    setTrustResolverForTests({ resolve });
    const certificatePem = await fs.readFile("tests/fixtures/trust/webuild-wp4/keys/pid.crt", "utf8");
    const result = await checkAccessCertificateTrust({
      session: { trustPolicy: { mode: "webuild", profile: "webuild-wp4-pilot" } },
      certificatePem,
      role: "wrpac-provider",
    });
    expect(result).to.include({ trusted: false, reasonCode: "ENTITY_NOT_LISTED" });
  });

  it("loads the optional WRPRC certificate only when configured", async () => {
    const previous = process.env.TRUST_WRPRC_CERT_PATH;
    delete process.env.TRUST_WRPRC_CERT_PATH;
    expect(await loadConfiguredAccessCertificate("wrprc-provider")).to.equal(null);
    process.env.TRUST_WRPRC_CERT_PATH = "tests/fixtures/trust/webuild-wp4/keys/pid.crt";
    const certificate = await loadConfiguredAccessCertificate("wrprc-provider");
    expect(certificate).to.include("BEGIN CERTIFICATE");
    if (previous === undefined) delete process.env.TRUST_WRPRC_CERT_PATH;
    else process.env.TRUST_WRPRC_CERT_PATH = previous;
  });
});
