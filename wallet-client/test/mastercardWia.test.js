import { expect } from "chai";
import { importX509, jwtVerify, decodeJwt } from "jose";
import { readFileSync } from "node:fs";
import { resolveWalletClientId } from "../src/lib/walletClientId.js";
import { buildPreAuthorizedTokenPayload } from "../src/lib/preAuthorizedToken.js";
import { createWalletUnitAttestationClientAuth as sign } from "../src/lib/walletUnitAttestation.js";
import { WALLET_PROFILES } from "../src/lib/profile.js";

describe("Mastercard pre-authorized client authentication", () => {
  const endpoint = "https://sandbox.mastercard.com/token";
  const options = {
    endpointAudience: endpoint,
    authorizationServerIssuer: new URL(endpoint).origin,
    profile: WALLET_PROFILES.WEBUILD_CS01,
  };
  const header = "OAuth-Client-Attestation";
  const original = process.env.WALLET_WIA_TTL_SECONDS;
  beforeEach(() => { delete process.env.WALLET_WIA_TTL_SECONDS; });
  afterEach(() => {
    if (original === undefined) delete process.env.WALLET_WIA_TTL_SECONDS;
    else process.env.WALLET_WIA_TTL_SECONDS = original;
  });

  it("sends the registered form client_id as the signed WIA subject", async () => {
    const clientId = resolveWalletClientId({}, undefined, endpoint);
    expect(clientId).to.equal("wjWQ1-At0JIUYZQroe_g9bmZI4DZZm-fIQ9W963f89b05948");
    const form = new URLSearchParams(buildPreAuthorizedTokenPayload({
      walletClientId: clientId, preAuthorizedCode: "code", credentialSelection: {},
    }));
    const auth = await sign({ ...options, clientId });
    const pem = readFileSync(new URL("../x509EC/client_certificate.crt", import.meta.url), "utf8");
    const { payload } = await jwtVerify(auth.headers[header], await importX509(pem, "ES256"));
    expect(payload.sub).to.equal(form.get("client_id"));
    expect(payload.exp - payload.iat).to.equal(300);
  });

  it("reissues an overlong WIA with the same key and configured subject", async () => {
    const clientId = resolveWalletClientId({ WALLET_CLIENT_ID: "custom" }, undefined, endpoint);
    const first = await sign({ ...options, clientId, endpointAudience: "https://other.example/par" });
    const old = decodeJwt(first.headers[header]);
    expect(old.exp - old.iat).to.equal(23 * 3600);
    process.env.WALLET_WIA_TTL_SECONDS = "120";
    const next = await sign({ ...options, clientId, cnfKeyPair: first.cnfKeyPair,
      reuseAttestationJwt: first.headers[header] });
    const payload = decodeJwt(next.headers[header]);
    expect(payload.exp - payload.iat).to.equal(120);
    expect(payload.sub).to.equal("custom");
    expect(payload.cnf).to.deep.equal(old.cnf);
  });
});
