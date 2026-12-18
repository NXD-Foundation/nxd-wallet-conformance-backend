import { expect } from "chai";
import { encode } from "cbor-x";
import * as jose from "jose";
import { createHash } from "crypto";
import { resetCredentialStatusCacheForTests } from "../utils/cs02StatusList.js";
import {
  installStatusListTestHooks,
  resetStatusListTestHooks,
  signStatusListToken,
  stubStatusListFetch,
} from "./helpers/wuaStatusListFixtures.js";
import {
  unwrapOpenid4VpAuthorizationResponse,
  validateCs02EncryptedAuthorizationResponse,
  Cs02VerifierResponseError,
  validateCs02DcqlVpTokenResponse,
  validateCs02JweResponseHeader,
  validateCs02KeyBindingJwtClaims,
  validateCs02MdocPresentation,
  validateCs02ResponseSubmission,
  validateCs02SdJwtEntriesInVpToken,
  validateCs02SdJwtIssuerAuthenticity,
  validateCs02SdJwtPresentation,
  verifyCs02OuterResponseJwt,
} from "../utils/cs02VerifierResponse.js";

function sampleDcqlQuery(overrides = {}) {
  return {
    credentials: [
      { id: "cmwallet", format: "dc+sd-jwt", meta: { vct_values: ["test"] } },
      { id: "mdoc-id", format: "mso_mdoc", meta: { doctype_value: "test" } },
    ],
    ...overrides,
  };
}

async function signResponseJwt(payload, privateJwk, header = {}) {
  const signingKey = await jose.importJWK(privateJwk, "ES256");
  return new jose.SignJWT(payload)
    .setProtectedHeader({ alg: "ES256", typ: "JWT", jwk: header.jwk, ...header })
    .sign(signingKey);
}

function b64Json(value) {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function disclosure(name, value, salt = "salt") {
  return Buffer.from(JSON.stringify([salt, name, value])).toString("base64url");
}

function disclosureDigest(encodedDisclosure) {
  return createHash("sha256").update(encodedDisclosure, "ascii").digest("base64url");
}

async function buildSdJwtPresentation({
  issuerPrivateJwk,
  holderPrivateJwk,
  holderPublicJwk,
  issuerPayload = {},
  issuerHeader = {},
  disclosures = [disclosure("family_name", "Neslo")],
  kbPayload = {},
} = {}) {
  const issuerKey = await jose.importJWK(issuerPrivateJwk, issuerHeader.alg || "ES256");
  const now = Math.floor(Date.now() / 1000);
  const sdDigests = disclosures.map(disclosureDigest);
  const issuerJwt = await new jose.SignJWT({
    iss: "https://issuer.example",
    iat: now,
    exp: now + 300,
    vct: "test",
    cnf: { jwk: holderPublicJwk },
    _sd_alg: "sha-256",
    _sd: sdDigests,
    ...issuerPayload,
  })
    .setProtectedHeader({ alg: "ES256", typ: "dc+sd-jwt", kid: "issuer-key", ...issuerHeader })
    .sign(issuerKey);

  const holderKey = await jose.importJWK(holderPrivateJwk, "ES256");
  const kbJwt = await new jose.SignJWT({
    nonce: "nonce-1",
    aud: "x509_san_dns:verifier.example",
    iat: now,
    sd_hash: createHash("sha256").update(`${issuerJwt}~${disclosures.join("~")}~`, "ascii").digest("base64url"),
    ...kbPayload,
  })
    .setProtectedHeader({ alg: "ES256", typ: "kb+jwt" })
    .sign(holderKey);

  return `${issuerJwt}~${disclosures.join("~")}~${kbJwt}`;
}

function buildMdocB64ForTests(docType, namespace = null, claims = {}) {
  const nameSpaceItems = Object.entries(claims).map(([elementIdentifier, elementValue]) =>
    encode({ elementIdentifier, elementValue }),
  );
  return Buffer.from(
    encode({
      version: "1.0",
      documents: [
        {
          docType,
          issuerSigned: {
            nameSpaces: namespace ? { [namespace]: nameSpaceItems } : {},
            issuerAuth: new Uint8Array([1]),
          },
          deviceSigned: { nameSpaces: {}, deviceAuth: {} },
        },
      ],
    }),
  ).toString("base64url");
}

describe("CS-02 verifier response validation (Phase 4)", () => {
  it("validates the top-level direct_post.jwt response object", () => {
    const payload = validateCs02EncryptedAuthorizationResponse(
      { vp_token: { credential: "value" }, state: "state-1" },
      { state: "state-1" },
    );
    expect(payload.state).to.equal("state-1");
    expect(() => validateCs02EncryptedAuthorizationResponse(
      { vp_token: "token" },
      { state: "state-1" },
    )).to.throw(Cs02VerifierResponseError, /include state/);
    expect(() => validateCs02EncryptedAuthorizationResponse(
      { vp_token: "token", state: "wrong" },
      { state: "state-1" },
    )).to.throw(Cs02VerifierResponseError, /State mismatch/);
  });

  it("binds JWE headers to a session-selected encryption key when present", () => {
    const key = { kid: "session-enc", alg: "ECDH-ES+A256KW", use: "enc" };
    expect(() => validateCs02JweResponseHeader(
      { alg: key.alg, enc: "A256GCM", kid: key.kid },
      { encrypted_response_alg_values_supported: [key.alg], encrypted_response_enc_values_supported: ["A256GCM"] },
      key,
    )).to.not.throw();
    expect(() => validateCs02JweResponseHeader(
      { alg: key.alg, enc: "A256GCM", kid: "other" },
      { encrypted_response_alg_values_supported: [key.alg], encrypted_response_enc_values_supported: ["A256GCM"] },
      key,
    )).to.throw(Cs02VerifierResponseError, /session-selected/);
  });

  it("rejects bare vp_token when session expects direct_post.jwt", () => {
    expect(() =>
      validateCs02ResponseSubmission(
        { vp_token: "abc", state: "s1" },
        { response_mode: "direct_post.jwt", state: "s1" },
        { strict: true },
      ),
    ).to.throw(Cs02VerifierResponseError);
  });

  it("requires string response and state parameters for direct_post modes", () => {
    expect(() => validateCs02ResponseSubmission(
      { response: { encrypted: true } },
      { response_mode: "direct_post.jwt" },
      { strict: true },
    )).to.throw(Cs02VerifierResponseError, /response parameter/);
    expect(() => validateCs02ResponseSubmission(
      { response: "not-a-jwe" },
      { response_mode: "direct_post.jwt" },
      { strict: true },
    )).to.throw(Cs02VerifierResponseError, /compact JWE/);
    expect(() => validateCs02ResponseSubmission(
      { vp_token: "token", state: 42 },
      { response_mode: "direct_post" },
      { strict: true },
    )).to.throw(Cs02VerifierResponseError, /state/);
  });


  it("rejects response-only submission when session expects direct_post", () => {
    expect(() =>
      validateCs02ResponseSubmission(
        { response: "jwt.compact.value" },
        { response_mode: "direct_post", state: "s1" },
        { strict: true },
      ),
    ).to.throw(Cs02VerifierResponseError);
  });

  it("surfaces wallet-reported protocol errors", () => {
    const result = validateCs02ResponseSubmission(
      { error: "access_denied", error_description: "User declined" },
      { response_mode: "direct_post" },
      { strict: true },
    );
    expect(result.walletError.error).to.equal("access_denied");
    expect(result.walletError.error_description).to.equal("User declined");
  });

  it("normalizes unknown wallet errors to access_denied", () => {
    const result = validateCs02ResponseSubmission(
      { error: "wallet_specific_error", error_description: "cancelled" },
      { response_mode: "direct_post", state: "s1" },
      { strict: true },
    );
    expect(result.walletError).to.include({ error: "access_denied", error_description: "cancelled" });
  });

  it("rejects unknown DCQL credential ids in strict mode", () => {
    expect(() =>
      validateCs02DcqlVpTokenResponse(
        { cmwallet: "eyJ...", unknown: "eyJ..." },
        sampleDcqlQuery(),
        { strict: true },
      ),
    ).to.throw(Cs02VerifierResponseError, /Unknown DCQL credential id/);
  });

  it("rejects missing required DCQL credential ids in strict mode", () => {
    expect(() =>
      validateCs02DcqlVpTokenResponse(
        { cmwallet: "eyJ..." },
        sampleDcqlQuery(),
        { strict: true },
      ),
    ).to.throw(Cs02VerifierResponseError, /missing required credential id/);
  });

  it("accepts credential_sets satisfied options instead of all credential ids", () => {
    const vpToken = validateCs02DcqlVpTokenResponse(
      { "mdoc-id": ["mdoc-data"] },
      sampleDcqlQuery({
        credential_sets: [{ required: true, options: [["mdoc-id"], ["cmwallet"]] }],
      }),
      { strict: true },
    );
    expect(vpToken).to.deep.equal({ "mdoc-id": ["mdoc-data"] });
  });

  it("rejects empty credential arrays", () => {
    expect(() =>
      validateCs02DcqlVpTokenResponse(
        { cmwallet: [], "mdoc-id": "mdoc-data" },
        sampleDcqlQuery({
          credential_sets: [{ required: true, options: [["cmwallet", "mdoc-id"]] }],
        }),
        { strict: true },
      ),
    ).to.throw(Cs02VerifierResponseError, /empty array/);
  });

  it("rejects a bare string DCQL vp_token entry when multiple is omitted", () => {
    expect(() =>
      validateCs02DcqlVpTokenResponse(
        { cmwallet: ["eyJ..."], "mdoc-id": "mdoc-data" },
        sampleDcqlQuery({
          credential_sets: [{ required: true, options: [["cmwallet", "mdoc-id"]] }],
        }),
        { strict: true },
      ),
    ).to.throw(Cs02VerifierResponseError, /must be an array of one presentation/);
  });

  it("rejects multiple presentations when multiple=false", () => {
    expect(() =>
      validateCs02DcqlVpTokenResponse(
        { cmwallet: ["one", "two"], "mdoc-id": "mdoc-data" },
        sampleDcqlQuery({
          credential_sets: [{ required: true, options: [["cmwallet", "mdoc-id"]] }],
        }),
        { strict: true },
      ),
    ).to.throw(Cs02VerifierResponseError, /multiple presentations/);
  });

  it("accepts arrays when multiple=true", () => {
    const vpToken = validateCs02DcqlVpTokenResponse(
      { cmwallet: ["one", "two"], "mdoc-id": ["mdoc-data"] },
      sampleDcqlQuery({
        credentials: [
          { id: "cmwallet", format: "dc+sd-jwt", multiple: true, meta: { vct_values: ["test"] } },
          { id: "mdoc-id", format: "mso_mdoc", meta: { doctype_value: "test" } },
        ],
        credential_sets: [{ required: true, options: [["cmwallet", "mdoc-id"]] }],
      }),
      { strict: true },
    );
    expect(vpToken.cmwallet).to.deep.equal(["one", "two"]);
  });

  it("rejects unrelated credential ids when a required credential_set option is satisfied", () => {
    expect(() =>
      validateCs02DcqlVpTokenResponse(
        { cmwallet: "eyJ...", "mdoc-id": "mdoc-data" },
        sampleDcqlQuery({
          credential_sets: [{ required: true, options: [["cmwallet"]] }],
        }),
        { strict: true },
      ),
    ).to.throw(Cs02VerifierResponseError, /Unexpected DCQL credential id/);
  });

  it("validates JWE header alg, enc, and kid against metadata", () => {
    expect(() =>
      validateCs02JweResponseHeader(
        { alg: "RSA-OAEP-999", enc: "A256GCM", kid: "enc-1" },
        {
          authorization_encrypted_response_alg: "ECDH-ES+A256KW",
          authorization_encrypted_response_enc: "A256GCM",
        },
      ),
    ).to.throw(Cs02VerifierResponseError, /Unsupported JWE alg/);
  });

  it("requires the JWE header to match the selected verifier encryption JWK", () => {
    const metadata = {
      jwks: {
        keys: [{
          kty: "EC",
          crv: "P-256",
          use: "enc",
          kid: "enc-1",
          alg: "ECDH-ES+A256KW",
        }],
      },
      encrypted_response_alg_values_supported: ["ECDH-ES", "ECDH-ES+A256KW"],
      encrypted_response_enc_values_supported: ["A256GCM"],
    };
    expect(() => validateCs02JweResponseHeader(
      { alg: "ECDH-ES", enc: "A256GCM", kid: "enc-1" },
      metadata,
    )).to.throw(Cs02VerifierResponseError, /selected verifier encryption JWK/);
    expect(() => validateCs02JweResponseHeader(
      { alg: "ECDH-ES+A256KW", enc: "A256GCM", kid: "unknown" },
      metadata,
    )).to.throw(Cs02VerifierResponseError, /does not identify/);
  });

  it("requires kb+jwt typ in strict key-binding validation", () => {
    expect(() =>
      validateCs02KeyBindingJwtClaims({
        kbHeader: { typ: "JWT", alg: "ES256" },
        kbPayload: {
          nonce: "n1",
          aud: "client",
          iat: Math.floor(Date.now() / 1000),
          sd_hash: "abc",
        },
        sessionNonce: "n1",
        clientId: "client",
        options: { strict: true },
      }),
    ).to.throw(Cs02VerifierResponseError, /typ kb\+jwt/);
  });

  it("binds requested transaction_data hashes in the KB-JWT", () => {
    const encoded = Buffer.from(JSON.stringify({ type: "payment_data", amount: 10 }), "utf8").toString("base64url");
    const hash = createHash("sha256").update(encoded, "utf8").digest("base64url");
    const decodedByteHash = createHash("sha256").update(Buffer.from(encoded, "base64url")).digest("base64url");
    expect(() => validateCs02KeyBindingJwtClaims({
      kbHeader: { typ: "kb+jwt", alg: "ES256" },
      kbPayload: {
        nonce: "n1", aud: "client", iat: Math.floor(Date.now() / 1000), sd_hash: "abc",
        transaction_data_hashes_alg: "sha-256", transaction_data_hashes: [hash],
      },
      sessionNonce: "n1", clientId: "client", transactionData: [encoded], options: { strict: true },
    })).not.to.throw();
    expect(() => validateCs02KeyBindingJwtClaims({
      kbHeader: { typ: "kb+jwt", alg: "ES256" },
      kbPayload: {
        nonce: "n1", aud: "client", iat: Math.floor(Date.now() / 1000), sd_hash: "abc",
        transaction_data_hashes_alg: "sha-256", transaction_data_hashes: [decodedByteHash],
      },
      sessionNonce: "n1", clientId: "client", transactionData: [encoded], options: { strict: true },
    })).to.throw(/transaction_data_hashes/);
    expect(() => validateCs02KeyBindingJwtClaims({
      kbHeader: { typ: "kb+jwt", alg: "ES256" },
      kbPayload: {
        nonce: "n1", aud: "client", iat: Math.floor(Date.now() / 1000), sd_hash: "abc",
        transaction_data_hashes_alg: "sha-256", transaction_data_hashes: ["wrong"],
      },
      sessionNonce: "n1", clientId: "client", transactionData: [encoded], options: { strict: true },
    })).to.throw(/transaction_data_hashes/);
  });

  it("skips KB-JWT transaction_data_hashes checks when WALTID_DEMO is enabled", () => {
    const encoded = Buffer.from(JSON.stringify({ type: "payment_data", amount: 10 }), "utf8").toString("base64url");
    const claims = {
      kbHeader: { typ: "kb+jwt", alg: "ES256" },
      kbPayload: {
        nonce: "n1", aud: "client", iat: Math.floor(Date.now() / 1000), sd_hash: "abc",
      },
      sessionNonce: "n1",
      clientId: "client",
      transactionData: [encoded],
    };
    expect(() => validateCs02KeyBindingJwtClaims({
      ...claims,
      options: { strict: true },
    })).to.throw(/transaction_data_hashes/);
    expect(() => validateCs02KeyBindingJwtClaims({
      ...claims,
      options: { strict: true, waltidDemo: true },
    })).not.to.throw();
  });

  it("verifies outer response JWT signature and aud/state claims", async () => {
    const { privateKey, publicKey } = await jose.generateKeyPair("ES256", { extractable: true });
    const privateJwk = await jose.exportJWK(privateKey);
    const publicJwk = await jose.exportJWK(publicKey);

    const jwt = await signResponseJwt(
      {
        vp_token: "presentation",
        iss: "wallet",
        aud: "x509_san_dns:example.com",
        state: "state-1",
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 300,
      },
      privateJwk,
      { jwk: publicJwk },
    );

    const verified = await verifyCs02OuterResponseJwt(jwt, {
      clientId: "x509_san_dns:example.com",
      state: "state-1",
    });

    expect(verified.payload.vp_token).to.equal("presentation");
  });

  it("rejects outer response JWT with invalid signature", async () => {
    const holder = await jose.generateKeyPair("ES256", { extractable: true });
    const other = await jose.generateKeyPair("ES256", { extractable: true });
    const privateJwk = await jose.exportJWK(holder.privateKey);
    const otherPublicJwk = await jose.exportJWK(other.publicKey);

    const jwt = await signResponseJwt(
      {
        vp_token: "presentation",
        iss: "wallet",
        aud: "client",
        state: "state-1",
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 300,
      },
      privateJwk,
      { jwk: otherPublicJwk },
    );

    try {
      await verifyCs02OuterResponseJwt(jwt, { clientId: "client", state: "state-1" });
      expect.fail("expected invalid signature rejection");
    } catch (error) {
      expect(error).to.be.instanceOf(Cs02VerifierResponseError);
      expect(error.errorCode).to.equal("invalid_response");
    }
  });

  it("rejects outer response JWT with wrong aud", async () => {
    const { privateKey, publicKey } = await jose.generateKeyPair("ES256", { extractable: true });
    const privateJwk = await jose.exportJWK(privateKey);
    const publicJwk = await jose.exportJWK(publicKey);

    const jwt = await signResponseJwt(
      {
        vp_token: "presentation",
        iss: "wallet",
        aud: "wrong-client",
        state: "state-1",
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 300,
      },
      privateJwk,
      { jwk: publicJwk },
    );

    try {
      await verifyCs02OuterResponseJwt(jwt, { clientId: "expected-client", state: "state-1" });
      expect.fail("expected aud mismatch rejection");
    } catch (error) {
      expect(error).to.be.instanceOf(Cs02VerifierResponseError);
      expect(error.errorCode).to.equal("invalid_audience");
    }
  });

  it("rejects outer response JWT missing required aud", async () => {
    const { privateKey, publicKey } = await jose.generateKeyPair("ES256", { extractable: true });
    const privateJwk = await jose.exportJWK(privateKey);
    const publicJwk = await jose.exportJWK(publicKey);

    const jwt = await signResponseJwt(
      {
        vp_token: "presentation",
        iss: "wallet",
        state: "state-1",
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 300,
      },
      privateJwk,
      { jwk: publicJwk },
    );

    try {
      await verifyCs02OuterResponseJwt(jwt, { clientId: "expected-client", state: "state-1" });
      expect.fail("expected missing aud rejection");
    } catch (error) {
      expect(error).to.be.instanceOf(Cs02VerifierResponseError);
      expect(error.errorCode).to.equal("invalid_audience");
    }
  });

  it("rejects kb-jwt missing aud when verifier client_id is known", () => {
    expect(() =>
      validateCs02KeyBindingJwtClaims({
        kbHeader: { typ: "kb+jwt", alg: "ES256" },
        kbPayload: {
          nonce: "n1",
          iat: Math.floor(Date.now() / 1000),
          sd_hash: "abc",
        },
        sessionNonce: "n1",
        clientId: "client",
        options: { strict: true },
      }),
    ).to.throw(Cs02VerifierResponseError, /missing aud/);
  });

  describe("SD-JWT-VC issuer authenticity (Phase D)", () => {
    async function keyMaterial() {
      const issuer = await jose.generateKeyPair("ES256", { extractable: true });
      const holder = await jose.generateKeyPair("ES256", { extractable: true });
      return {
        issuerPrivateJwk: await jose.exportJWK(issuer.privateKey),
        issuerPublicJwk: await jose.exportJWK(issuer.publicKey),
        holderPrivateJwk: await jose.exportJWK(holder.privateKey),
        holderPublicJwk: await jose.exportJWK(holder.publicKey),
      };
    }

    it("rejects a signed non-qualified SCA-User presentation without a local issuer registration", async () => {
      const keys = await keyMaterial();
      const vct = "https://webuildconsortium.eu/sca/sca-user/1.0";
      const sdJwt = await buildSdJwtPresentation({ ...keys, issuerPayload: { vct, attestation_legal_category: "non-qualified-EAA" } });
      let caught;
      try {
        await validateCs02SdJwtPresentation({ sdJwt, sessionNonce: "nonce-1", clientId: "x509_san_dns:verifier.example",
          credQuery: { id: "sca", format: "dc+sd-jwt", meta: { vct_values: [vct] }, claims: [{ path: ["family_name"] }] },
          context: { session: { trustPolicy: { mode: "webuild", profile: "webuild-wp4-pilot" } } },
          options: { strict: true, issuerVerificationJwk: keys.issuerPublicJwk },
        });
      } catch (error) { caught = error; }
      expect(caught).to.be.instanceOf(Cs02VerifierResponseError);
      expect(caught.trustDecision?.reasonCode).to.equal("RULEBOOK_ISSUER_NOT_AUTHORIZED");
      expect(caught.trustDecision?.evidence.issuerAuthorization).to.equal("not_checked");
    });

    it("accepts a valid issuer signature and matching cnf.jwk when local issuer key material is available", async () => {
      const keys = await keyMaterial();
      const sdJwt = await buildSdJwtPresentation(keys);

      const result = await validateCs02SdJwtPresentation({
        sdJwt,
        sessionNonce: "nonce-1",
        clientId: "x509_san_dns:verifier.example",
        credQuery: {
          id: "cmwallet",
          format: "dc+sd-jwt",
          meta: { vct_values: ["test"] },
          claims: [{ path: ["family_name"] }],
        },
        options: {
          strict: true,
          issuerVerificationJwk: keys.issuerPublicJwk,
          rejectUnsolicitedDisclosures: true,
        },
      });

      expect(result.ok).to.equal(true);
      expect(result.issuerAuthenticity.issuerSignature).to.include({
        verified: true,
        enforced: true,
        placeholder: false,
      });
      expect(result.issuerTrust).to.include({ placeholder: true });
      expect(result.issuerAuthenticity.claims.family_name).to.equal("Neslo");
      expect(result.credentialStatus).to.include({
        statusState: "absent",
        enforced: false,
      });
    });

    it("rejects a wrong key-binding nonce after accepting a matched valid presentation", async () => {
      const keys = await keyMaterial();
      const args = { sessionNonce:"nonce-1", clientId:"x509_san_dns:verifier.example",
        credQuery:{id:"cmwallet",format:"dc+sd-jwt",meta:{vct_values:["test"]},claims:[{path:["family_name"]}]},
        options:{strict:true,issuerVerificationJwk:keys.issuerPublicJwk,rejectUnsolicitedDisclosures:true} };
      expect((await validateCs02SdJwtPresentation({...args,sdJwt:await buildSdJwtPresentation(keys)})).ok).to.equal(true);
      let failure;
      try { await validateCs02SdJwtPresentation({...args,sdJwt:await buildSdJwtPresentation({...keys,kbPayload:{nonce:"other-nonce"}})}); }
      catch (error) { failure=error; }
      expect(failure).to.be.instanceOf(Cs02VerifierResponseError);
      expect(failure.message).to.match(/nonce/i);
    });

    it("rejects an invalid key-binding signature after accepting a matched valid presentation", async () => {
      const keys = await keyMaterial();
      const other = await jose.generateKeyPair("ES256",{extractable:true});
      const args = { sessionNonce:"nonce-1", clientId:"x509_san_dns:verifier.example",
        credQuery:{id:"cmwallet",format:"dc+sd-jwt",meta:{vct_values:["test"]},claims:[{path:["family_name"]}]},
        options:{strict:true,issuerVerificationJwk:keys.issuerPublicJwk,rejectUnsolicitedDisclosures:true} };
      expect((await validateCs02SdJwtPresentation({...args,sdJwt:await buildSdJwtPresentation(keys)})).ok).to.equal(true);
      let failure;
      try { await validateCs02SdJwtPresentation({...args,sdJwt:await buildSdJwtPresentation({...keys,holderPrivateJwk:await jose.exportJWK(other.privateKey)})}); }
      catch (error) { failure=error; }
      expect(failure).to.be.instanceOf(Cs02VerifierResponseError);
      expect(failure.message).to.match(/signature|key.binding/i);
    });

    for (const fault of ["wrong-nonce", "invalid-signature"]) {
      it(`rejects ${fault} inside a valid encrypted response after a matching control`, async () => {
        const keys = await keyMaterial();
        const other = await jose.generateKeyPair("ES256",{extractable:true});
        const encryption = await jose.generateKeyPair("ECDH-ES",{crv:"P-256"});
        const encryptionJwk = {...await jose.exportJWK(encryption.publicKey), kid:"enc-1", use:"enc", alg:"ECDH-ES"};
        const session = {response_mode:"direct_post.jwt",state:"state-1",nonce:"nonce-1",client_id:"x509_san_dns:verifier.example",encryption_key:encryptionJwk};
        const credQuery = {id:"cmwallet",format:"dc+sd-jwt",meta:{vct_values:["test"]},claims:[{path:["family_name"]}]};
        const query = {credentials:[credQuery]};
        async function verify(presentation) {
          const response = await new jose.EncryptJWT({vp_token:{cmwallet:[presentation]},state:session.state})
            .setProtectedHeader({alg:"ECDH-ES",enc:"A256GCM",kid:"enc-1"}).encrypt(encryption.publicKey);
          const body = {response};
          validateCs02ResponseSubmission(body,session,{strict:true});
          const unwrapped = await unwrapOpenid4VpAuthorizationResponse(body,session,{strict:true,
            loadDecryptionKey:()=>encryption.privateKey,
            decrypt:async (jwe,key) => (await jose.jwtDecrypt(jwe,key)).payload});
          const token = validateCs02DcqlVpTokenResponse(unwrapped.vp_token,query,{strict:true});
          return validateCs02SdJwtEntriesInVpToken(token,query,{session,computeSdHash:token => {
            const parts=token.split("~"); parts.pop();
            return createHash("sha256").update(parts.join("~")+"~","ascii").digest("base64url");
          }},{strict:true,issuerVerificationJwk:keys.issuerPublicJwk,rejectUnsolicitedDisclosures:true});
        }
        expect(await verify(await buildSdJwtPresentation(keys))).to.have.length(1);
        const changes = fault === "wrong-nonce" ? {kbPayload:{nonce:"other-nonce"}} : {holderPrivateJwk:await jose.exportJWK(other.privateKey)};
        let failure;
        try { await verify(await buildSdJwtPresentation({...keys,...changes})); } catch(error) { failure=error; }
        expect(failure).to.be.instanceOf(Cs02VerifierResponseError);
        expect(failure.errorCode).to.equal(fault === "wrong-nonce" ? "invalid_nonce" : "invalid_key_binding_jwt");
      });
    }

    it("rejects an unexpired SD-JWT presentation whose status bit is INVALID", async () => {
      const keys = await keyMaterial();
      const uri = "https://issuer.example/status-lists/credentials/list-1";
      const issuerPrivateKey = await jose.importJWK(keys.issuerPrivateJwk, "ES256");
      const token = await signStatusListToken({
        privateKey: issuerPrivateKey,
        uri,
        statuses: [0, 0, 0, 1],
        ttl: 120,
      });
      installStatusListTestHooks({ fetchImpl: stubStatusListFetch(token) });
      const sdJwt = await buildSdJwtPresentation({
        ...keys,
        issuerPayload: {
          status: { status_list: { idx: 3, uri } },
        },
      });

      try {
        await validateCs02SdJwtPresentation({
          sdJwt,
          sessionNonce: "nonce-1",
          clientId: "x509_san_dns:verifier.example",
          credQuery: {
            id: "cmwallet",
            format: "dc+sd-jwt",
            meta: { vct_values: ["test"] },
            claims: [{ path: ["family_name"] }],
          },
          options: {
            strict: true,
            issuerVerificationJwk: keys.issuerPublicJwk,
          },
        });
        expect.fail("expected a revoked credential to be rejected");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02VerifierResponseError);
        expect(error.errorCode).to.equal("invalid_credential");
        expect(error.statusState).to.equal("revoked");
      } finally {
        resetCredentialStatusCacheForTests();
        resetStatusListTestHooks();
      }
    });

    it("accepts an SD-JWT presentation whose status bit is VALID", async () => {
      const keys = await keyMaterial();
      const uri = "https://issuer.example/status-lists/credentials/list-valid";
      const issuerPrivateKey = await jose.importJWK(keys.issuerPrivateJwk, "ES256");
      const token = await signStatusListToken({
        privateKey: issuerPrivateKey,
        uri,
        statuses: Array.from({ length: 8 }, () => 0),
        ttl: 120,
      });
      installStatusListTestHooks({ fetchImpl: stubStatusListFetch(token) });
      const sdJwt = await buildSdJwtPresentation({
        ...keys,
        issuerPayload: {
          status: { status_list: { idx: 7, uri } },
        },
      });

      try {
        const result = await validateCs02SdJwtPresentation({
          sdJwt,
          sessionNonce: "nonce-1",
          clientId: "x509_san_dns:verifier.example",
          credQuery: {
            id: "cmwallet",
            format: "dc+sd-jwt",
            meta: { vct_values: ["test"] },
            claims: [{ path: ["family_name"] }],
          },
          options: {
            strict: true,
            issuerVerificationJwk: keys.issuerPublicJwk,
            trustPolicyOptions: { strictStatus: false, hasTrustRegistry: false },
          },
        });

        expect(result.credentialStatus).to.include({
          statusState: "valid",
          enforced: true,
          idx: 7,
          fromCache: false,
        });
        expect(result.credentialStatus.trustPolicy).to.deep.equal({
          hasTrustRegistry: false,
          strictStatus: false,
        });
      } finally {
        resetCredentialStatusCacheForTests();
        resetStatusListTestHooks();
      }
    });

    it("rejects an SD-JWT presentation with an incomplete status claim", async () => {
      const keys = await keyMaterial();
      const sdJwt = await buildSdJwtPresentation({
        ...keys,
        issuerPayload: { status: { status_type: "revocation" } },
      });

      try {
        await validateCs02SdJwtPresentation({
          sdJwt,
          sessionNonce: "nonce-1",
          clientId: "x509_san_dns:verifier.example",
          credQuery: {
            id: "cmwallet",
            format: "dc+sd-jwt",
            meta: { vct_values: ["test"] },
            claims: [{ path: ["family_name"] }],
          },
          options: {
            strict: true,
            issuerVerificationJwk: keys.issuerPublicJwk,
          },
        });
        expect.fail("expected an incomplete status claim to be rejected");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02VerifierResponseError);
        expect(error.errorCode).to.equal("invalid_credential");
        expect(error.message).to.match(/missing status_list/);
      }
    });

    it("rejects missing status through the verifier SD-JWT path when strict status is enabled", async () => {
      const keys = await keyMaterial();
      const sdJwt = await buildSdJwtPresentation(keys);

      try {
        await validateCs02SdJwtPresentation({
          sdJwt,
          sessionNonce: "nonce-1",
          clientId: "x509_san_dns:verifier.example",
          credQuery: {
            id: "cmwallet",
            format: "dc+sd-jwt",
            meta: { vct_values: ["test"] },
            claims: [{ path: ["family_name"] }],
          },
          options: {
            strict: true,
            issuerVerificationJwk: keys.issuerPublicJwk,
            trustPolicyOptions: { strictStatus: true, hasTrustRegistry: false },
          },
        });
        expect.fail("expected strict missing status rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02VerifierResponseError);
        expect(error.message).to.match(/missing required status/);
      }
    });

    it("rejects SD-JWT with invalid issuer signature when a local issuer key is available", async () => {
      const keys = await keyMaterial();
      const otherIssuer = await jose.generateKeyPair("ES256", { extractable: true });
      const otherIssuerPublicJwk = await jose.exportJWK(otherIssuer.publicKey);
      const sdJwt = await buildSdJwtPresentation(keys);

      try {
        await validateCs02SdJwtIssuerAuthenticity({
          sdJwt,
          credQuery: { meta: { vct_values: ["test"] }, claims: [{ path: ["family_name"] }] },
          options: { strict: true, issuerVerificationJwk: otherIssuerPublicJwk },
        });
        expect.fail("expected issuer signature rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02VerifierResponseError);
        expect(error.message).to.match(/issuer signature/);
      }
    });

    it("checks issuer signature before disclosure reconstruction when issuer key is available", async () => {
      const keys = await keyMaterial();
      const otherIssuer = await jose.generateKeyPair("ES256", { extractable: true });
      const otherIssuerPublicJwk = await jose.exportJWK(otherIssuer.publicKey);
      const sdJwt = await buildSdJwtPresentation({
        ...keys,
        issuerPayload: { _sd: ["not-the-real-disclosure-digest"] },
      });

      try {
        await validateCs02SdJwtIssuerAuthenticity({
          sdJwt,
          options: { strict: true, issuerVerificationJwk: otherIssuerPublicJwk },
        });
        expect.fail("expected issuer signature rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02VerifierResponseError);
        expect(error.message).to.match(/issuer signature/);
      }
    });

    it("rejects SD-JWT with unsupported issuer alg", async () => {
      const keys = await keyMaterial();
      const sdJwt = await buildSdJwtPresentation(keys);
      const [issuerJwt, ...tail] = sdJwt.split("~");
      const [, payload, signature] = issuerJwt.split(".");
      const tampered = `${b64Json({ alg: "none", typ: "dc+sd-jwt" })}.${payload}.${signature}~${tail.join("~")}`;

      try {
        await validateCs02SdJwtIssuerAuthenticity({
          sdJwt: tampered,
          options: { strict: true, issuerVerificationJwk: keys.issuerPublicJwk },
        });
        expect.fail("expected unsupported alg rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02VerifierResponseError);
        expect(error.message).to.match(/supported alg/);
      }
    });

    it("rejects SD-JWT missing cnf.jwk when holder binding is required", async () => {
      const keys = await keyMaterial();
      const sdJwt = await buildSdJwtPresentation({
        ...keys,
        issuerPayload: { cnf: undefined },
      });

      try {
        await validateCs02SdJwtIssuerAuthenticity({
          sdJwt,
          options: { strict: true, issuerVerificationJwk: keys.issuerPublicJwk },
        });
        expect.fail("expected missing cnf.jwk rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02VerifierResponseError);
        expect(error.message).to.match(/cnf\.jwk/);
      }
    });

    it("returns an explicit issuer-signature placeholder when no issuer key source exists", async () => {
      const keys = await keyMaterial();
      const sdJwt = await buildSdJwtPresentation(keys);

      const result = await validateCs02SdJwtIssuerAuthenticity({
        sdJwt,
        credQuery: { meta: { vct_values: ["test"] }, claims: [{ path: ["family_name"] }] },
        options: { strict: true },
      });

      expect(result.issuerSignature).to.include({
        verified: false,
        enforced: false,
        placeholder: true,
      });
    });

    it("rejects presented disclosures that do not reconstruct against the issuer payload", async () => {
      const keys = await keyMaterial();
      const sdJwt = await buildSdJwtPresentation({
        ...keys,
        issuerPayload: { _sd: ["not-the-real-disclosure-digest"] },
      });

      try {
        await validateCs02SdJwtIssuerAuthenticity({
          sdJwt,
          options: { strict: true, issuerVerificationJwk: keys.issuerPublicJwk },
        });
        expect.fail("expected disclosure digest rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02VerifierResponseError);
        expect(error.message).to.match(/disclosure digest/);
      }
    });

    it("rejects missing requested claims after disclosure reconstruction", async () => {
      const keys = await keyMaterial();
      const sdJwt = await buildSdJwtPresentation(keys);

      try {
        await validateCs02SdJwtIssuerAuthenticity({
          sdJwt,
          credQuery: { claims: [{ path: ["given_name"] }] },
          options: { strict: true, issuerVerificationJwk: keys.issuerPublicJwk },
        });
        expect.fail("expected missing requested claim rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02VerifierResponseError);
        expect(error.message).to.match(/missing requested claim path/);
      }
    });

    it("rejects unsolicited disclosures in strict mode", async () => {
      const keys = await keyMaterial();
      const sdJwt = await buildSdJwtPresentation({
        ...keys,
        disclosures: [disclosure("family_name", "Neslo"), disclosure("given_name", "Alice")],
      });

      try {
        await validateCs02SdJwtIssuerAuthenticity({
          sdJwt,
          credQuery: { claims: [{ path: ["family_name"] }] },
          options: { strict: true, issuerVerificationJwk: keys.issuerPublicJwk },
        });
        expect.fail("expected unsolicited disclosure rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02VerifierResponseError);
        expect(error.message).to.match(/unsolicited disclosed claim/);
      }
    });

    it("allows all disclosures when DCQL omits claims", async () => {
      const keys = await keyMaterial();
      const sdJwt = await buildSdJwtPresentation({
        ...keys,
        disclosures: [disclosure("family_name", "Neslo"), disclosure("given_name", "Alice")],
      });

      const result = await validateCs02SdJwtIssuerAuthenticity({
        sdJwt,
        credQuery: { meta: { vct_values: ["test"] } },
        options: { strict: true, issuerVerificationJwk: keys.issuerPublicJwk },
      });
      expect(result.claims.family_name).to.equal("Neslo");
      expect(result.claims.given_name).to.equal("Alice");
    });

    it("accepts nested SD-JWT claim paths when a disclosed object satisfies them", async () => {
      const keys = await keyMaterial();
      const addressDisclosure = disclosure("address", { locality: "Athens", country: "GR" });
      const sdJwt = await buildSdJwtPresentation({
        ...keys,
        disclosures: [addressDisclosure],
      });

      const result = await validateCs02SdJwtIssuerAuthenticity({
        sdJwt,
        credQuery: { claims: [{ path: ["address", "locality"] }] },
        options: { strict: true, issuerVerificationJwk: keys.issuerPublicJwk },
      });

      expect(result.ok).to.equal(true);
      expect(result.claims.address.locality).to.equal("Athens");
    });

    it("accepts nested SD-JWT paths backed by dotted disclosure keys", async () => {
      const keys = await keyMaterial();
      const schemeDisclosure = disclosure("identifier.schemeID", "European Student Identifier");
      const sdJwt = await buildSdJwtPresentation({
        ...keys,
        disclosures: [schemeDisclosure],
      });

      const result = await validateCs02SdJwtIssuerAuthenticity({
        sdJwt,
        credQuery: { claims: [{ path: ["identifier", "schemeID"], values: ["European Student Identifier"] }] },
        options: { strict: true, issuerVerificationJwk: keys.issuerPublicJwk },
      });

      expect(result.ok).to.equal(true);
    });

    it("accepts supported DCQL claim values constraints when the disclosed SD-JWT claim matches", async () => {
      const keys = await keyMaterial();
      const sdJwt = await buildSdJwtPresentation(keys);

      const result = await validateCs02SdJwtIssuerAuthenticity({
        sdJwt,
        credQuery: { claims: [{ path: ["family_name"], values: ["Neslo"] }] },
        options: { strict: true, issuerVerificationJwk: keys.issuerPublicJwk },
      });

      expect(result.ok).to.equal(true);
      expect(result.claims.family_name).to.equal("Neslo");
    });

    it("rejects wrong SD-JWT claim values in strict mode", async () => {
      const keys = await keyMaterial();
      const sdJwt = await buildSdJwtPresentation(keys);

      try {
        await validateCs02SdJwtIssuerAuthenticity({
          sdJwt,
          credQuery: { claims: [{ path: ["family_name"], values: ["Doe"] }] },
          options: { strict: true, issuerVerificationJwk: keys.issuerPublicJwk },
        });
        expect.fail("expected value mismatch rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02VerifierResponseError);
        expect(error.message).to.match(/does not satisfy requested DCQL values constraint/);
      }
    });

    it("rejects wrong vct for the requested DCQL credential", async () => {
      const keys = await keyMaterial();
      const sdJwt = await buildSdJwtPresentation(keys);

      try {
        await validateCs02SdJwtIssuerAuthenticity({
          sdJwt,
          credQuery: { meta: { vct_values: ["different-vct"] }, claims: [{ path: ["family_name"] }] },
          options: { strict: true, issuerVerificationJwk: keys.issuerPublicJwk },
        });
        expect.fail("expected vct rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02VerifierResponseError);
        expect(error.message).to.match(/vct/);
      }
    });

  });

  describe("mso_mdoc request constraints (Phase G)", () => {
    it("accepts mso_mdoc when doctype_value matches", () => {
      const result = validateCs02MdocPresentation({
        presentation: buildMdocB64ForTests("test"),
        credQuery: {
          id: "mdoc-id",
          format: "mso_mdoc",
          meta: { doctype_value: "test" },
        },
      });
      expect(result).to.include({ ok: true, doctype: "test" });
    });

    it("enforces mdoc trust from context.session only for opted-in sessions", async () => {
      const vpToken = { "mdoc-id": [buildMdocB64ForTests("test")] };
      const dcqlQuery = [{ id: "mdoc-id", format: "mso_mdoc", meta: { doctype_value: "test" } }];
      await validateCs02SdJwtEntriesInVpToken(
        vpToken,
        { credentials: dcqlQuery },
        { session: { nonce: "n", trustPolicy: { mode: "webuild", profile: "webuild-wp4-pilot" } } },
        { strict: true },
      ).then(
        () => expect.fail("Expected opted-in mdoc trust validation to reject missing issuer certificate evidence"),
        (error) => expect(error).to.be.instanceOf(Cs02VerifierResponseError),
      );

      const decisions = await validateCs02SdJwtEntriesInVpToken(
        vpToken,
        { credentials: dcqlQuery },
        { session: { nonce: "n" } },
        { strict: true },
      );
      expect(decisions).to.have.length(1);
      expect(decisions[0].trust).to.equal(null);

      await validateCs02SdJwtEntriesInVpToken(
        vpToken,
        { credentials: dcqlQuery },
        { session: { nonce: "n" } },
        { strict: true, session: { trustPolicy: { mode: "webuild", profile: "webuild-wp4-pilot" } } },
      ).then(
        () => expect.fail("Expected deprecated options.session to be rejected"),
        (error) => expect(error.message).to.match(/context\.session/),
      );
    });

    it("rejects wrong mso_mdoc doctype when requested by DCQL", () => {
      expect(() =>
        validateCs02MdocPresentation({
          presentation: buildMdocB64ForTests("wrong"),
          credQuery: {
            id: "mdoc-id",
            format: "mso_mdoc",
            meta: { doctype_value: "test" },
          },
        }),
      ).to.throw(Cs02VerifierResponseError, /doctype/);
    });

    it("accepts mso_mdoc when a requested nested claim path is present", () => {
      const result = validateCs02MdocPresentation({
        presentation: buildMdocB64ForTests(
          "test",
          "urn:eu.europa.ec.eudi:pid:1",
          { family_name: "Neslo" },
        ),
        credQuery: {
          id: "mdoc-id",
          format: "mso_mdoc",
          meta: { doctype_value: "test" },
          claims: [{ path: ["urn:eu.europa.ec.eudi:pid:1", "family_name"] }],
        },
      });
      expect(result.ok).to.equal(true);
    });

    it("rejects missing mso_mdoc claim paths requested by DCQL", () => {
      expect(() =>
        validateCs02MdocPresentation({
          presentation: buildMdocB64ForTests(
            "test",
            "urn:eu.europa.ec.eudi:pid:1",
            { given_name: "Alice" },
          ),
          credQuery: {
            id: "mdoc-id",
            format: "mso_mdoc",
            meta: { doctype_value: "test" },
            claims: [{ path: ["urn:eu.europa.ec.eudi:pid:1", "family_name"] }],
          },
        }),
      ).to.throw(Cs02VerifierResponseError, /missing requested claim path/);
    });

    it("rejects wrong mso_mdoc claim values when requested by DCQL", () => {
      expect(() =>
        validateCs02MdocPresentation({
          presentation: buildMdocB64ForTests(
            "test",
            "urn:eu.europa.ec.eudi:pid:1",
            { family_name: "Neslo" },
          ),
          credQuery: {
            id: "mdoc-id",
            format: "mso_mdoc",
            meta: { doctype_value: "test" },
            claims: [{ path: ["urn:eu.europa.ec.eudi:pid:1", "family_name"], values: ["Doe"] }],
          },
        }),
      ).to.throw(Cs02VerifierResponseError, /values constraint/);
    });

    it("accepts mso_mdoc when one DCQL claim_sets option is satisfied", () => {
      const result = validateCs02MdocPresentation({
        presentation: buildMdocB64ForTests(
          "test",
          "urn:eu.europa.ec.eudi:pid:1",
          { birth_date: "1990-01-01" },
        ),
        credQuery: {
          id: "mdoc-id",
          format: "mso_mdoc",
          meta: { doctype_value: "test" },
          claims: [
            { id: "family_name_claim", path: ["urn:eu.europa.ec.eudi:pid:1", "family_name"] },
            { id: "birth_date_claim", path: ["urn:eu.europa.ec.eudi:pid:1", "birth_date"] },
          ],
          claim_sets: [["family_name_claim"], ["birth_date_claim"]],
        },
      });
      expect(result.ok).to.equal(true);
    });
  });
});
