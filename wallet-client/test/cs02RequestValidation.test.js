import { verifierWrpacKeyPath } from "../../utils/keyMaterialPaths.js";
import { expect } from "chai";
import fs from "fs";
import path from "path";
import { X509Certificate } from "node:crypto";
import { pemCertificateChainToX5c } from "../src/lib/crypto.js";
import { SignJWT, importPKCS8, exportJWK, generateKeyPair } from "jose";
import {
  Cs02ValidationError,
  CS02_JAR_TYP,
  CS02_REQUEST_URI_CONTENT_TYPE,
  resolveCs02ValidationOptions,
  validateCs02DeepLink,
  validateCs02RequestUri,
  validateCs02RequestUriMethod,
  validateCs02RequestUriResponseContentType,
  validateCs02JarHeader,
  validateCs02JarPayload as validateJarPayload,
  validateCs02Nonce,
  validateCs02TransactionData,
  validateCs02ResponseUri,
  validateCs02ClientId,
  validateCs02DeepLinkClientIdConsistency,
  validateAndVerifyCs02AuthorizationRequest,
  verifyCs02JarSignature,
  fetchCs02AuthorizationRequestJwt,
  parseCs02ClientIdScheme,
  decodeJarParts,
} from "../src/lib/cs02RequestValidation.js";
import { OPENID4VP_CS02_URI } from "../src/lib/openid4vpUri.js";
import { WALLET_PROFILES } from "../src/lib/profile.js";
import { setCs02TrustPlaceholderRecorder } from "../../utils/cs02TrustPolicy.js";
import { CS03_X509_DCQL_FORMAT } from "../../utils/cs02VerifierRequest.js";
import {
  computeX509HashClientIdFromLeafCertBase64,
  dnsNamesFromCertificatePem,
} from "../../utils/cs02ClientIdBinding.js";

const ecKeyPath = path.join(process.cwd(), "x509EC", "ec_private_pkcs8.key");
const ecCertPath = path.join(process.cwd(), "x509EC", "client_certificate.crt");

function ecLeafCertBase64() {
  return pemCertificateChainToX5c(fs.readFileSync(ecCertPath, "utf8"))[0];
}

function strictX509HashClientId() {
  return computeX509HashClientIdFromLeafCertBase64(ecLeafCertBase64());
}

function cs03StrictOptions(overrides = {}) {
  return strictOptions({ allowCs03CredentialFormat: true, ...overrides });
}

function x509SanDnsClientIdFromEcCert() {
  const pem = fs.readFileSync(ecCertPath, "utf8");
  const dnsNames = dnsNamesFromCertificatePem(pem);
  const dns = dnsNames[0] || "dss.aegean.gr";
  return `x509_san_dns:${dns}`;
}

function cs03SanDnsJarPayload(overrides = {}) {
  const clientId = x509SanDnsClientIdFromEcCert();
  const dns = clientId.slice("x509_san_dns:".length);
  return baseJarPayload({
    client_id: clientId,
    response_uri: `https://${dns}/response`,
    dcql_query: {
      credentials: [{
        id: "signing-cert-01",
        format: CS03_X509_DCQL_FORMAT,
        meta: { certificatePolicies: ["0.4.0.2042.1"] },
      }],
    },
    ...overrides,
  });
}

function strictOptions(overrides = {}) {
  return {
    strict: true,
    allowCs03CredentialFormat: false,
    allowHttp: false,
    trustedX509ClientIds: [],
    walletAudiences: ["https://self-issued.me/v2"],
    requestMaxLifetimeSec: 300,
    clockSkewSec: 300,
    ...overrides,
  };
}

function baseJarPayload(overrides = {}) {
  const now = Math.floor(Date.now() / 1000);
  return {
    client_id: strictX509HashClientId(),
    nonce: "nonce-123",
    response_uri: "https://dss.aegean.gr/response",
    response_type: "vp_token",
    response_mode: "direct_post",
    state: "state-123",
    iat: now,
    exp: now + 120,
    aud: "https://self-issued.me/v2",
    dcql_query: {
      credentials: [{ id: "pid", format: "dc+sd-jwt", meta: { vct_values: ["example.v1"] } }],
    },
    ...overrides,
  };
}

function validateCs02JarPayload(payload, options, log, header = { iat: payload.iat }) {
  return validateJarPayload(payload, options, log, header);
}

async function signJar(payload, headerOverrides = {}, { includeX5c = true } = {}) {
  let privateKey;
  let header = {
    alg: "ES256",
    typ: CS02_JAR_TYP,
    iat: payload.iat,
    ...headerOverrides,
  };

  if (fs.existsSync(ecKeyPath)) {
    privateKey = await importPKCS8(fs.readFileSync(ecKeyPath, "utf8"), "ES256");
    if (includeX5c && !header.x5c && fs.existsSync(ecCertPath)) {
      const pem = fs.readFileSync(ecCertPath, "utf8");
      header = { ...header, x5c: pemCertificateChainToX5c(pem) };
    }
  } else {
    throw new Error("Missing x509EC test key material");
  }

  return new SignJWT(payload).setProtectedHeader(header).sign(privateKey);
}

describe("CS-02 wallet request validation (Phase 1)", () => {
  afterEach(() => {
    setCs02TrustPlaceholderRecorder(null);
  });

  describe("resolveCs02ValidationOptions", () => {
    it("is strict by default", () => {
      const options = resolveCs02ValidationOptions({});
      expect(options.strict).to.equal(true);
      expect(options.allowHttp).to.equal(false);
    });

    it("allows compatibility mode when CS02_COMPATIBILITY=true", () => {
      const options = resolveCs02ValidationOptions({ CS02_COMPATIBILITY: "true" });
      expect(options.strict).to.equal(false);
    });

    it("forces strict mode for webuild-cs02 profile", () => {
      const options = resolveCs02ValidationOptions({
        WALLET_PROFILE: WALLET_PROFILES.WEBUILD_CS02,
        CS02_COMPATIBILITY: "true",
      });
      expect(options.strict).to.equal(true);
    });
  });

  describe("deep link validation", () => {
    it("accepts CS-02 empty-authority openid4vp:// with HTTPS request_uri", () => {
      const deepLink = `${OPENID4VP_CS02_URI}?request_uri=${encodeURIComponent(
        "https://verifier.example/request",
      )}`;
      const parsed = validateCs02DeepLink(deepLink, strictOptions());
      expect(parsed.requestUri).to.equal("https://verifier.example/request");
      expect(parsed.method).to.equal("get");
    });

    it("accepts eu-eaap:// and haip-vp:// with the same query rules as openid4vp://", () => {
      const requestUri = "https://verifier.example/request";
      for (const prefix of ["eu-eaap://?", "haip-vp://?"]) {
        const deepLink = `${prefix}request_uri=${encodeURIComponent(requestUri)}`;
        const parsed = validateCs02DeepLink(deepLink, strictOptions());
        expect(parsed.requestUri).to.equal(requestUri);
      }
    });

    it("accepts any authority on CS-02 invocation schemes and reads the query", () => {
      const requestUri = "https://verifier.example/request";
      const query = new URLSearchParams({
        client_id: "x509_hash:verifier-hash",
        request_uri: requestUri,
        request_uri_method: "post",
      }).toString();
      for (const scheme of ["openid4vp", "eu-eaap", "haip-vp"]) {
        for (const host of ["", "present", "authorize", "another-invocation.example"]) {
          const parsed = validateCs02DeepLink(`${scheme}://${host}?${query}`, strictOptions());
          expect(parsed.requestUri).to.equal(requestUri);
          expect(parsed.clientId).to.equal("x509_hash:verifier-hash");
          expect(parsed.method).to.equal("post");
        }
      }
    });

    it("rejects an unsupported scheme even when the query is a presentation request", () => {
      const query = new URLSearchParams({
        request_uri: "https://verifier.example/request",
      }).toString();
      expect(() => validateCs02DeepLink(`https://authorize?${query}`, strictOptions())).to.throw(
        Cs02ValidationError,
        "Unsupported request scheme",
      );
    });

    it("rejects missing request_uri", () => {
      expect(() => validateCs02DeepLink(`${OPENID4VP_CS02_URI}?client_id=test`, strictOptions())).to.throw(
        Cs02ValidationError,
      );
    });

    it("rejects HTTP request_uri without override", () => {
      expect(() =>
        validateCs02RequestUri("http://localhost/request", strictOptions()),
      ).to.throw(Cs02ValidationError);
      try {
        validateCs02RequestUri("http://localhost/request", strictOptions());
      } catch (error) {
        expect(error.errorCode).to.equal("invalid_request_uri");
      }
    });

    it("allows HTTP request_uri when CS02_ALLOW_HTTP is set", () => {
      expect(() =>
        validateCs02RequestUri("http://localhost/request", strictOptions({ allowHttp: true })),
      ).to.not.throw();
    });
  });

  describe("request_uri_method and response content type", () => {
    it("accepts get and post", () => {
      expect(validateCs02RequestUriMethod("get")).to.equal("get");
      expect(validateCs02RequestUriMethod("POST")).to.equal("post");
    });

    it("rejects unsupported request_uri_method", () => {
      expect(() => validateCs02RequestUriMethod("put")).to.throw(Cs02ValidationError);
      try {
        validateCs02RequestUriMethod("put");
      } catch (error) {
        expect(error.errorCode).to.equal("invalid_request_uri_method");
      }
    });

    it("requires oauth-authz-req+jwt response content type", () => {
      expect(() => validateCs02RequestUriResponseContentType("application/json")).to.throw(
        Cs02ValidationError,
      );
      expect(() =>
        validateCs02RequestUriResponseContentType(CS02_REQUEST_URI_CONTENT_TYPE),
      ).to.not.throw();
    });
  });

  describe("JAR structure validation", () => {
    it("rejects alg=none", () => {
      expect(() => validateCs02JarHeader({ alg: "none", typ: CS02_JAR_TYP })).to.throw(Cs02ValidationError);
    });

    it("rejects RS256 authorization requests in CS-02 mode", () => {
      expect(() => validateCs02JarHeader({ alg: "RS256", typ: CS02_JAR_TYP })).to.throw(Cs02ValidationError);
    });

    it("rejects a cryptographically signed RSA request before credential selection", async () => {
      const { privateKey, publicKey } = await generateKeyPair("RS256");
      const requestJwt = await new SignJWT(baseJarPayload())
        .setProtectedHeader({ alg: "RS256", typ: CS02_JAR_TYP, jwk: await exportJWK(publicKey) })
        .sign(privateKey);
      let failure;
      try { await validateAndVerifyCs02AuthorizationRequest(requestJwt, { options: strictOptions() }); }
      catch (error) { failure = error; }
      expect(failure).to.be.instanceOf(Cs02ValidationError);
      expect(failure.message).to.include('Unsupported authorization request signing algorithm "RS256"');
    });

    it("verifies an authorization request signed by the Raidiam WRPAC", async () => {
      const certPath = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../../certs/raidiam/uAaqzBHXMTOW0maXduvtPyAgFWY2RppjzxH5ucvky7U.pem");
      const keyPath = verifierWrpacKeyPath(process.env, undefined, path.resolve(path.dirname(certPath), "../.."));
      const certPem = fs.readFileSync(certPath, "utf8");
      const leafB64 = certPem.replace(/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s+/g, "");
      const clientId = computeX509HashClientIdFromLeafCertBase64(leafB64);
      const key = await importPKCS8(fs.readFileSync(keyPath, "utf8"), "ES256");
      const requestJwt = await new SignJWT(baseJarPayload({ client_id: clientId }))
        .setProtectedHeader({ alg: "ES256", typ: CS02_JAR_TYP, iat: Math.floor(Date.now() / 1000), x5c: [leafB64] })
        .sign(key);
      const { header, payload } = decodeJarParts(requestJwt);
      const verified = await verifyCs02JarSignature(requestJwt, header, payload, strictOptions());
      expect(verified.payload.client_id).to.equal(clientId);
    });

    it("rejects missing typ", () => {
      expect(() => validateCs02JarHeader({ alg: "ES256" })).to.throw(Cs02ValidationError);
    });

    it("rejects wrong typ", () => {
      expect(() => validateCs02JarHeader({ alg: "ES256", typ: "JWT" })).to.throw(Cs02ValidationError);
    });

    it("requires mandatory payload fields including dcql_query", () => {
      const payload = baseJarPayload();
      delete payload.dcql_query;
      expect(() => validateCs02JarPayload(payload, strictOptions())).to.throw(Cs02ValidationError);
    });

    it("allows omitted state in an encrypted presentation request but rejects empty state", () => {
      const payload = baseJarPayload({ response_mode: "direct_post.jwt" });
      delete payload.state;
      expect(() => validateCs02JarPayload(payload, strictOptions())).not.to.throw();
      payload.state = "";
      expect(() => validateCs02JarPayload(payload, strictOptions())).to.throw(/state/);
    });

    it("requires state for CS-02 authorization requests", () => {
      const payload = baseJarPayload();
      delete payload.state;
      expect(() => validateCs02JarPayload(payload, strictOptions())).to.throw(
        Cs02ValidationError,
        /state/,
      );
    });

    it("requires request-object aud for CS-07 DC API JARs", () => {
      const now = Math.floor(Date.now() / 1000);
      const cs07Payload = {
        client_id: strictX509HashClientId(),
        nonce: "nonce-123",
        response_type: "vp_token",
        response_mode: "dc_api.jwt",
        iat: now,
        exp: now + 120,
        aud: "https://self-issued.me/v2",
        expected_origins: ["https://rp.example"],
        dcql_query: {
          credentials: [{ id: "pid", format: "dc+sd-jwt", meta: { vct_values: ["example.v1"] } }],
        },
      };
      expect(() => validateCs02JarPayload(cs07Payload, strictOptions())).to.not.throw();
      const missingAud = { ...cs07Payload };
      delete missingAud.aud;
      expect(() => validateCs02JarPayload(missingAud, strictOptions())).to.throw(
        Cs02ValidationError,
        /aud/,
      );
      expect(() => validateCs02JarPayload(
        { ...cs07Payload, aud: "origin:https://rp.example" },
        strictOptions(),
      )).to.throw(Cs02ValidationError, /audience/);
    });

    it("rejects malformed transaction_data entries", () => {
      const encoded = Buffer.from(JSON.stringify({ type: "qes_authorization" })).toString("base64url");
      expect(() => validateCs02TransactionData([encoded], strictOptions())).to.not.throw();
      expect(() => validateCs02TransactionData(["not-json"], strictOptions())).to.throw(
        Cs02ValidationError,
        /valid JSON object/,
      );
      const missingType = Buffer.from(JSON.stringify({})).toString("base64url");
      expect(() => validateCs02TransactionData([missingType])).to.throw(Cs02ValidationError, /non-empty type/);
      const unsupportedType = Buffer.from(JSON.stringify({ type: "unknown" })).toString("base64url");
      expect(() => validateCs02TransactionData([unsupportedType])).to.throw(
        Cs02ValidationError,
        /Unsupported transaction_data type/,
      );
      const unknownId = Buffer.from(JSON.stringify({
        type: "qes_authorization",
        credential_ids: ["unknown"],
      })).toString("base64url");
      expect(() => validateCs02TransactionData(
        [unknownId],
        () => {},
        { credentials: [{ id: "pid" }] },
      )).to.throw(Cs02ValidationError, /unknown DCQL id/);
    });

    it("requires an absolute HTTPS response_uri in strict mode", () => {
      expect(validateCs02ResponseUri("https://verifier.example/response", strictOptions())).to.equal(
        "https://verifier.example/response",
      );
      expect(() => validateCs02ResponseUri("http://verifier.example/response", strictOptions())).to.throw(
        Cs02ValidationError,
        /HTTPS/,
      );
      expect(() => validateCs02ResponseUri("/relative", strictOptions())).to.throw(
        Cs02ValidationError,
        /absolute/,
      );
    });

    it("requires response_type vp_token", () => {
      expect(() =>
        validateCs02JarPayload(baseJarPayload({ response_type: "code" }), strictOptions()),
      ).to.throw(Cs02ValidationError);
    });

    it("requires numeric protected-header iat even when the payload has iat", () => {
      const payload = baseJarPayload();
      for (const header of [{}, { iat: String(payload.iat) }]) {
        expect(() => validateJarPayload(payload, strictOptions(), undefined, header))
          .to.throw(Cs02ValidationError, /protected header/);
      }
    });

    it("uses protected-header iat for freshness and maximum lifetime", () => {
      const payload = baseJarPayload();
      for (const [offset, error] of [[-301, /clock skew/], [301, /clock skew/], [-200, /lifetime/]]) {
        expect(() => validateJarPayload(payload, strictOptions(), undefined, { iat: payload.iat + offset }))
          .to.throw(Cs02ValidationError, error);
      }
    });

    it("rejects expired JAR", () => {
      const now = Math.floor(Date.now() / 1000);
      expect(() =>
        validateCs02JarPayload(
          baseJarPayload({ iat: now - 600, exp: now - 300 }),
          strictOptions(),
        ),
      ).to.throw(Cs02ValidationError);
    });

    it("rejects a nonce with non-base64url characters", () => {
      expect(() => validateCs02Nonce("nonce with spaces")).to.throw(
        "base64url",
      );
      expect(() => validateCs02JarPayload(
        baseJarPayload({ nonce: "nonce+not-url-safe" }),
        strictOptions(),
      )).to.throw(Cs02ValidationError);
    });

    it("rejects unsupported client identifier schemes", () => {
      expect(() => validateCs02ClientId("redirect_uri:https://example.com/cb", strictOptions())).to.throw(
        Cs02ValidationError,
      );
      try {
        validateCs02ClientId("redirect_uri:https://example.com/cb", strictOptions());
      } catch (error) {
        expect(error.errorCode).to.equal("invalid_client");
      }
    });

    it("accepts CS-02 client identifier schemes", () => {
      expect(parseCs02ClientIdScheme("x509_san_dns:verifier.example.org").scheme).to.equal(
        "x509_san_dns",
      );
      expect(parseCs02ClientIdScheme("verifier_attestation:verifier-1").scheme).to.equal(
        "verifier_attestation",
      );
      expect(parseCs02ClientIdScheme("decentralized_identifier:did:web:example.org").scheme).to.equal(
        "decentralized_identifier",
      );
      expect(parseCs02ClientIdScheme("decentralized_identifier:did:jwk:eyJrdHkiOiJFQyJ9").scheme).to.equal(
        "decentralized_identifier",
      );
    });

    it("rejects bare DID client_id values without decentralized_identifier prefix", () => {
      expect(() => validateCs02ClientId("did:web:example.org", strictOptions())).to.throw(
        'CS-02 DID client_id values must use the "decentralized_identifier:" prefix',
      );
      expect(() => validateCs02ClientId("did:jwk:eyJrdHkiOiJFQyJ9", strictOptions())).to.throw(
        'CS-02 DID client_id values must use the "decentralized_identifier:" prefix',
      );
      expect(() => validateCs02ClientId("x509_san_dns:verifier.example.org", strictOptions())).to.throw(
        /Unsupported CS-02 client identifier scheme/,
      );
    });

    it("rejects deep-link client_id mismatch", () => {
      expect(() =>
        validateCs02DeepLinkClientIdConsistency(
          "x509_san_dns:a.example",
          "x509_san_dns:b.example",
        ),
      ).to.throw(Cs02ValidationError);
    });
  });

  describe("signature verification", () => {
    before(function () {
      if (!fs.existsSync(ecKeyPath)) {
        this.skip();
      }
    });

    it("keeps each certificate in its own x5c entry and hashes only the leaf when signing a JAR", async () => {
      const pem = fs.readFileSync(ecCertPath, "utf8");
      const blocks = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
      const { header, payload } = decodeJarParts(await signJar(baseJarPayload()));
      expect(header.x5c).to.have.length(blocks.length);
      for (const [index, entry] of header.x5c.entries()) {
        expect(entry).to.match(/^[A-Za-z0-9+/]+={0,2}$/);
        expect(new X509Certificate(Buffer.from(entry, "base64")).raw)
          .to.deep.equal(new X509Certificate(blocks[index]).raw);
      }
      expect(ecLeafCertBase64()).to.equal(new X509Certificate(blocks[0]).raw.toString("base64"));
      expect(payload.client_id).to.equal(computeX509HashClientIdFromLeafCertBase64(header.x5c[0]));
    });

    it("accepts a signed CS-02 request with iat only in its protected header", async () => {
      const { iat, ...payload } = baseJarPayload();
      const requestJwt = await signJar(payload, { iat });
      const verified = await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
        options: strictOptions(),
      });
      expect(verified.header.iat).to.equal(iat);
      expect(verified.payload).not.to.have.property("iat");
    });

    it("accepts a valid ES256 x509_hash signed JAR", async () => {
      const records = [];
      setCs02TrustPlaceholderRecorder((record) => records.push(record));
      const requestJwt = await signJar(baseJarPayload());
      const verified = await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
        options: strictOptions(),
      });
      expect(verified.payload.response_type).to.equal("vp_token");
      expect(verified.header.typ).to.equal(CS02_JAR_TYP);
      expect(verified.payload.client_id).to.match(/^x509_hash:/);
      expect(records.some((record) =>
        record.kind === "x509_hash" &&
        record.placeholder === true &&
        record.enforced === false
      )).to.equal(true);
    });

    it("accepts a valid did:jwk signed JAR in compatibility mode", async () => {
      const privateKey = await importPKCS8(fs.readFileSync(ecKeyPath, "utf8"), "ES256");
      const publicJwk = await exportJWK(privateKey);
      delete publicJwk.d;
      const clientId = `decentralized_identifier:did:jwk:${Buffer.from(JSON.stringify(publicJwk)).toString("base64url")}`;
      const requestJwt = await new SignJWT(baseJarPayload({ client_id: clientId }))
        .setProtectedHeader({ alg: "ES256", typ: CS02_JAR_TYP })
        .sign(privateKey);

      const verified = await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
        options: strictOptions({ strict: false }),
      });
      expect(verified.payload.client_id).to.equal(clientId);
    });

    it("rejects unsigned JAR bodies before credential lookup", async () => {
      const { header, payload } = decodeJarParts(await signJar(baseJarPayload()));
      const unsigned = `${Buffer.from(JSON.stringify(header)).toString("base64url")}.${Buffer.from(JSON.stringify(payload)).toString("base64url")}.`;
      try {
        await validateAndVerifyCs02AuthorizationRequest(unsigned, { options: strictOptions() });
        expect.fail("expected unsigned JAR rejection");
      } catch (error) {
        expect(error.rule).to.equal("unsigned-request");
        expect(error).to.be.instanceOf(Cs02ValidationError);
      }
    });

    it("rejects x509_hash JAR without x5c", async () => {
      const requestJwt = await signJar(baseJarPayload(), {}, { includeX5c: false });
      try {
        await validateAndVerifyCs02AuthorizationRequest(requestJwt, { options: strictOptions() });
        expect.fail("expected missing x5c rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02ValidationError);
        expect(error.errorCode).to.equal("invalid_client");
      }
    });

    it("rejects malformed x5c certificate encodings", async () => {
      const requestJwt = await signJar(baseJarPayload(), { x5c: ["not-base64%%%"] });
      try {
        await validateAndVerifyCs02AuthorizationRequest(requestJwt, { options: strictOptions() });
        expect.fail("expected malformed x5c rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02ValidationError);
        expect(error.errorCode).to.equal("invalid_client");
      }
    });

    it("rejects verifier_attestation JAR without jwt header", async () => {
      const requestJwt = await signJar(
        baseJarPayload({ client_id: "verifier_attestation:verifier-1" }),
      );
      try {
        await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
          options: strictOptions({ strict: false }),
        });
        expect.fail("expected missing VA-JWT header rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02ValidationError);
        expect(error.errorCode).to.equal("invalid_client");
      }
    });

    it("invokes verifier_attestation placeholder when JOSE header jwt is present", async () => {
      const records = [];
      setCs02TrustPlaceholderRecorder((record) => records.push(record));
      const now = Math.floor(Date.now() / 1000);
      const vaPart = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
      const vaJwt = [
        vaPart({ alg: "ES256", typ: "JWT" }),
        vaPart({ iss: "https://attestation.example", sub: "verifier-1", iat: now - 5, exp: now + 300 }),
        "signature",
      ].join(".");
      const requestJwt = await signJar(
        baseJarPayload({ client_id: "verifier_attestation:verifier-1" }),
        { jwt: vaJwt },
      );

      const verified = await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
        options: strictOptions({ strict: false }),
      });

      expect(verified.payload.client_id).to.equal("verifier_attestation:verifier-1");
      expect(records.some((record) =>
        record.kind === "verifier_attestation" &&
        record.placeholder === true &&
        record.enforced === false &&
        record.hasJwtHeader === true
      )).to.equal(true);
    });

    it("rejects structurally valid but client-unbound verifier attestations", async () => {
      const now = Math.floor(Date.now() / 1000);
      const b = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
      const vaJwt = [b({ alg: "ES256", typ: "JWT" }), b({ iss: "https://attestation.example", sub: "other-verifier", iat: now - 5, exp: now + 300 }), "sig"].join(".");
      const requestJwt = await signJar(
        baseJarPayload({ client_id: "verifier_attestation:verifier-1" }),
        { jwt: vaJwt },
      );
      try {
        await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
          options: strictOptions({ strict: false }),
        });
        expect.fail("expected unbound attestation rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02ValidationError);
        expect(error.errorCode).to.equal("invalid_client");
      }
    });
  });

  describe("did:web and did:jwk trust policy (Phase A)", () => {
    const compatibilityOptions = (overrides = {}) => strictOptions({ strict: false, ...overrides });
    const didWebDid = "did:web:example.org";
    const didWebClientId = `decentralized_identifier:${didWebDid}`;
    const didWebKid = `${didWebDid}#keys-1`;
    const alternateKid = `${didWebDid}#keys-2`;

    let privateKey;
    let publicJwk;
    let alternateJwk;

    before(async function () {
      if (!fs.existsSync(ecKeyPath)) {
        this.skip();
      }
      privateKey = await importPKCS8(fs.readFileSync(ecKeyPath, "utf8"), "ES256");
      publicJwk = await exportJWK(privateKey);
      delete publicJwk.d;
      const alternateKeyPair = await generateKeyPair("ES256");
      alternateJwk = await exportJWK(alternateKeyPair.publicKey);
      delete alternateJwk.d;
    });

    function mockDidWebFetch(document) {
      return async () => ({
        ok: true,
        json: async () => document,
      });
    }

    function didWebDocument() {
      return {
        id: didWebDid,
        verificationMethod: [
          { id: didWebKid, type: "JsonWebKey2020", publicKeyJwk: publicJwk },
          { id: alternateKid, type: "JsonWebKey2020", publicKeyJwk: alternateJwk },
        ],
      };
    }

    async function signDidWebJar(headerOverrides = {}) {
      return new SignJWT(baseJarPayload({ client_id: didWebClientId }))
        .setProtectedHeader({ alg: "ES256", typ: CS02_JAR_TYP, iat: Math.floor(Date.now() / 1000), kid: didWebKid, ...headerOverrides })
        .sign(privateKey);
    }

    it("accepts a valid did:web signed JAR with exact kid", async () => {
      const requestJwt = await signDidWebJar();
      const verified = await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
        options: compatibilityOptions({ fetchImpl: mockDidWebFetch(didWebDocument()) }),
      });
      expect(verified.payload.client_id).to.equal(didWebClientId);
      expect(verified.header.kid).to.equal(didWebKid);
    });

    it("rejects did:web JAR without kid", async () => {
      const requestJwt = await signDidWebJar({ kid: undefined });
      try {
        await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
          options: compatibilityOptions({ fetchImpl: mockDidWebFetch(didWebDocument()) }),
        });
        expect.fail("expected missing did:web kid rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02ValidationError);
        expect(error.errorCode).to.equal("invalid_client");
        expect(error.message).to.match(/kid/i);
      }
    });

    it("rejects did:web kid pointing to a different verification method", async () => {
      const requestJwt = await signDidWebJar({ kid: alternateKid });
      try {
        await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
          options: compatibilityOptions({ fetchImpl: mockDidWebFetch(didWebDocument()) }),
        });
        expect.fail("expected mismatched did:web kid rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02ValidationError);
        expect(error.errorCode).to.equal("invalid_client");
      }
    });

    it("rejects did:web kid belonging to a different DID than client_id", async () => {
      const attackerKid = "did:web:attacker.example#keys-1";
      const requestJwt = await signDidWebJar({ kid: attackerKid });
      try {
        await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
          options: compatibilityOptions({ fetchImpl: mockDidWebFetch(didWebDocument()) }),
        });
        expect.fail("expected cross-DID kid rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02ValidationError);
        expect(error.errorCode).to.equal("invalid_client");
        expect(error.message).to.match(/client_id DID/);
      }
    });

    it("rejects did:web documents whose id does not match client_id", async () => {
      const requestJwt = await signDidWebJar();
      try {
        await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
          options: compatibilityOptions({
            fetchImpl: mockDidWebFetch({ ...didWebDocument(), id: "did:web:attacker.example" }),
          }),
        });
        expect.fail("expected DID document id mismatch rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02ValidationError);
        expect(error.errorCode).to.equal("invalid_client");
        expect(error.message).to.match(/document id/);
      }
    });

    it("does not fall back to unrelated did:web verification methods", async () => {
      const requestJwt = await signDidWebJar();
      const onlyAlternateKeyDoc = {
        id: didWebDid,
        verificationMethod: [
          { id: alternateKid, type: "JsonWebKey2020", publicKeyJwk: alternateJwk },
        ],
      };
      try {
        await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
          options: compatibilityOptions({ fetchImpl: mockDidWebFetch(onlyAlternateKeyDoc) }),
        });
        expect.fail("expected rejection without kid fallback");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02ValidationError);
        expect(error.errorCode).to.equal("invalid_client");
      }
    });

    it("rejects did:jwk client_id with non-P-256 key material", async () => {
      const rsaJwk = { kty: "RSA", n: "abc", e: "AQAB" };
      const clientId = `decentralized_identifier:did:jwk:${Buffer.from(JSON.stringify(rsaJwk)).toString("base64url")}`;
      const requestJwt = await new SignJWT(baseJarPayload({ client_id: clientId }))
        .setProtectedHeader({ alg: "ES256", typ: CS02_JAR_TYP })
        .sign(privateKey);

      try {
        await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
          options: compatibilityOptions(),
        });
        expect.fail("expected non-P-256 did:jwk rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02ValidationError);
        expect(error.errorCode).to.equal("invalid_client");
        expect(error.message).to.match(/EC\/P-256/);
      }
    });

    it("rejects bare did:web client_id even when the DID document is otherwise valid", async () => {
      const requestJwt = await new SignJWT(baseJarPayload({ client_id: didWebDid }))
        .setProtectedHeader({ alg: "ES256", typ: CS02_JAR_TYP, iat: Math.floor(Date.now() / 1000), kid: didWebKid })
        .sign(privateKey);

      try {
        await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
          options: compatibilityOptions({ fetchImpl: mockDidWebFetch(didWebDocument()) }),
        });
        expect.fail("expected bare did:web client_id rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02ValidationError);
        expect(error.errorCode).to.equal("invalid_client");
        expect(error.message).to.include("decentralized_identifier");
      }
    });
  });

  describe("client_metadata_uri policy (Phase B)", () => {
    const metadataUri = "https://verifier.example/client-metadata";

    function validRemoteMetadata(overrides = {}) {
      return {
        vp_formats_supported: {
          "dc+sd-jwt": {
            "sd-jwt_alg_values": ["ES256"],
            "kb-jwt_alg_values": ["ES256"],
          },
        },
        jwks: { keys: [{ kty: "EC", crv: "P-256", x: "abc", y: "def", use: "enc", kid: "remote" }] },
        ...overrides,
      };
    }

    function mockMetadataFetch(metadata, { contentType = "application/json", status = 200 } = {}) {
      return async () => ({
        ok: status >= 200 && status < 300,
        status,
        headers: {
          get: (name) => (String(name || "").toLowerCase() === "content-type" ? contentType : null),
        },
        text: async () => JSON.stringify(metadata),
      });
    }

    before(function () {
      if (!fs.existsSync(ecKeyPath)) {
        this.skip();
      }
    });

    it("rejects http:// client_metadata_uri in strict mode", async () => {
      const requestJwt = await signJar(
        baseJarPayload({
          client_metadata_uri: "http://verifier.example/client-metadata",
        }),
      );
      try {
        await validateAndVerifyCs02AuthorizationRequest(requestJwt, { options: strictOptions() });
        expect.fail("expected http client_metadata_uri rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02ValidationError);
        expect(error.message).to.match(/HTTPS/);
      }
    });

    it("rejects relative client_metadata_uri in strict mode", async () => {
      const requestJwt = await signJar(
        baseJarPayload({ client_metadata_uri: "/client-metadata" }),
      );
      try {
        await validateAndVerifyCs02AuthorizationRequest(requestJwt, { options: strictOptions() });
        expect.fail("expected relative client_metadata_uri rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02ValidationError);
        expect(error.message).to.match(/absolute URI/);
      }
    });

    it("rejects remote metadata with unsupported strict CS-02 formats", async () => {
      const requestJwt = await signJar(
        baseJarPayload({ client_metadata_uri: metadataUri }),
      );
      try {
        await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
          options: strictOptions({
            fetchImpl: mockMetadataFetch({
              vp_formats_supported: { "jwt_vc_json": { alg_values: ["ES256"] } },
            }),
          }),
        });
        expect.fail("expected unsupported remote vp format rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02ValidationError);
        expect(error.message).to.match(/unsupported vp format/);
      }
    });

    it("rejects inline client_metadata when kb-jwt_alg_values omit CS-02 algorithms", () => {
      try {
        validateCs02JarPayload(
          baseJarPayload({
            client_metadata: {
              vp_formats_supported: {
                "dc+sd-jwt": {
                  "sd-jwt_alg_values": ["ES256"],
                  "kb-jwt_alg_values": ["ES384"],
                },
              },
            },
          }),
          strictOptions(),
          () => {},
        );
        expect.fail("expected KB-JWT alg list without CS-02 algorithm rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02ValidationError);
        expect(error.message).to.match(/kb-jwt_alg_values does not include a CS-02 algorithm/);
      }
    });

    for (const field of ["sd-jwt_alg_values", "kb-jwt_alg_values"]) {
      for (const value of ["ES384", {}, null, [], ["ES256", 256]]) {
        it(`rejects malformed inline ${field}: ${JSON.stringify(value)} at the wallet boundary`, () => {
          expect(() => validateCs02JarPayload(
            baseJarPayload({
              client_metadata: {
                vp_formats_supported: { "dc+sd-jwt": { [field]: value } },
              },
            }),
            strictOptions(),
            () => {},
          )).to.throw(Cs02ValidationError);
        });
      }
    }

    it("accepts inline B.3.4 client_metadata during strict JAR payload validation", () => {
      validateCs02JarPayload(
        baseJarPayload({
          client_metadata: {
            vp_formats_supported: {
              "dc+sd-jwt": {
                "sd-jwt_alg_values": ["ES256", "ES384"],
                "kb-jwt_alg_values": ["ES256", "ES384"],
              },
            },
          },
        }),
        strictOptions(),
        () => {},
      );
    });

    it("rejects remote metadata advertising direct_post encryption settings", async () => {
      const requestJwt = await signJar(
        baseJarPayload({
          response_mode: "direct_post",
          client_metadata_uri: metadataUri,
        }),
      );
      try {
        await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
          options: strictOptions({
            fetchImpl: mockMetadataFetch({
              authorization_encrypted_response_alg: "ECDH-ES+A256KW",
            }),
          }),
        });
        expect.fail("expected direct_post encrypted metadata rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02ValidationError);
        expect(error.message).to.match(/encrypted response settings/);
      }
    });

    it("rejects remote metadata advertising direct_post encrypted response alg/enc arrays", async () => {
      const requestJwt = await signJar(
        baseJarPayload({
          response_mode: "direct_post",
          client_metadata_uri: metadataUri,
        }),
      );
      try {
        await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
          options: strictOptions({
            fetchImpl: mockMetadataFetch({
              encrypted_response_alg_values_supported: ["ECDH-ES+A256KW"],
              encrypted_response_enc_values_supported: ["A256GCM"],
            }),
          }),
        });
        expect.fail("expected direct_post encrypted metadata arrays rejection");
      } catch (error) {
        expect(error).to.be.instanceOf(Cs02ValidationError);
        expect(error.message).to.match(/encrypted response settings/);
      }
    });

    it("accepts valid HTTPS remote metadata with supported JWKs", async () => {
      const requestJwt = await signJar(
        baseJarPayload({ client_metadata_uri: metadataUri }),
      );
      const verified = await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
        options: strictOptions({
          fetchImpl: mockMetadataFetch(validRemoteMetadata()),
        }),
      });
      expect(verified.effectiveClientMetadata.jwks.keys[0].kid).to.equal("remote");
    });

    it("prefers inline client_metadata over client_metadata_uri metadata", async () => {
      const requestJwt = await signJar(
        baseJarPayload({
          client_metadata_uri: metadataUri,
          client_metadata: {
            jwks: { keys: [{ kid: "inline", kty: "EC", crv: "P-256", x: "abc", y: "def" }] },
          },
        }),
      );
      const verified = await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
        options: strictOptions({
          fetchImpl: mockMetadataFetch(validRemoteMetadata()),
        }),
      });
      expect(verified.effectiveClientMetadata.jwks.keys[0].kid).to.equal("inline");
    });
  });

  it("requires a POST request wallet_nonce to match the returned signed request", async () => {
    const requestJwt = await signJar(baseJarPayload({ wallet_nonce: "wallet-nonce-1" }));
    const verified = await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
      expectedWalletNonce: "wallet-nonce-1",
      options: strictOptions(),
    });
    expect(verified.payload.wallet_nonce).to.equal("wallet-nonce-1");
    try {
      await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
        expectedWalletNonce: "wallet-nonce-2",
        options: strictOptions(),
      });
      expect.fail("expected wallet_nonce mismatch");
    } catch (error) {
      expect(error).to.be.instanceOf(Cs02ValidationError);
      expect(error.message).to.match(/wallet_nonce/);
    }
  });

  it("ignores client_metadata.redirect_uris and uses x509_san_dns FQDN matching for CS-03", async () => {
    const requestJwt = await signJar(cs03SanDnsJarPayload({
      client_metadata: { redirect_uris: ["https://other.example/response"] },
    }));
    const verified = await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
      options: cs03StrictOptions(),
    });
    expect(verified.payload.response_uri).to.equal(`https://${x509SanDnsClientIdFromEcCert().slice("x509_san_dns:".length)}/response`);
  });

  it("rejects x509_san_dns response_uri whose FQDN does not match client_id for CS-03", async () => {
    const requestJwt = await signJar(cs03SanDnsJarPayload({
      response_uri: "https://other.example/response",
    }));
    try {
      await validateAndVerifyCs02AuthorizationRequest(requestJwt, { options: cs03StrictOptions() });
      expect.fail("expected FQDN mismatch rejection");
    } catch (error) {
      expect(error).to.be.instanceOf(Cs02ValidationError);
      expect(error.message).to.match(/FQDN/);
    }
  });

  it("skips x509_san_dns FQDN matching for an explicit trusted client_id in CS-03", async () => {
    const requestJwt = await signJar(cs03SanDnsJarPayload({
      response_uri: "https://other.example/response",
    }));
    const verified = await validateAndVerifyCs02AuthorizationRequest(requestJwt, {
      options: cs03StrictOptions({
        trustedX509ClientIds: [x509SanDnsClientIdFromEcCert()],
      }),
    });
    expect(verified.payload.response_uri).to.equal("https://other.example/response");
  });

  it("rejects x509_san_dns client_id that is not a leaf certificate dNSName SAN for CS-03", async () => {
    const requestJwt = await signJar(cs03SanDnsJarPayload({
      client_id: "x509_san_dns:verifier.example.org",
      response_uri: "https://verifier.example.org/response",
    }));
    try {
      await validateAndVerifyCs02AuthorizationRequest(requestJwt, { options: cs03StrictOptions() });
      expect.fail("expected SAN mismatch rejection");
    } catch (error) {
      expect(error).to.be.instanceOf(Cs02ValidationError);
      expect(error.message).to.match(/dNSName SAN/);
    }
  });

  it("rejects direct_post.jwt requests without encryption metadata", async () => {
    const requestJwt = await signJar(baseJarPayload({ response_mode: "direct_post.jwt" }));
    try {
      await validateAndVerifyCs02AuthorizationRequest(requestJwt, { options: strictOptions() });
      expect.fail("expected missing encryption metadata rejection");
    } catch (error) {
      expect(error).to.be.instanceOf(Cs02ValidationError);
      expect(error.message).to.match(/require client metadata/);
    }
  });

  it("sends wallet_nonce in strict POST request-URI form bodies", async () => {
    let request;
    const response = await fetchCs02AuthorizationRequestJwt(
      "https://verifier.example/request",
      "post",
      strictOptions({ walletNonce: "wallet-nonce-3", fetchImpl: async (_url, init) => {
        request = init;
        return {
          ok: true,
          headers: { get: () => CS02_REQUEST_URI_CONTENT_TYPE },
          text: async () => "a.b.c",
        };
      } }),
    );
    expect(response.walletNonce).to.equal("wallet-nonce-3");
    expect(request.body).to.include("wallet_nonce=wallet-nonce-3");
    expect(request.body).to.not.include("wallet_metadata=");
  });

  it("sends wallet_metadata encryption keys only for CS-12 payment request URIs", async () => {
    let request;
    await fetchCs02AuthorizationRequestJwt(
      "https://verifier.example/ts12/payment/x509VPrequest/session-1",
      "post",
      strictOptions({ walletNonce: "wallet-nonce-4", fetchImpl: async (_url, init) => {
        request = init;
        return {
          ok: true,
          headers: { get: () => CS02_REQUEST_URI_CONTENT_TYPE },
          text: async () => "a.b.c",
        };
      } }),
    );
    expect(request.body).to.include("wallet_nonce=wallet-nonce-4");
    expect(request.body).to.include("wallet_metadata=");
  });

  it("supports POST request-URI retrieval without inline client_metadata", async () => {
    const result = await fetchCs02AuthorizationRequestJwt(
      "https://verifier.example/request",
      "post",
      strictOptions({ fetchImpl: async () => ({
        ok: true,
        headers: { get: () => CS02_REQUEST_URI_CONTENT_TYPE },
        text: async () => "a.b.c",
      }) }),
    );
    expect(result.requestJwt).to.equal("a.b.c");
    expect(result.walletNonce).to.equal(null);
  });
});
