import { useTestWrpac } from './helpers/verifierWrpac.js';
import { X509Certificate } from "node:crypto";
import { loadTrustFrameworkVerifierMaterial } from "../utils/cryptoUtils.js";
import { expect } from "chai";
import express from "express";
import request from "supertest";
import { decodeProtectedHeader, importX509, jwtVerify } from "jose";
import { assertX509HashLeafMatchesClientId } from "../utils/cs02ClientIdBinding.js";
import ts12PaymentRouter from "../routes/verify/ts12PaymentRoutes.js";
import verifierRouter from "../routes/verify/verifierRoutes.js";
import vpStandardRouter from "../routes/verify/vpStandardRoutes.js";
import x509Router from "../routes/verify/x509Routes.js";
import { CONFIG } from "../utils/routeUtils.js";
import { getVPSession } from "../services/cacheServiceRedis.js";

describe("CS-02 / CS-03 presentation route regressions", () => {
  useTestWrpac();
  let previous;
  let previousServerURL;
  beforeEach(() => {
    previous = { ...process.env };
    previousServerURL = CONFIG.SERVER_URL;
    CONFIG.SERVER_URL = "https://dev-i4mlab.aegean.gr";
    Object.assign(process.env, {
      NODE_ENV: "test", VERIFIER_CS02_COMPATIBILITY: "false",
      VERIFIER_CS03_COMPATIBILITY: "true",
    });
  });
  afterEach(() => {
    CONFIG.SERVER_URL = previousServerURL;
    for (const key of Object.keys(process.env)) if (!(key in previous)) delete process.env[key];
    Object.assign(process.env, previous);
  });
  const app = express();
  app.use(express.json());
  app.use(express.urlencoded({ extended: true }));
  app.use(verifierRouter);
  app.use(x509Router);
  app.use(vpStandardRouter);
  app.use(ts12PaymentRouter);

  it("accepts the TS-12 demo status option only from the trusted checkout backend", async () => {
    const origin = "https://rp.example";
    const serviceKey = "test-checkout-service-key-".repeat(2);
    Object.assign(process.env, {
      DC_API_RP_ORIGINS: origin,
      DC_API_RP_PROFILES: "ts12-dpc-pid",
      DC_API_CHECKOUT_SERVICE_KEY: serviceKey,
    });
    const { default: router } = await import("../routes/verify/dcApiRoutes.js?ts12-checkout-status");
    const dcApp = express();
    dcApp.use(express.json(), router);
    const body = {
      profile: "ts12-dpc-pid", credentialStatusCheck: "skip", transaction_id: "demo-payment",
      merchant: "Test Shop", payee_id: "shop-1", currency: "EUR", amount: "12.34",
    };

    const denied = await request(dcApp).post("/vp/dc-api/request").set("Origin", origin).send(body);
    expect(denied.status, JSON.stringify(denied.body)).to.equal(403);
    expect(denied.body.error).to.equal("checkout_not_authorized");

    const authorized = await request(dcApp).post("/vp/dc-api/request").set("Origin", origin)
      .set("Authorization", `Bearer ${serviceKey}`).send(body);
    expect(authorized.status, JSON.stringify(authorized.body)).to.equal(200);
    const session = await getVPSession(authorized.body.sessionId);
    expect(session.credentialStatusCheck).to.equal("skip");
    expect(session.ts12_payment).to.equal(true);
    expect(session.ts12_payment_payload.transaction_id).to.equal(body.transaction_id);
  });

  for (const compatibility of [false, true]) {
    it(`DC API DPC+PID uses the WRPAC without trust framework (compatibility=${compatibility})`, async () => {
      process.env.VERIFIER_CS02_COMPATIBILITY = String(compatibility);
      process.env.DC_API_RP_ORIGINS = "https://rp.example";
      process.env.DC_API_RP_PROFILES = "ts12-dpc-pid";
      const { default: router } = await import(`../routes/verify/dcApiRoutes.js?wrpac-regression=${compatibility}`);
      const dcApp = express();
      dcApp.use(express.json());
      dcApp.use(router);
      const sessionId = `dc-wrpac-${compatibility}`;
      const response = await request(dcApp).post("/vp/dc-api/request")
        .set("Origin", "https://rp.example")
        .send({ profile: "ts12-dpc-pid", sessionId, transaction_id: "tx-wrpac",
          merchant: "Test Shop", payee_id: "shop-1", currency: "EUR", amount: "12.34" });
      expect(response.status, JSON.stringify(response.body)).to.equal(200);
      const token = response.body.request.data.request;
      const header = decodeProtectedHeader(token);
      expect(header.x5c[0]).to.equal(loadTrustFrameworkVerifierMaterial().certChain[0]);
      const pem = `-----BEGIN CERTIFICATE-----\n${header.x5c[0]}\n-----END CERTIFICATE-----`;
      const { payload } = await jwtVerify(token, await importX509(pem, "ES256"));
      assertX509HashLeafMatchesClientId(payload.client_id, header.x5c[0]);
      expect(payload.response_mode).to.equal("dc_api.jwt");
      expect(payload.dcql_query.credentials).to.have.length(2);
      expect(payload).not.to.have.property("verifier_info");
      const session = await getVPSession(sessionId);
      expect(session.verifier_signing_profile).to.equal("raidiam");
      expect(session).not.to.have.property("registrarDatasetSelection");
    });
  }

  for (const endpoint of ["generateVPRequestDCQL", "generateVPRequestDCQLGET", "generateVPRequestTransaction"]) {
    it(`${endpoint} keeps default CS-03 signing on plaintext direct_post`, async () => {
      const sessionId = `cs03-default-${endpoint}`;
      const res = await request(app).get(`/${endpoint}`).query({ cs03: "1", sessionId });
      expect(res.status, JSON.stringify(res.body)).to.equal(200);
      const session = await getVPSession(sessionId);
      expect(session.response_mode).to.equal("direct_post");
      expect(session.client_id).to.equal(CONFIG.CLIENT_ID);
      const fetched = await request(app).get(`/x509VPrequest/${sessionId}`).expect(200);
      const header = decodeProtectedHeader(fetched.text);
      const { payload } = await jwtVerify(fetched.text, await importX509(
        `-----BEGIN CERTIFICATE-----\n${header.x5c[0]}\n-----END CERTIFICATE-----`, "ES256"));
      expect(payload.client_id).to.equal(CONFIG.CLIENT_ID);
      expect(payload.response_mode).to.equal("direct_post");
      expect(payload.client_metadata.vp_formats_supported).to.have.property("https://cloudsignatureconsortium.org/2025/x509");
    });
  }

  for (const method of ["get", "post"]) {
    it(`keeps VP-001 on WRPAC over ${method.toUpperCase()} retrieval with CS03 compatibility enabled`, async () => {
      const sessionId = `hash-retrieval-${method}`;
      const created = await request(app).get("/generateVPRequestDCQL").query({ sessionId }).expect(200);
      let retrieval = request(app)[method](`/x509VPrequest/${sessionId}`);
      if (method === "post") retrieval = retrieval.type("form").send({ wallet_nonce: "wallet-nonce" });
      const fetched = await retrieval.expect(200);
      const header = decodeProtectedHeader(fetched.text);
      const pem = `-----BEGIN CERTIFICATE-----\n${header.x5c[0]}\n-----END CERTIFICATE-----`;
      const { payload } = await jwtVerify(fetched.text, await importX509(pem, "ES256"));
      const publishedId = new URL(created.body.deepLink).searchParams.get("client_id");
      expect(payload.client_id).to.equal(publishedId);
      expect(payload.response_mode).to.equal("direct_post.jwt");
      expect(header.x5c[0]).to.equal(loadTrustFrameworkVerifierMaterial().certChain[0]);
      expect(new X509Certificate(Buffer.from(header.x5c[0], "base64")).issuer).to.include("Test WRPAC CA");
      expect(payload).not.to.have.property("verifier_info");
      expect((await getVPSession(sessionId)).verifier_signing_profile).to.equal("raidiam");
      expect(payload.client_metadata.vp_formats_supported).to.not.have.property("https://cloudsignatureconsortium.org/2025/x509");
      assertX509HashLeafMatchesClientId(payload.client_id, header.x5c[0]);
      expect(payload.state).to.equal((await getVPSession(sessionId)).state);
      if (method === "post") expect(payload.wallet_nonce).to.equal("wallet-nonce");
    });
  }

  for (const mode of [undefined, "direct_post"]) {
    it(`standard requests use ${mode || "direct_post.jwt by default"} and retain hash identity on retrieval`, async () => {
      const sessionId = `standard-mode-${mode || "default"}`;
      const query = { session_id: sessionId, request_uri_method: "get" };
      if (mode) query.response_mode = mode;
      const created = await request(app).get("/vp/request").query(query).expect(200);
      expect((await getVPSession(sessionId)).response_mode).to.equal(mode || "direct_post.jwt");
      const fetched = await request(app).get(`/vp/x509VPrequest/${sessionId}`).expect(200);
      const header = decodeProtectedHeader(fetched.text);
      const { payload } = await jwtVerify(fetched.text, await importX509(
        `-----BEGIN CERTIFICATE-----\n${header.x5c[0]}\n-----END CERTIFICATE-----`, "ES256"));
      expect(payload.response_mode).to.equal(mode || "direct_post.jwt");
      expect(payload.client_id).to.equal(new URL(created.body.deepLink).searchParams.get("client_id"));
    });
  }


  for (const compatibility of [false, true]) {
    it(`payment routes preserve plaintext ${compatibility ? "compatibility defaults" : "explicit overrides"}`, async () => {
      process.env.VERIFIER_CS02_COMPATIBILITY = String(compatibility);
      const sessionId = `payment-plaintext-${compatibility}`;
      const body = {
        session_id: sessionId, transaction_id: "tx-regression", merchant: "Test Shop",
        payee_id: "shop-1", currency: "EUR", amount: "12.34",
      };
      if (!compatibility) body.response_mode = "direct_post";
      await request(app).post("/ts12/payment/request").send(body).expect(200);
      expect((await getVPSession(sessionId)).response_mode).to.equal("direct_post");
    });
  }

  it("standard requests retain plaintext defaults in compatibility mode", async () => {
    process.env.VERIFIER_CS02_COMPATIBILITY = "true";
    const sessionId = "standard-compatibility-mode";
    await request(app).get("/vp/request").query({ session_id: sessionId }).expect(200);
    expect((await getVPSession(sessionId)).response_mode).to.equal("direct_post");
  });

  it("exposes all invocation schemes for the same strict CS-02 session", async () => {
    const res = await request(app).get("/generateVPRequestDCQLGET").query({ sessionId: "three-invocations" });
    expect(res.status, JSON.stringify(res.body)).to.equal(200);
    expect(res.body.qr).to.be.a("string");
    const original = new URL(res.body.deepLink);
    expect(original.protocol).to.equal("openid4vp:");
    for (const scheme of ["openid4vp", "eu-eaap", "haip-vp"]) {
      const invocation = new URL(res.body.deepLinks[scheme]);
      expect(invocation.protocol).to.equal(`${scheme}:`);
      expect(invocation.hostname).to.equal("");
      expect(invocation.search).to.equal(original.search);
    }
    expect((await getVPSession("three-invocations")).response_mode).to.equal("direct_post.jwt");
  });

  it("acknowledges a processed direct_post wallet error with HTTP 200 and records the failed session", async () => {
    const sessionId = "direct-post-access-denied-ack";
    await request(app).get("/generateVPRequestDCQL").query({ sessionId }).expect(200);

    const response = await request(app)
      .post(`/direct_post/${sessionId}`)
      .type("form")
      .send({ error: "access_denied", error_description: "AccessDenied" })
      .expect("Content-Type", /json/)
      .expect(200);

    expect(response.body).to.deep.equal({});
    const session = await getVPSession(sessionId);
    expect(session.status).to.equal("failed");
    expect(session.error).to.equal("access_denied");
    expect(session.error_description).to.equal("AccessDenied");
  });
});
