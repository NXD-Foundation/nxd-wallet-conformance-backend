import { expect } from "chai";
import express from "express";
import * as jose from "jose";
import request from "supertest";
import metadata from "../routes/metadataroutes.js";
import offers from "../routes/issue/vciStandardRoutes.js";
import { client } from "../services/cacheServiceRedis.js";
import { matchesAuthorizationServer, matchesCredentialIssuer } from "../utils/minimumIssuer.js";

const authorizationKeys = ["issuer","authorization_endpoint","token_endpoint","pushed_authorization_request_endpoint","response_types_supported","grant_types_supported","code_challenge_methods_supported","dpop_signing_alg_values_supported","token_endpoint_auth_methods_supported","client_attestation_signing_alg_values_supported","client_attestation_pop_signing_alg_values_supported"];

const pid = "urn:eu.europa.ec.eudi:pid:1";
const pre = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
const app = express().use(metadata).use(offers);

describe("minimum issuer", function () {
  const prior = process.env.SERVER_URL;
  afterEach(() => {
    if (prior === undefined) delete process.env.SERVER_URL;
    else process.env.SERVER_URL = prior;
  });
  for (const prefix of ["", "/rfc-issuer"]) {
    it("isolates metadata under " + (prefix || "/"), async () => {
      process.env.SERVER_URL = "https://issuer.example" + prefix;
      await Promise.all(["minimum", "minimum-preauth"].map(async profile => {
        const path = prefix + "/issuer/" + profile;
        const issuer = "https://issuer.example" + path;
        const {body} = await request(app).get("/.well-known/openid-credential-issuer"+path).expect(200);
        expect(body).to.have.keys("credential_issuer","credential_endpoint","nonce_endpoint","credential_configurations_supported");
        expect(body.credential_issuer).to.equal(issuer);
        expect(body.credential_endpoint).to.equal(issuer+"/credential");
        expect(body.nonce_endpoint).to.equal(issuer+"/nonce");
        expect(body.credential_configurations_supported).to.deep.equal({[pid]:{
          scope:pid, vct:pid, format:"dc+sd-jwt", cryptographic_binding_methods_supported:["jwk"],
          proof_types_supported:{jwt:{proof_signing_alg_values_supported:["ES256"]}}
        }});
        const keys = await request(app).get("/.well-known/jwt-vc-issuer"+path).expect(200);
        expect(keys.body.issuer).to.equal(issuer);
        expect(keys.body.jwks.keys).not.to.be.empty;
        for (const alias of ["oauth-authorization-server","openid-configuration"]) {
          const {body:as} = await request(app).get("/.well-known/"+alias+path).expect(200);
          expect(as).to.have.keys(authorizationKeys);
          expect(as.issuer).to.equal(issuer);
          expect(as.grant_types_supported).to.deep.equal(profile==="minimum"?["authorization_code"]:["authorization_code",pre]);
          expect(as.token_endpoint).to.equal(issuer+"/token_endpoint");
          expect(as.pushed_authorization_request_endpoint).to.equal(issuer+"/par");
          expect(as.token_endpoint_auth_methods_supported).to.deep.equal(["attest_jwt_client_auth"]);
          expect(as.client_attestation_signing_alg_values_supported).to.deep.equal(["ES256"]);
          expect(as.client_attestation_pop_signing_alg_values_supported).to.deep.equal(["ES256"]);
          expect(as).not.to.have.property("pre-authorized_grant_anonymous_access_supported");
        }
      }));
      const full = await request(app).get("/.well-known/oauth-authorization-server").expect(200);
      expect(full.body.grant_types_supported).to.include("refresh_token");
      const unsigned = await request(app).get("/.well-known/openid-credential-issuer"+prefix+"/issuer/minimum").expect(200);
      const signed = await request(app).get("/.well-known/openid-credential-issuer"+prefix+"/issuer/minimum").set("Accept","application/jwt").expect(200);
      const payload = jose.decodeJwt(signed.text);
      const {sub, iat, ...claims} = payload;
      expect(sub).to.equal(unsigned.body.credential_issuer);
      expect(iat).to.be.a("number");
      expect(claims).to.deep.equal(unsigned.body);
    });
  }
  it("keeps a full or credential-issuer path from completing another profile's authorization", () => {
    const minimum = {protocolProfile:"minimum", authorizationServerProfile:"minimum"};
    const selected = {protocolProfile:"multiple-as", authorizationServerProfile:"multiple-as-second"};
    expect(matchesAuthorizationServer({params:{}}, minimum)).to.equal(false);
    expect(matchesAuthorizationServer({params:{protocolProfile:"minimum"}}, minimum)).to.equal(true);
    expect(matchesCredentialIssuer({params:{protocolProfile:"multiple-as"}}, selected)).to.equal(true);
    expect(matchesAuthorizationServer({params:{protocolProfile:"multiple-as"}}, selected)).to.equal(false);
    expect(matchesAuthorizationServer({params:{protocolProfile:"multiple-as-first"}}, selected)).to.equal(false);
    expect(matchesAuthorizationServer({params:{protocolProfile:"multiple-as-second"}}, selected)).to.equal(true);
  });
  it("rejects unsupported grants, omitted tx_code, other credentials and faults", async () => {
    for (const variation of [{flow:"pre_authorized_code",tx_code_required:"true"},
      {issuer_profile:"minimum-preauth",flow:"pre_authorized_code"},{credential_type:"PhotoID"},{fault:""}]) {
      await request(app).get("/vci/offer").query({issuer_profile:"minimum",credential_type:pid,...variation}).expect(400);
    }
  });
  for (const issuer_profile of ["minimum","minimum-preauth"]) {
    it("binds the retrieved offer to "+issuer_profile, async () => {
      if (!client.isReady) await new Promise(resolve => client.once("ready",resolve));
      const pin = issuer_profile==="minimum-preauth";
      const {body} = await request(app).get("/vci/offer").query({issuer_profile,credential_type:pid,signature_type:"x509",
        flow:pin?"pre_authorized_code":"authorization_code",tx_code_required:String(pin)}).expect(200);
      const uri = new URL(new URL(body.deepLink).searchParams.get("credential_offer_uri"));
      const {body:offer} = await request(app).get(uri.pathname).expect(200);
      expect(offer.credential_issuer).to.match(new RegExp("/issuer/"+issuer_profile+"$"));
      const grant = offer.grants[pin?pre:"authorization_code"];
      expect(grant).not.to.have.property("authorization_server");
      if (pin) expect(grant.tx_code).to.be.an("object");
      else expect(grant.issuer_state).to.equal(body.sessionId);
    });
  }
});

describe("authorization server selection profiles", function () {
  for (const profile of ["single-as", "multiple-as"]) {
    for (const pin of [false, true]) {
      it(`publishes ${profile} and a matching offer for ${pin ? "pre-authorized" : "code"} issuance`, async () => {
        if (!client.isReady) await new Promise(resolve => client.once("ready", resolve));
        const response = await request(app).get("/vci/offer").query({issuer_profile:profile, credential_type:pid,
          signature_type:"x509", flow:pin?"pre_authorized_code":"authorization_code", tx_code_required:String(pin)}).expect(200);
        const offerUrl = new URL(new URL(response.body.deepLink).searchParams.get("credential_offer_uri"));
        const {body:offer} = await request(app).get(offerUrl.pathname).expect(200);
        const path = new URL(offer.credential_issuer).pathname;
        const {body:metadata} = await request(app).get("/.well-known/openid-credential-issuer" + path).expect(200);
        expect(metadata.authorization_servers).to.have.length(profile === "single-as" ? 1 : 2);
        for (const server of metadata.authorization_servers) expect(server).to.not.equal(offer.credential_issuer);
        const grant = offer.grants[pin ? pre : "authorization_code"];
        const serverPath = new URL(profile === "single-as" ? metadata.authorization_servers[0] : metadata.authorization_servers[1]).pathname;
        const {body:server} = await request(app).get("/.well-known/oauth-authorization-server"+serverPath).expect(200);
        expect(server.issuer).to.equal(profile === "single-as" ? metadata.authorization_servers[0] : metadata.authorization_servers[1]);
        await request(app).get("/.well-known/oauth-authorization-server"+path).expect(404);
        if (profile === "single-as") expect(grant).not.to.have.property("authorization_server");
        else expect(grant.authorization_server).to.equal(metadata.authorization_servers[1]);
      });
    }
  }
});

describe("invalid offer producer fixtures", function () {
  const cases = [
    ["single-as", "grant-authorization-server"],
    ["multiple-as", "grant-as-outside-list"],
    ["multiple-as", "grant-as-missing"],
  ];
  for (const [profile, fault] of cases) for (const pin of [false, true]) {
    it(`isolates ${fault} for ${pin ? "pre-authorized" : "authorization-code"} offers`, async () => {
      if (!client.isReady) await new Promise(resolve => client.once("ready", resolve));
      const previous = process.env.ITB_FAULTS_ENABLED;
      process.env.ITB_FAULTS_ENABLED = "true";
      try {
        const query = { issuer_profile:profile, credential_type:pid, signature_type:"x509",
          flow:pin?"pre_authorized_code":"authorization_code", tx_code_required:String(pin) };
        const control = await request(app).get("/vci/offer").query(query).expect(200);
        const faulty = await request(app).get("/vci/offer").query({...query,fault}).expect(200);
        const retrieve = async response => (await request(app).get(new URL(new URL(response.body.deepLink).searchParams.get("credential_offer_uri")).pathname).expect(200)).body;
        const normal = await retrieve(control);
        const mutated = await retrieve(faulty);
        const grantName = pin ? pre : "authorization_code";
        const grant = mutated.grants[grantName];
        const normalGrant = normal.grants[grantName];
        expect(mutated.credential_issuer).to.equal(normal.credential_issuer);
        expect(mutated.credential_configuration_ids).to.deep.equal(normal.credential_configuration_ids);
        if (fault === "grant-authorization-server") {
          expect(grant.authorization_server).to.not.equal(mutated.credential_issuer);
          expect(grant.authorization_server).to.match(/\/issuer\/single-as-server$/);
        }
        if (fault === "grant-as-outside-list") expect(grant.authorization_server).to.equal("https://unlisted.invalid");
        if (fault === "grant-as-missing") expect(grant).not.to.have.property("authorization_server");
        expect(Object.keys(grant).filter(k => k !== "authorization_server").sort()).to.deep.equal(Object.keys(normalGrant).filter(k => k !== "authorization_server").sort());
      } finally {
        if (previous === undefined) delete process.env.ITB_FAULTS_ENABLED; else process.env.ITB_FAULTS_ENABLED = previous;
      }
    });
  }
  it("rejects disabled, unknown, repeated and incompatible faults", async () => {
    const previous = process.env.ITB_FAULTS_ENABLED;
    try {
      delete process.env.ITB_FAULTS_ENABLED;
      await request(app).get("/vci/offer").query({issuer_profile:"single-as",credential_type:pid,fault:"grant-authorization-server"}).expect(400);
      process.env.ITB_FAULTS_ENABLED = "true";
      for (const fault of ["", "unknown", ["grant-authorization-server", "grant-authorization-server"], "grant-as-missing"]) {
        await request(app).get("/vci/offer").query({issuer_profile:"single-as",credential_type:pid,fault}).expect(400);
      }
    } finally { if (previous === undefined) delete process.env.ITB_FAULTS_ENABLED; else process.env.ITB_FAULTS_ENABLED = previous; }
  });
});
