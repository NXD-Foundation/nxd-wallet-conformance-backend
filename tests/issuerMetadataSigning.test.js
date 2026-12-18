import { expect } from "chai";
import crypto from "crypto";
import { readFileSync } from "node:fs";
import * as jose from "jose";
import express from "express";
import request from "supertest";
import metadataRouter from "../routes/metadataroutes.js";
import {
  signIssuerMetadataWithWrpac,
  excludeSelfSignedRoots,
  SIGNED_ISSUER_METADATA_TYP,
  signCredentialIssuerMetadata,
} from "../utils/issuerMetadataSigning.js";

describe("signed Credential Issuer metadata", () => {
  const metadata = {
    credential_issuer: "https://issuer.example.com",
    credential_endpoint: "https://issuer.example.com/credential",
    credential_configurations_supported: {},
  };

  it("creates a verifiable ES256 metadata JWT with required claims", async () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", {
      namedCurve: "prime256v1",
    });
    const privateKeyPkcs8 = privateKey.export({ type: "pkcs8", format: "pem" });
    const jwt = await signCredentialIssuerMetadata(metadata, {
      privateKeyPkcs8,
      certChain: ["leaf-certificate", "issuing-ca-certificate"],
    });

    const { payload, protectedHeader } = await jose.jwtVerify(jwt, publicKey, {
      typ: SIGNED_ISSUER_METADATA_TYP,
    });
    expect(protectedHeader).to.include({ alg: "ES256", typ: SIGNED_ISSUER_METADATA_TYP });
    expect(protectedHeader.x5c).to.deep.equal(["leaf-certificate", "issuing-ca-certificate"]);
    expect(payload.sub).to.equal(metadata.credential_issuer);
    expect(payload.iat).to.be.a("number");
    expect(payload.credential_endpoint).to.equal(metadata.credential_endpoint);
  });

  it("retains JSON discovery for JSON-only callers", async () => {
    const app = express();
    app.use("/", metadataRouter);
    const response = await request(app)
      .get("/.well-known/openid-credential-issuer")
      .set("Accept", "application/json")
      .expect(200);
    expect(response.headers["content-type"]).to.include("application/json");
    expect(response.body.credential_issuer).to.be.a("string");
  });

  for (const profile of ["", "minimum-preauth", "pid", "eaa", "pub-eaa", "qeaa"]) {
    it(`signs ${profile || "default"} discovery with the Raidiam access chain`, async () => {
      const old = process.env.ISSUER_PROFILES_ENABLED;
      const url = process.env.SERVER_URL;
      try {
        process.env.ISSUER_PROFILES_ENABLED = "true";
        process.env.SERVER_URL = "https://dev-i4mlab.aegean.gr/rfc-issuer";
        const suffix = profile ? "/issuer/" + profile : "";
        const response = await request(express().use(metadataRouter))
          .get("/.well-known/openid-credential-issuer/rfc-issuer" + suffix)
          .set("Accept", "application/jwt").expect(200);
        const chain = jose.decodeProtectedHeader(response.text).x5c;
        expect(chain).to.have.length(2);
        const [leaf, ca] = chain.map(der => new crypto.X509Certificate(Buffer.from(der, "base64")));
        expect(ca.subject).to.include("EUDI Sandbox Issuing CA - G1");
        expect(leaf.verify(ca.publicKey)).to.equal(true);
        const { payload } = await jose.jwtVerify(response.text, leaf.publicKey, { algorithms: ["ES256"] });
        expect(payload.sub).to.equal(process.env.SERVER_URL + suffix);
        expect(payload.credential_issuer).to.equal(payload.sub);
      } finally {
        if (old === undefined) delete process.env.ISSUER_PROFILES_ENABLED;
        else process.env.ISSUER_PROFILES_ENABLED = old;
        if (url === undefined) delete process.env.SERVER_URL;
        else process.env.SERVER_URL = url;
      }
    });
  }

  it("honours explicit access overrides without reverting to a role key", async () => {
    const old = process.env.ISSUER_PID_ACCESS_KEY_PATH;
    try {
      process.env.ISSUER_PID_ACCESS_KEY_PATH = "certs/missing-access.key";
      let error;
      try {
        await signIssuerMetadataWithWrpac(metadata, "pid");
      } catch (e) {
        error = e;
      }
      expect(error?.message).to.include("missing-access.key");
    } finally {
      if (old === undefined) delete process.env.ISSUER_PID_ACCESS_KEY_PATH;
      else process.env.ISSUER_PID_ACCESS_KEY_PATH = old;
    }
  });

  it("removes self-signed roots from metadata chains", () => {
    const chain = readFileSync("certs/we-build-wrpac.pem", "utf8")
      .match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g)
      .map(pem => new crypto.X509Certificate(pem).raw.toString("base64"));
    expect(chain.length).to.be.greaterThan(1);
    expect(excludeSelfSignedRoots(chain)).to.deep.equal([chain[0]]);
  });

  it("does not downgrade JWT metadata requests when signing is unavailable", async () => {
    const originalPath = process.env.TRUST_WRPAC_KEY_PATH;
    process.env.TRUST_WRPAC_KEY_PATH = "certs/does-not-exist.key";
    const app = express();
    app.use("/", metadataRouter);

    try {
      const response = await request(app)
        .get("/.well-known/openid-credential-issuer")
        .set("Accept", "application/jwt")
        .expect(503);
      expect(response.headers["content-type"]).to.include("application/json");
      expect(response.body.error).to.equal("temporarily_unavailable");
    } finally {
      if (originalPath === undefined) delete process.env.TRUST_WRPAC_KEY_PATH;
      else process.env.TRUST_WRPAC_KEY_PATH = originalPath;
    }
  });
});
