import { strict as assert } from "node:assert";
import fs from "node:fs";
import { decodeJwt, decodeProtectedHeader } from "jose";
import { getMicroCredentialSDJWTData } from "../utils/credPayloadUtil.js";
import { handleCredentialGenerationBasedOnFormat } from "../utils/credGenerationUtils.js";
import { MICRO_CREDENTIAL_DCQL_QUERY } from "../utils/routeUtils.js";

describe("mock micro-credential issuance and presentation", () => {
  it("publishes rulebook SD-JWT metadata and a rulebook-shaped mock payload", () => {
    const issuer = JSON.parse(fs.readFileSync("data/issuer-config.json", "utf8"));
    const config = issuer.credential_configurations_supported.MicroCredential;
    assert.equal(config.format, "dc+sd-jwt");
    assert.equal(config.vct, "https://webuildconsortium.eu/credentials/microcredential/1.0");
    const payload = getMicroCredentialSDJWTData();
    for (const claim of ["attestation_legal_category", "identifier", "title", "givenName", "familyName", "issuerCountry", "awardingBody", "issuanceDate", "learningOutcomes", "ECTS", "typeOfAssessment", "formOfParticipation", "qualityAssurance"]) {
      assert.ok(Object.hasOwn(payload.claims, claim), `missing ${claim}`);
    }
    assert.equal(payload.claims.attestation_legal_category, "non-qualified-EAA");
    assert.ok(!Object.hasOwn(payload.claims, "volumeOfLearning"));
    assert.deepEqual(payload.disclosureFrame, { _sd: Object.keys(payload.claims) });
  });

  it("issues SD-JWT with the rulebook VCT when selected by its configuration ID", async () => {
    const { publicKey, privateKey } = await import("jose").then(m => m.generateKeyPair("ES256"));
    const jwk = await import("jose").then(m => m.exportJWK(publicKey));
    const proof = await new (await import("jose")).SignJWT({ iss: "holder", aud: "http://localhost:3000", nonce: "test" })
      .setProtectedHeader({ alg: "ES256", typ: "openid4vci-proof+jwt", jwk }).sign(privateKey);
    const token = await handleCredentialGenerationBasedOnFormat({ vct: "MicroCredential", proofs: { jwt: [proof] } }, { signatureType: "kid-jwk", isHaip: false }, "http://localhost:3000", "dc+sd-jwt");
    assert.equal(decodeProtectedHeader(token).typ, "dc+sd-jwt");
    assert.equal(decodeJwt(token).vct, "https://webuildconsortium.eu/credentials/microcredential/1.0");
  });

  it("requests only the focused achievement claims in the microcredential DCQL profile", () => {
    const query = MICRO_CREDENTIAL_DCQL_QUERY.credentials[0];
    assert.equal(query.format, "dc+sd-jwt");
    assert.deepEqual(query.meta.vct_values, ["https://webuildconsortium.eu/credentials/microcredential/1.0"]);
    assert.ok(query.claims.some(c => c.path[0] === "learningOutcomes"));
    assert.ok(query.claims.some(c => c.path[0] === "ECTS"));
    assert.ok(!query.claims.some(c => ["dateOfBirth", "mail", "nationalID", "level", "grade"].includes(c.path[0])));
  });
});
