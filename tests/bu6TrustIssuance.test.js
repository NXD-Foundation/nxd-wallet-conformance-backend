import { strict as assert } from "node:assert";
import * as jose from "jose";
import { handleImmediateCredentialIssuance } from "../routes/issue/sharedIssuanceFlows.js";
import { BU6_POX_VCT, BU6_EUCC_VCT } from "../utils/bu6CredentialPayloads.js";
import { loadProfileCredentialSigningMaterial } from "../utils/issuerProfileSigning.js";
import { signCredentialStatusList } from "../utils/credentialStatusList.js";
import { handleCredentialGenerationBasedOnFormatDeferred } from "../utils/credGenerationUtils.js";

describe("BU6 default issuer with trust enabled", () => {
  for (const [vct, profile] of [[BU6_POX_VCT, "qeaa"], [BU6_EUCC_VCT, "pub-eaa"]]) {
    it(`uses the ${profile} certificate instead of PID for immediate and deferred issuance and status`, async () => {
      const { publicKey, privateKey } = await jose.generateKeyPair("ES256");
      const jwk = await jose.exportJWK(publicKey);
      const proof = await new jose.SignJWT({ iss: "holder", nonce: "test" })
        .setProtectedHeader({ alg: "ES256", typ: "openid4vci-proof+jwt", jwk })
        .sign(privateKey);
      const session = { signatureType: "x509", trustPolicy: { mode: "webuild", profile: "webuild-wp4-pilot" } };
      const requestBody = { proofs: { jwt: [proof] } };
      const response = await handleImmediateCredentialIssuance(requestBody, session, vct);
      const jwt = response.credentials[0].credential.split("~")[0];
      const { x5c } = loadProfileCredentialSigningMaterial(profile);
      const key = await jose.importX509(`-----BEGIN CERTIFICATE-----\n${x5c[0]}\n-----END CERTIFICATE-----`, "ES256");
      const { status, iss } = jose.decodeJwt(jwt);
      const statusJwt = await signCredentialStatusList(status.status_list.uri.split("/").pop(), { issuer: iss });
      const deferred = await handleCredentialGenerationBasedOnFormatDeferred({ ...session, requestBody }, iss);
      for (const token of [jwt, statusJwt, deferred.split("~")[0]]) {
        const { protectedHeader } = await jose.compactVerify(token, key);
        assert.equal(protectedHeader.x5c[0], x5c[0]);
      }
    });
  }
});
