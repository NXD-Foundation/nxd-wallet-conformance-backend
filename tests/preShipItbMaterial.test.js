import { expect } from "chai";
import { execFileSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { X509Certificate } from "node:crypto";
import forge from "node-forge";
import * as jose from "jose";
import { signCredentialIssuerMetadataFromConfiguredP12 } from "../utils/issuerMetadataSigning.js";
import { preparePreShipMetadataSigningMaterial } from "../scripts/preShipItbMaterial.js";

describe("pre-ship issuer metadata signing material", () => {
  it("builds the base metadata P12 from the listed WRPAC and matching key", async () => {
    const root = mkdtempSync(path.join(os.tmpdir(), "pre-ship-material-test-"));
    const temporaryDirectories = [];
    try {
      cpSync("certs/we-build-wrpac.pem", path.join(root, "we-build-wrpac.pem"));
      cpSync("certs/dev-i4mlab.aegean.gr.key.pem", path.join(root, "metadata.key"));
      const certificatePath = path.join(root, "certs", "we-build-wrpac.pem");
      const keyPath = path.join(root, "certs", "dev-i4mlab.aegean.gr.key.pem");
      mkdirSync(path.dirname(certificatePath), { recursive: true });
      cpSync(path.join(root, "we-build-wrpac.pem"), certificatePath);
      cpSync(path.join(root, "metadata.key"), keyPath);

      const material = await preparePreShipMetadataSigningMaterial({ root, env: {}, temporaryDirectories });
      const pem = execFileSync("openssl", ["pkcs12", "-in", material.path, "-nokeys", "-passin", "pass:webuild"], { encoding: "utf8" });
      expect(new X509Certificate(pem).fingerprint256).to.equal(new X509Certificate(readFileSync(certificatePath)).fingerprint256);
      const certificates = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g).map(value => new X509Certificate(value));
      expect(certificates).to.have.length(2);
      expect(certificates[1].ca).to.equal(true);
      expect(certificates[0].verify(certificates[1].publicKey)).to.equal(true);
      expect(temporaryDirectories).to.deep.equal([material.temporaryDirectory]);
    } finally {
      for (const directory of temporaryDirectories) rmSync(directory, { recursive: true, force: true });
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("preserves a required intermediate in the bundle and metadata x5c while omitting the root", async () => {
    const root = mkdtempSync(path.join(os.tmpdir(), "metadata-chain-test-"));
    const temporaryDirectories = [];
    const oldPath = process.env.ISSUER_METADATA_SIGNING_P12_PATH;
    const oldPassword = process.env.WEBUILD_P12_PASSWORD;
    try {
      const pairs = [0, 1, 2].map(() => forge.pki.rsa.generateKeyPair(2048));
      const certificates = pairs.map((pair, index) => {
        const cert = forge.pki.createCertificate();
        cert.publicKey = pair.publicKey; cert.serialNumber = `0${index + 1}`;
        cert.validity.notBefore = new Date("2020-01-01"); cert.validity.notAfter = new Date("2035-01-01");
        cert.setSubject([{ name: "commonName", value: ["Root", "Intermediate", "Metadata signer"][index] }]);
        cert.setIssuer([{ name: "commonName", value: index < 2 ? "Root" : "Intermediate" }]);
        cert.setExtensions([{ name: "basicConstraints", cA: index < 2 }, { name: "keyUsage", digitalSignature: true, keyCertSign: index < 2 }]);
        cert.sign(pairs[index === 0 ? 0 : index - 1].privateKey, forge.md.sha256.create());
        return forge.pki.certificateToPem(cert);
      });
      // P12 metadata signing uses ES256, so use a fresh EC leaf issued by the RSA intermediate.
      const certDir = path.join(root, "certs"); mkdirSync(certDir);
      writeFileSync(path.join(root, "intermediate.pem"), certificates[1]);
      writeFileSync(path.join(root, "intermediate.key"), forge.pki.privateKeyToPem(pairs[1].privateKey));
      const keyPath = path.join(certDir, "dev-i4mlab.aegean.gr.key.pem");
      execFileSync("openssl", ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", keyPath, "-out", path.join(root, "leaf.csr"), "-subj", "/CN=Metadata signer"], { stdio: "ignore" });
      execFileSync("openssl", ["x509", "-req", "-in", path.join(root, "leaf.csr"), "-CA", path.join(root, "intermediate.pem"), "-CAkey", path.join(root, "intermediate.key"), "-set_serial", "3", "-days", "1", "-out", path.join(root, "leaf.pem")], { stdio: "ignore" });
      const leaf = readFileSync(path.join(root, "leaf.pem"), "utf8");
      writeFileSync(path.join(certDir, "we-build-wrpac.pem"), [leaf, certificates[1], certificates[0]].join("\n"));
      const material = await preparePreShipMetadataSigningMaterial({ root, env: {}, temporaryDirectories });
      process.env.ISSUER_METADATA_SIGNING_P12_PATH = material.path;
      process.env.WEBUILD_P12_PASSWORD = "webuild";
      const jwt = await signCredentialIssuerMetadataFromConfiguredP12({ credential_issuer: "https://issuer.example" });
      const verified = await jose.jwtVerify(jwt, new X509Certificate(leaf).publicKey);
      const chain = verified.protectedHeader.x5c.map(value => new X509Certificate(Buffer.from(value, "base64")));
      expect(chain).to.have.length(2);
      expect(chain[1].fingerprint256).to.equal(new X509Certificate(certificates[1]).fingerprint256);
      expect(chain[0].verify(chain[1].publicKey)).to.equal(true);
    } finally {
      if (oldPath === undefined) delete process.env.ISSUER_METADATA_SIGNING_P12_PATH; else process.env.ISSUER_METADATA_SIGNING_P12_PATH = oldPath;
      if (oldPassword === undefined) delete process.env.WEBUILD_P12_PASSWORD; else process.env.WEBUILD_P12_PASSWORD = oldPassword;
      for (const directory of temporaryDirectories) rmSync(directory, { recursive: true, force: true });
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("prefers an explicitly configured deployment bundle", async () => {
    const pathValue = "/run/secrets/rfc-issuer/issuer-metadata.p12";
    const result = await preparePreShipMetadataSigningMaterial({ root: "/unused", env: { ISSUER_METADATA_SIGNING_P12_PATH: pathValue } });
    expect(result).to.deep.equal({ path: pathValue, temporaryDirectory: null });
  });
});
