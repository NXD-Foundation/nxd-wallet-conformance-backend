import * as jose from "jose";
import { X509Certificate } from "node:crypto";
import { loadWrpacSigningMaterial } from "./cryptoUtils.js";

export const SIGNED_ISSUER_METADATA_TYP = "openidvci-issuer-metadata+jwt";

/** HAIP metadata x5c carries the leaf and intermediates; the trust anchor is obtained separately. */
export function excludeSelfSignedRoots(certChain) {
  return certChain.filter((der, index) => {
    if (index === 0) return true;
    const certificate = new X509Certificate(Buffer.from(der, "base64"));
    return !(certificate.ca && certificate.checkIssued(certificate) && certificate.verify(certificate.publicKey));
  });
}

function requireEs256Material({ privateKeyPkcs8, certChain }) {
  if (typeof privateKeyPkcs8 !== "string" || !privateKeyPkcs8.includes("PRIVATE KEY")) {
    throw new Error("Issuer metadata signing material does not contain a PKCS#8 private key");
  }
  if (!Array.isArray(certChain) || certChain.length < 1 || certChain.some((cert) => !cert)) {
    throw new Error(
      "Issuer metadata signing requires an x5c chain with a leaf certificate"
    );
  }
}

/**
 * Produce OpenID4VCI signed Credential Issuer metadata.
 * The wallet validates the `sub`, `iat`, JOSE type, signature, and x5c chain.
 */
export async function signCredentialIssuerMetadata(metadata, signingMaterial) {
  const issuer = metadata?.credential_issuer;
  if (typeof issuer !== "string" || issuer.length === 0) {
    throw new Error("Credential Issuer metadata must contain credential_issuer before signing");
  }
  requireEs256Material(signingMaterial);

  const { privateKeyPkcs8, certChain } = signingMaterial;
  const payload = {
    ...metadata,
    sub: issuer,
    iat: Math.floor(Date.now() / 1000),
  };

  return new jose.SignJWT(payload)
    .setProtectedHeader({
      alg: "ES256",
      typ: SIGNED_ISSUER_METADATA_TYP,
      x5c: certChain,
    })
    .sign(await jose.importPKCS8(privateKeyPkcs8, "ES256"));
}

export async function signIssuerMetadataWithWrpac(metadata, profileId = null) {
  const prefix = profileId && `ISSUER_${profileId.toUpperCase().replaceAll("-", "_")}_ACCESS`;
  const material = loadWrpacSigningMaterial({
    certPath: prefix && process.env[`${prefix}_CERT_PATH`],
    keyPath: prefix && process.env[`${prefix}_KEY_PATH`],
  });
  return signCredentialIssuerMetadata(metadata, {
    ...material,
    certChain: excludeSelfSignedRoots(material.certChain),
  });
}
