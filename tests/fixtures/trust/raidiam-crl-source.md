# Raidiam CRL regression fixture

`raidiam-issuer-20261125.crl` is the public DER CRL retrieved from
http://crl.pki.sandbox.eudi.raidiam.io/issuer.crl on 25 November 2026.
OpenSSL verified its signature against `certs/raidiam/eudi-sandbox-issuing-ca-g1.pem`.
Its validity window is 25 November 2026 09:36:16 UTC to 26 November 2026 09:36:16 UTC.
Tests use a fixed evaluation time and do not fetch this URL.
The CRL uses SHA-256 while the issuing CA certificate uses SHA-512, reproducing
verification failure caused by importing the CA key with its certificate hash.
