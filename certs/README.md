# Certificates

Place the WE-BUILD verifier certificate material here for x509 and dc_api flows:

Canonical key-role inventory: `../utils/keyMaterialPaths.js` and
`../docs/knowledge.md`.

- **WE-BUILD-Verifier.p12** - Verifier leaf certificate and private key (set `WEBUILD_P12_PASSWORD`)
- **pidissuerca02_eu.pem** - PID Issuer CA 02 EU certificate used to extend JAR `x5c` for ES256 x509 flows

Used by:
- x509 flows (`x509_san_dns`, `x509_san_uri`, `x509_hash`) when `jar_alg` is `ES256`
- `dc_api` / `dc_api.jwt` response mode (for the verifier signing certificate)

Notes:
- `pidissuerca02_eu.pem` provenance: EUDI Android Wallet reference repo (`resources-logic/src/main/res/raw/pidissuerca02_eu.pem`)
- Override the CA PEM path with `WEBUILD_X5C_CA_PEM=/abs/or/relative/path.pem`
- Set `WEBUILD_X5C_ALLOW_LEAF_ONLY=true` only as an explicit interop fallback when the CA PEM is unavailable

Requirements:
- `openssl` must be installed and available on `PATH`

New remote CS-02 presentation sessions use the configured Raidiam WRPAC and
issuing CA for both ordinary and `trustFramework=true` requests. Trust-enabled
sessions also perform registration and trust validation. Ordinary requests omit
Raidiam `verifier_info` and therefore do not establish full CS-02 registration
coverage. CS-03 and CS-07 certificate selection is unchanged. Existing request
URIs retain their session's signing profile; create a new session to use the
current default.

## WE BUILD trust-suite deployment

The [main Compose file](../docker-compose.yml) mounts a single read-only
directory. Place `wrpac.key` in the host's `secrets/` directory or configure
`RFC_ISSUER_SECRETS_DIR`. The key must match the configured Raidiam WRPAC.
The default issuer, minimum profiles and role profiles share the verifier's
access identity. For a distinct registered access identity, set
`ISSUER_<PROFILE>_ACCESS_CERT_PATH` and `ISSUER_<PROFILE>_ACCESS_KEY_PATH`
(e.g. `PUB_EAA`). Supply the leaf and its intermediates in the certificate PEM.
Credential signing continues to use the role keys. Remove obsolete
`ISSUER_METADATA_SIGNING_P12_PATH` settings from deployments.

Keep the VM service's existing
`image:` and `SERVER_URL`, and copy the signing environment variables and
directory mount from the main Compose file into that service. Run
`docker compose pull` and `docker compose up -d --no-build` on the VM.

For VP-001, send `trustFramework=true` and omit `response_mode`.
The request must use `x509_hash` and the retrieved JAR must use
`direct_post.jwt` and include both registration entries in `verifier_info`.
