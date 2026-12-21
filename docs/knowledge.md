# Project Knowledge Base

## Purpose

This file is the maintained entry point for project knowledge. It records the
current architectural context, decisions, known constraints, and the document
to consult for detail. It is not a normative specification, API reference, or
replacement for the evidence in the linked source documents.

Use it to orient implementation, review, and investigation work quickly. For
behaviour that affects interoperability or conformance, follow the linked
source of truth and then verify the current code and tests.

Agents should load the [project-knowledge](../.cursor/skills/project-knowledge/SKILL.md)
skill at task start so work follows this file's authority order, ITB/ITB+
meaning, and Fast Lookup routing.

## Project At A Glance

This repository is a configuration-driven Node.js/Express service with three
related roles:

- An OpenID4VCI 1.0 credential issuer.
- An OpenID4VP 1.0 credential verifier.
- A companion wallet-holder service under `wallet-client/` for exercising the
supported issuance and presentation flows.

Together, these three components are the WE BUILD Interoperability Test Bed
Plus (ITB+) reference deployment maintained in this repository. For future
references and discussions, treat **this codebase** — its current routes,
configuration, wallet client, and tests — as what "ITB" or "ITB+" means here,
unless a document explicitly points at the upstream WP4 ITB specification or
a separately hosted instance. The WE BUILD CS profiles describe what the test
bed is meant to validate; this repository is the running implementation that
ITB+ scenarios exercise against. Protocol checks are implemented in this
codebase as well: the issuer, the verifier, and `wallet-client/` perform them,
and an ITB suite drives those implementations.

The minimum-profile and negative-test implementation tracks configured case coverage in [the conformance inventory](conformance/README.md). The inventory distinguishes configured cases from execution evidence and records remaining gaps. Coverage `pending` means a case has neither a local runner entry nor a catalog entry. Missing catalog entries and missing local-runner entries are reported separately, and an unchecked plan item is not a completed deliverable. `MIN-VER-001` is configured on both sides: the minimum wallet presents only the disclosures named by the request, and the verdict reads those counts. That configuration is not an execution result. `single-as` and `multiple-as` advertise authorization servers on paths distinct from the credential issuer; only the selected path can complete that session. `MIN-VCI-003` is the code grant on `minimum-preauth`, scored only when `MIN-VCI-001` has shown the code-only profile. Historical `VCI-006` and `VCI-008` stay runnable and do not count as current positive evidence. A capability is `not-applicable` only when `ITB_CAPABILITIES` sets it false.

### ITB+ test case definitions

The ITB+ test case definitions are maintained in the companion Java repository
at `/home/ni/code/java/ewc-poc`. The WE BUILD catalogue suites are in
`/home/ni/code/java/ewc-poc/itb-catalog-suites`. Aptitude suites are split by
role: issuance in
`/home/ni/code/java/ewc-poc/apt-vci-test-suite`, verification in
`/home/ni/code/java/ewc-poc/apt-vp-test-suite`, and relying-party wallet-client
tests in `/home/ni/code/java/ewc-poc/apt-wallet-client-test-suite`.

The primary supported credential families are SD-JWT VC, JWT VC, and
`mso_mdoc` (mDL/PID). The default issuer also issues the BU6 Swedish PID
`urn:eudi:pid:se:1`, Power of Representation
`https://credentials.webuild.eu/power-of-x/v7`, and EU Company Certificate
`uri:eu.eudi.eucc.1`. Those three are advertised again on the pid, qeaa, and
pub-eaa role profiles respectively. For trust-enabled X.509 issuance the default
issuer uses the QEAA certificate for Power of Representation and the public EAA
certificate for EU Company Certificate, including their status lists. The Swedish
PID keeps the default PID certificate. Each of them always carries this issuer's
Token Status List, because each stays valid for more than 24 hours. Redis provides session, state, nonce, and deferred
issuance storage. The public protocol shape is mostly configured through
`data/issuer-config.json`, `data/verifier-config.json`, and
`data/oauth-config.json`.

### Session And Log Context

Native Android reporting (`routes/walletReporting.js`) accepts bounded structured
`diagnostic` events as well as milestones; these events participate in the same
acknowledgement and completion sequence contract. See
[wallet-reporting.md](wallet-reporting.md#android-diagnostic-batches).

Sessions remain Redis-only and retain their existing service-specific keys and
TTLs: pre-authorized issuance, authorization-code issuance, VP, and wallet
test sessions are separate lifecycles with distinct session IDs. Every newly
stored session also contains a versioned `sessionContext` envelope. It is the
canonical location for lifecycle, nonce/client/audience/transaction bindings,
trust policy and decisions, credential revocation, and correlation metadata;
legacy flat fields stay present while routes are migrated. Issuance sessions
record `sessionContext.revocation.enabled`, mirrored to `revocationEnabled`.
Pre-authorized, authorization-code, DC API, and batch offer builders copy that
flag from the offer request. While revocation is enabled, revocable SD-JWT
credentials that share a signing key share one active status list and receive a random unused index in
that list. A different certificate or key gets its own list. The published
Status List Token is signed with that credential key and repeats the
credential header's `x5c` or `kid`. The retrieval path is `/credential-status/{listId}`. `/status-lists/`
belongs to the wallet provider's WIA and KA lists. An offer may also set `issueRevoked=true`; the issuer then marks
that index INVALID before the credential response is returned, so a wallet
under test receives an already-revoked credential. A credential request cannot supply `status` or
`status_reference`. Deferred issuance signs the credential once and returns
that same token on later polls. Status-list cache lifetime is the earliest of
`exp`, fetch time plus `ttl` (60 seconds when `ttl` is absent), and five
minutes. The 60-second clock skew applies only to accepting `iat` and `exp`.

Wallet `[TRUST] wallet decision` log entries expose the complete persisted decision
under `data`, including list evidence, policy, timestamps and revocation results.
Rejected entity matching also records the presented certificate subjects, issuers,
fingerprints and validity, evaluated lists, listed service anchors and candidate
path errors. ITB+ can fetch this structured evidence through the existing wallet
`/logs/:sessionId` endpoint; the public log view preserves `data` in full.

Session logs remain separate append-only Redis records, not mutable arrays in
the session object. Issuer/verifier logs use `session-logs:<sessionId>` and the
wallet uses `wallet:logs:<sessionId>`; existing `/logs` APIs and their current
retention (30 minutes and one hour respectively) are unchanged. Log correlation
is async-scoped with `AsyncLocalStorage`, so concurrent requests cannot assign
one session's console output to another session.

This repository is a test framework: `/logs` intentionally exposes captured
protocol diagnostics for interoperability analysis, including complete protocol
payloads when a caller logged them. Long or multiline messages include a short
`message` summary and preserve their original text in `detail`; structured
`data` or `metadata` is returned in full. This is not a production-safe public
logging interface and must not be exposed with real credentials or tokens.

The logging-context migration is complete: issuer, verifier, and wallet-client
entry points use the shared async context, and the former process-global
`setSessionContext`/`clearSessionContext` API has been removed. Flat session
fields remain intentionally as protocol compatibility fields; the versioned
`sessionContext` is the canonical internal representation.

**Wallet ITB auth handoff:** For authorization-code issuance, the headless
wallet can suspend after PAR and return `status: "AUTHORIZATION_REQUIRED"` with
a wallet-generated `authorizationUrl` when `WALLET_AUTH_HANDOFF=true` or
`/session` includes `authHandoff: true`. The tester completes login/consent/MFA
in a browser; the AS redirects to the wallet's public HTTPS
`GET /oauth/callback`; the wallet retains PKCE/state, finishes token + credential
issuance, and ITB polls `GET /session-status/:sessionId` for `ok` or `failed`.
Default blocking behaviour (`redirect_uri=openid4vp://`, server-side `/authorize`
fetch) is unchanged when handoff is off. Detail:
[wallet-client/docs/auth-handoff-itb.md](../wallet-client/docs/auth-handoff-itb.md).

CS-01 PAR does not require an authorization-request `nonce`, following
[upstream issue #412](https://github.com/webuild-consortium/wp4-architecture/issues/412)
and NOTE CS01_06 in the updated specification. Both `/par` and `/authorize/par`
accept its omission and preserve it when supplied for compatibility. `state`
and PKCE requirements remain in place; credential-proof and DPoP nonces retain
their separate validation rules. The checked-in CS-01 snapshot predates this clarification.

New pre-authorized sessions for `urn:eu.europa.ec.eudi:pid:1` require WIA client authentication at the token endpoint. Other credentials and previously stored sessions retain their configured policy.

The authorization endpoint requires a nonblank pushed request URI and rejects direct authorization requests, following CS-01 §7.3.

Issuer PAR requests are shared in Redis under `par-requests:<request_uri>`
with the advertised 90-second TTL, so browser authorization can reach a
different issuer worker. All workers must use the same Redis database.
Missing/expired PAR references return HTTP 400 directly; unavailable PAR
storage returns HTTP 503 at `/authorize` instead of a wallet deep-link error.

## Authority And Reading Order

When documents disagree, use this order of authority:

1. Published normative specifications and RFCs.
2. The applicable WE BUILD conformance specification in `docs/core/`.
3. Current code, configuration, and automated tests, which establish what this
  deployment actually does.
4. Project decision, matrix, plan, and interop documents in `docs/`.

WE BUILD conformance specifications live only in `docs/core/`. Do not keep
parallel top-level `cs-0*.md` copies; a previous CS-02 duplicate had already
drifted (`openid4vp://present` vs the approved empty-authority form).

[CS-006 v1.1](core/cs-06-issuance-of-relying-party-access-and-registration-certificates.md)
(25 August 2026, user-supplied copy) covers access and registration certificate
issuance, certificate profiles, revocation (§7.6), and trusted-list integration
(§7.7).

The user-supplied [CS-018 baseline trust validation](core/cs-18-baseline-trust-validation.md)
defines issuer WRPRCs in `issuer_info` as optional unless the credential
Rulebook requires one. A present WRPRC must pass WU-TV-16; failures stop
issuance (UP-TV-17). See §7.3, ISS-TV-08, and §9 item 13. This is a profile
requirement. Trust-enabled wallet issuance now validates a present
`issuer_info` registration JWT before either issuance flow starts, binding it
to the metadata WRPAC subject identifier and the selected credential format/type.
Missing registration remains allowed; no Rulebook requirement is configured.
The implementation supports JWT registrations and status lists signed with the
registration signing key; delegated status signers and CWT registrations are
not supported and fail closed.

For presented WRPAC chains, pilot and draft trust validation now require a
listed CA anchor and validated revocation evidence for non-anchor certificates.
Unavailable status stops issuance. Certificate revocation currently supports
CRLs only; OCSP-only certificates fail closed pending OCSP support. The
CRL reader supports HTTP distribution points (authenticity is established by
the issuer signature), and verifies using the CRL signature algorithm rather
than the algorithm used to sign the issuer certificate.
The legacy `certs/we-build-wrpac.pem` lacks revocation endpoints. Use the
Raidiam WRPAC for signed issuer metadata and WE BUILD requests.

WE BUILD trust-framework documentation is snapshotted in
[`docs/trust/`](./trust/SOURCE.md) from
[webuild-consortium/wp4-trust-group](https://github.com/webuild-consortium/wp4-trust-group).
Treat ETSI/eIDAS texts as normative (item 1). Treat WP4 task documents as
WE BUILD design guidance that this deployment implements through `trust/`
when a session opts in with `trustFramework=true`. The snapshot is not live
LoTL content; runtime still fetches the published LoTL and referenced lists.

## Architectural Decisions And Constraints

### CS-13 intermediary presentation

For trust-enabled OpenID4VP presentations, the wallet accepts a signed RP WRPRC
whose `intermediary.sub` matches the WRPAC subject identifier. It checks the
registrar dataset and DCQL scope against that RP registration and logs RP
identity, registration evidence, and an optional intermediary-name mismatch in
wallet session logs. Direct-RP binding remains in effect without an intermediary
member. Registration failures fail closed. This headless wallet does not display
or obtain user approval or parse an undefined WRPAC association encoding.

ISO/IEC 18013-5 proximity presentation is out of scope for now. This includes
`euWrprc` in the `ItemsRequest.requestInfo` of each document request.
Remote OpenID4VP uses the WRPAC chain in the signed Request Object's `x5c`
header and the WRPRC in `verifier_info`, including when the wallet presents an
`mso_mdoc` credential.

### Raidiam relying-party registration certificates

WE BUILD remote CS-02 and CS-07 presentation/payment requests use the same
configured Raidiam WRPAC with or without `trustFramework=true`. The signing
key, leaf and issuing CA must be provisioned for both modes (`TRUST_WRPAC_KEY_PATH`,
`TRUST_WRPAC_CERT_PATH`, `TRUST_WRPAC_CA_PATH`). See [local key storage and Docker builds](../README.md#we-build-verifier-test-key).
The invocation and signed request share the leaf-derived `x509_hash`. Existing sessions pinned to
`eudi-p12` retain their original identity until expiry.

Ordinary requests do not require the registration store or perform the optional
trust checks. They still omit `verifier_info`, so CS-02 v1.2 registration
coverage requires explicit `trustFramework=true` cases. CS-03 (including DC API
qualified signing) retains its existing certificate selection and registration behaviour.

Trust-enabled requests require a locally activated, trusted WRPRC
for the selected scenario and include its base64url-encoded registration token.
Missing or untrusted certificates still fail request generation; dataset-only
requests do not bypass this policy. Both selections are pinned in the VP session.
The wallet applies the signed-token, identity, dataset and scope checks when
trust enforcement is enabled; WRPRCs are registration JWTs, not X.509 access
certificates.

For trust-enabled presentations, the wallet also accepts `verifier_info` with a
registration certificate and no registrar dataset. It verifies the WRPRC and
checks the DCQL request against its single unambiguous credential scope; a
present dataset remains subject to the existing consistency checks. This is an
interoperability mode, not a claim that certificate-only requests meet CS-02
v1.2, which requires the dataset. Verifier generation continues to send both.

Use `node scripts/provisionRaidiamWrprc.js` to register/renew the 13 checked-in
scenarios. It uses separate mTLS transport credentials, retains issued tokens
that fail validation in quarantine, and activates only verified registrations.
See [registration setup](../data/trust/intended_uses/README.md) for configuration,
scenario mappings, the test-infrastructure privacy URL and current live trust
limitations. No automatic trust-anchor fallback is added for Raidiam.

The live IDunion WRPRC-provider LoTE now lists the exact Raidiam registration
signer. A directly listed non-CA WRPRC signer may omit Key Usage; an explicit
usage restriction still applies, and WRPAC requirements are unchanged. See
[signer validation and activation](./raidiam-wrprc-signer-validation.md) for the
RFC/ETSI rationale, scope, and `--activate-quarantined` command. On 21 October
2026 all 13 retained WRPRCs passed live trust, signature, expiry, binding, scope
and dataset checks and were activated; original quarantine files remain retained.

### Opt-in CS-18 draft trust validation

Trust-enabled requests default to pilot validation and may opt into the pinned
CS-18 draft rules with `trustValidationMode: "cs18-draft"`. This mode is a
partial implementation and is not a full CS-18 conformance claim. See
[CS-18 trust validation](./cs18-trust-validation.md) for the implemented
foundation, acceptance policy, and remaining work.




### CS-01 High-Assurance Issuance

- The wallet checks the selected JWT proof's `key_attestations_required`
  metadata against the generated key attestation's `key_storage` and
  `user_authentication` claims, using the CS-01 ISO 18045 level ordering.
  Unsupported or malformed requirements and insufficient levels fail before
  the credential request. Attestation material remains a local test fixture;
  this comparison does not establish certification or issuer trust.
- The CS-01 reference target is SD-JWT-VC issuance through PAR, PKCE S256,
sender-constrained tokens (such as DPoP or mTLS), Wallet Unit Attestation
(WUA) client authentication, and a credential proof bound to the Wallet
Unit subject key.
- Deferred issuance uses `transaction_id`, not `acceptance_token`.
- General OpenID4VCI compatibility modes may be deliberately less strict. Do
not describe them as CS-01 conformant.
- The checked-in CS-01 profile text is **v1.4** (October 2026, PR #355
alignment). Initial issuance grants are `authorization_code` and `pre-authorized_code`. Pre-authorized
issuance is normative in v1.3 and implemented for `webuild-cs01` without
weakening WUA, DPoP, or proof binding.
- Authorization-code PAR MUST include `dpop_jkt`, the SHA-256 JWK thumbprint of
the actual DPoP key. The wallet retains separate WIA authentication and DPoP
keys through PAR, browser handoff, token and nonce retries; pre-authorized
token requests omit `dpop_jkt` (CS-01 §7.4).
- CS-04 follows the TS-03 v1.5.2 relaxation proposed in upstream PR #355:
WIA PoP verifies under WIA `cnf`, while token DPoP may use a different key.
CS-05/BWIA key-equality requirements remain unchanged. See
[alignment details](./cs04-independent-dpop-keys.md).
- Re-issuance uses `grant_type=refresh_token` with independent WIA/DPoP keys and the same nonce
retry behaviour as the authorization-code token request; a `use_dpop_nonce`
challenge must not consume the refresh token. The issuer rotates refresh
tokens atomically on each successful refresh and binds them to the DPoP `jkt`,
client identity, and authorized credential configurations. Current valid WIA
JWTs may replace the original WIA while retaining those bindings. The
issuance session is kept for the refresh-token lifetime (30 days by default),
and a pre-authorized refresh updates that pre-auth session. Access-token expiry
is enforced independently of session retention, and stale session saves cannot
undo refresh rotation. Configuration binding follows the token request's
authorized selection. The wallet-client
stores refresh metadata with the credential, including issuance through multiple
credential identifiers, and exposes headless `POST /reissue`
for manual or pre-expiry re-issuance (CS-01 §6.4, §7.8, §9). It persists the
rotated token before requesting the replacement, retains the old credential
until validation succeeds, preserves the original wallet trust policy, and
uses refreshed credential identifiers when advertised, and returns differences
between reconstructed SD-JWT claims. Temporary refusals
use at most three attempts with back-off within the deferred-poll timeout;
`invalid_grant` immediately requires re-authorization.
- CS-01 pre-authorized offer endpoints require WUA and always advertise
`tx_code`. Initial pre-authorized grants expire independently of refresh
sessions, are redeemed atomically once, and are invalidated after five wrong
transaction-code attempts by default (`PRE_AUTH_TX_CODE_MAX_ATTEMPTS`).
Generic compatibility offer endpoints may still omit `tx_code`. The `txCode`
returned alongside a test offer is an ITB harness output; deployed issuer
processes must deliver that code to the Holder separately from the offer.
- The [pre-authorized-flow plan](./cs01-pre-authorized-flow-relaxation-plan.md)
records the earlier v1.0 reading (authorization-code-only) before v1.3 made
pre-auth normative.

Sources: [CS-01](./core/cs-01-credential-issuance%20%281%29.md),
[attestation options](./haip-etsi-wallet-attestation-options.md), and
[pre-authorized-flow plan](./cs01-pre-authorized-flow-relaxation-plan.md).

### OpenID4VCI JWT Proof `iss`

- Credential-request JWT proofs (`openid4vci-proof+jwt`) use `iss` as the
OAuth `client_id` of the Client making the Credential request, not the
holder subject DID/JWK. Holder binding material stays in the JOSE header
(`jwk` / `kid` / `x5c`) and KA `attested_keys`.
- `iss` is OPTIONAL when the client authenticated at `/token`. If present it
MUST equal that `client_id`, including Attestation-Based Client
Authentication where `client_id` is the WIA `sub` / PoP `iss`.
- `iss` MUST be omitted when the access token came from pre-authorized code
through anonymous token access (`pre-authorized_grant_anonymous_access_supported`).
- The reference holder sets `iss` to the token `client_id` for authenticated
issuance. The issuer stores that binding at token time and rejects a
present `iss` that does not match, or any `iss` on an anonymous pre-auth
token.

Sources: [OpenID4VCI 1.0](./rfc/openid-4-verifiable-credential-issuance-1_0.html)
Appendix F.1 and §G.3.1.

### CS-07 DC API Issuance

- The issuer exposes pre-flight DC API issuance through `POST /vci/dc-api/offer` and the browser adapter in `clients/dc-api/issuer-client.js`. The adapter prepares first, then invokes `navigator.credentials.create()` with `openid4vci-v1` from the user gesture. Existing OID4VCI endpoints perform the actual issuance.
- Offers support the configured pre-authorized, transaction-code, and authorization-code PID scenarios. An optional `credentials` list selects advertised SD-JWT configurations and stores caller claims by configuration ID; issuer-owned credential fields and mdoc caller payloads are rejected.
- The response includes an equivalent same-session offer fallback and a separate bearer capability for read-only status. Server issuance progress comes from credential issuance; browser promise resolution does not mark issuance complete.
- Automated tests cover the route contract, payload validation, status capability handling, and browser adapter. Native browser/wallet interoperability remains pending because the W3C draft still marks the OpenID4VCI integration as coming soon. The implementation has no native provider in `wallet-client/`.

Source: [CS-07 issuer implementation](./cs07-dc-api-issuer-implementation-plan.md) and [CS-07](./core/cs-07-credential-presentation-dc-api-updated.md) §6.3.

### CS-04 Key Attestation Interoperability

- CS-04 remains the governing WE BUILD structure for WIA/KA issuance:
`attested_keys`, `key_storage`, `user_authentication`, `certification`, and
`key_storage_status` are retained, with short-lived KA tokens and proof
binding to `attested_keys[0]`.
- The wallet-client Wallet Provider publishes IETF Token Status List
  JWTs for WIA (`client_status.status`) and KA (`key_storage_status.status`)
  at `GET /status-lists/wia/1` and `GET /status-lists/ka/1`. CS-04 pins
  [draft-ietf-oauth-status-list-20](./rfc/draft-ietf-oauth-status-list-20.txt)
  for that wire format (`typ: statuslist+jwt`, `bits` 1/2/4/8, ZLIB/DEFLATE,
  LSB-first packing). The wallet-client publisher still emits `bits: 1`.
  CS-01 attestations advertise those URIs from
  `WALLET_PROVIDER_URL`, keep status maintenance at least 31 days ahead of
  presentation, and retain list entries until that `exp`. On WUA-required
  issuance the issuer fetches each advertised `status_list.uri` and verifies the
  Status List JWT first with the Wallet Provider key that authenticated the
  WIA or KA, then with the Status List Token's protected-header `x5c` or `jwk`
  when that WP key does not match (IETF Status List issuer keys; the EUDI
  reference wallet publishes lists from a distinct host). A status value other
  than VALID (`0x00`) at `idx` is rejected. Status-list fetch follows a bounded
  number of HTTPS redirects and re-checks private/reserved addresses on each hop.
- When an issuer supplies `c_nonce`, the KA carried in a JWT proof includes the
same `nonce`; the proof JWT and KA nonce are checked together before dispatch.
- CS-04 §7.1 and Annex A.2 require KA `certification` as a string URL (OpenID4VCI
1.0 Appendix D.1). The wallet-client emits the Annex A.2 fixture URL; the issuer
rejects object-shaped `certification` values with an explicit error.
- The KA JOSE type is `key-attestation+jwt`, as cited by CS-04 Annex A.2 from
OpenID4VCI 1.0 Appendix D.1. Shared KA validation rejects the unhyphenated
`keyattestation+jwt` spelling.

Sources: [CS-04 WUA lifecycle](./core/cs-04-wua-lifecycle.md),
[Token Status List draft-20](./rfc/draft-ietf-oauth-status-list-20.txt),
and [CS-04 interoperability issue](./issues/cs04-key-attestation-interoperability.md).

### Credential Issuer Metadata Discovery

- OpenID4VCI 1.0 Section 12.2.2 defines Credential Issuer metadata discovery.
For an issuer identifier with a path, insert
`/.well-known/openid-credential-issuer` between the origin and that path.
For example, `https://issuer.example/tenant` resolves to
`https://issuer.example/.well-known/openid-credential-issuer/tenant`.
- A Wallet is recommended to send an `Accept` header identifying the metadata
media types it supports. Every conforming issuer MUST support unsigned
`application/json`; signed `application/jwt` metadata is optional.
- Issuer-metadata trust checks run only when the stored wallet session is a
  trust-framework session. The wallet then requests `application/jwt`, requires
  a signed document, checks that `credential_issuer` matches the issuer, and
  evaluates the presented access certificate. It does not retry JSON after
  failure. `POST /session` stores that policy only for `trustFramework=true`
  or `"true"` and replaces any previous policy for the same session id. On
  `/issue` and `/issue-codeflow`, `false` or `"false"` clears the stored
  policy and any other value leaves it in place. A failed write of that
  policy fails the request before metadata is fetched. Compatibility sessions
  may still fall back to JSON.
- The EUDI Android Demo wallet configures issuer trust with signed metadata
  required. This deployment therefore returns `application/jwt` metadata when
  the client advertises that media type. The JWT uses
  `typ=openidvci-issuer-metadata+jwt`, includes the complete X.509 `x5c`
  chain, and has `sub` equal to `credential_issuer` plus `iat`.
- Signed issuer metadata uses the shared Raidiam WRPAC and issuing CA.
  Profile-specific access overrides are documented in [certificate setup](../certs/README.md).
  The credential signing keys remain separate. The wallet verifies the access
  chain against the authenticated provider list and checks revocation.
- OpenID4VCI does not require an OAuth Authorization Server metadata
`scopes_supported` array to contain `openid` for credential issuance. Treat
credential issuer `credential_configurations_supported[*].scope` values as
the primary source for scope-based issuance.
- If an issuer configuration has no `scope`, the wallet may only rely on
`authorization_details` for that credential when the Authorization Server
metadata advertises `authorization_details_types_supported` including
`openid_credential`.
- After every successful Token Response, the wallet must inspect returned
`authorization_details`: when an `openid_credential` entry contains
`credential_identifiers`, subsequent Credential Requests use
`credential_identifier` and omit `credential_configuration_id`; otherwise the
wallet uses `credential_configuration_id`. This is response-driven and applies
even when the wallet did not send `authorization_details` in the Token Request.
- HAIP 1.0 draft 03 Section 4.5 adds the requirement to publish a credential
type-to-`scope` mapping; it does not change the OpenID4VCI discovery URL or
metadata content negotiation rules.

Sources: [OpenID4VCI 1.0](./rfc/openid-4-verifiable-credential-issuance-1_0.html)
Sections 12.2.2-12.2.3 and [HAIP 1.0 draft 03](./rfc/openid4vc-high-assurance-interoperability-profile-1_0-ID1.html)
Section 4.5.

### OpenID4VP Verification

- The current standard verifier path uses DCQL for OpenID4VP 1.0; legacy
Presentation Exchange paths still exist but are not the current baseline.
- Strict CS-02 (default WE BUILD profile) uses the OpenID4VP `x509_hash`
  client identifier only. `x509_san_dns`, `verifier_attestation`, and
  `decentralized_identifier` remain available when `CS02_COMPATIBILITY` or
  `VERIFIER_CS02_COMPATIBILITY` is set. CS-03 signing keeps `x509_san_dns`.
- Request-URI retrieval signs with the client identity stored at generation,
  preserving its binding to the invocation URI across GET and POST. Opted-in
  wallet trust enforcement routes `x509_hash` through the same WRPAC/WRPRC
  checks as other X.509 verifier identities.
- Supported verifier identities in compatibility mode include X.509 SAN DNS,
  verifier attestation, `x509_hash`, and DID-based identifiers using the
  OpenID4VP `decentralized_identifier` prefix with `did:web` or `did:jwk`.
- Strict non-API CS-02 requests carry a numeric `iat` in the JWS protected
  header (ETSI TS 119 472-2 V1.2.1 §6.4.2). The wallet uses that timestamp
  for freshness and maximum lifetime checks against the payload's `exp`.
  The verifier also sends a payload copy for older wallets.
- Strict CS-02 defaults presentation to `direct_post.jwt`. Compatibility mode
  still allows `direct_post`. Supported response modes include `direct_post`,
`dc_api`, and `dc_api.jwt`.
- Verification must distinguish advertised capability from runtime enforcement.
In particular, state/nonce checks, DCQL response shape, transaction-data
bindings, mdoc claim matching, and SD-JWT key binding each have explicit
enforcement paths.
- A presented `dc+sd-jwt` or `vc+sd-jwt` with a cleartext top-level `status.status_list` is checked with the same key that verified that credential. The verifier uses the shared Token Status List client: HTTPS, timeout, response-size limit, and private-address rejection. The wallet and verifier accept `bits` of 1, 2, 4, or 8 and require the value at `idx` to be VALID (`0`). An INVALID entry, a stale list, or an unavailable list rejects the presentation. The reason is `revoked`, `stale`, or `status_unavailable` on the verifier error and in the VP session log. A verified list is cached in the verifier process until the earlier of `exp`, fetch time plus `ttl` (60 seconds when `ttl` is absent), and five minutes. A `status` claim that arrives as a selective disclosure is rejected. A credential with no `status` claim is accepted unless `CS02_STRICT_STATUS_VALIDATION=true`. `mso_mdoc` presentations do not use this check.
- Strict inbound verifier `client_metadata` may list additional SD-JWT and
KB-JWT algorithms alongside the CS-02 profile set (OpenID4VP Appendix B.3.4).
The wallet accepts the request when a profile algorithm is present in each
advertised list (`sd-jwt_alg_values`: ES256 or ES384; `kb-jwt_alg_values`:
ES256). Supplied lists must be non-empty arrays of algorithm identifier
strings; null, scalar, and object values are rejected in strict mode. It still signs the authorization request and KB-JWT with ES256. Strict
metadata this deployment publishes continues to advertise only algorithms it
actually verifies (ES256 for KB-JWT).
- A DCQL `vp_token` is a JSON object keyed by credential-query id. OpenID4VP
1.0 §8.1 requires every entry to be an array of presentations. When
`multiple` is omitted or false, that array contains exactly one presentation.
The wallet emits that array form, and the verifier rejects a bare string
for a DCQL credential entry.
- For strict `direct_post.jwt`, OpenID4VP encrypted-response processing uses
an unsigned encrypted JWT whose plaintext is the top-level Authorization
Response JSON object. Format-specific verification (mdoc, SD-JWT, JWT VC) runs only after
unwrapping `direct_post`, `direct_post.jwt`, or `dc_api.jwt` into the inner
`vp_token`. The Wallet selects an `EC`/`P-256`, `use=enc` JWK with
both `kid` and `alg`, uses that exact `alg`, prefers `A256GCM`, and returns a
  protocol error rather than downgrading a successful response if encryption
  cannot be created. The advertised verifier encryption JWK uses
  `alg: ECDH-ES` (OpenID4VP 1.0 §8.3 and HAIP DC API). Key-wrap variants such
  as `ECDH-ES+A256KW` remain decryptable for compatibility but are not the
  advertised DC API algorithm.
- The verifier's advertised encryption JWK and decrypting private key are one
  key pair selected by `kid`. Startup/request handling must fail closed when
  their EC P-256 coordinates do not match; DC API and legacy HAIP response
  decryption must use this same registry rather than a separate hard-coded key.
- Verifier metadata should use the OpenID4VP 1.0 verifier-metadata model, not
older `client_metadata` representations.
- CS-02 §6.1.2 and §8.1 require the invocation schemes `openid4vp://` and
  `eu-eaap://` (`haip-vp://` optional). Their examples use an empty authority
  (`openid4vp://?request_uri=...` and the same query on the other schemes).
  The host is not in the wallet's MUST-validate list and is not a verifier
  identity. The wallet accepts any authority on those schemes and reads
  `request_uri`, `client_id`, and `request_uri_method` from the query.
  Generated links stay empty-authority. OpenID4VP 1.0 §9 and §13.1.2 likewise
  name the custom scheme without prescribing a host.
- URI-based verifier generation accepts `invocation_scheme=openid4vp`,
  `eu-eaap`, or `haip-vp` (default `openid4vp`). The returned `deepLink` and
  its QR encode that selected scheme. Invalid/empty/repeated values return
  HTTP 400 before session creation. TS-12 accepts matching query/body values
  and rejects conflicts. CS-07 DC API rejects this URI-only parameter.
  The supplemental `deepLinks` map still lists all three schemes for the session.
- Strict presentation response acknowledgement follows CS-02 §6.1.7: HTTP 200
  with an optional `redirect_uri` to the verifier UI (not `{ "status": "ok" }`).

Sources: [CS-02](./core/cs-02-credential-presentation%20%281%29.md),
[verifier metadata model](./openid4vp-cs02-verifier-metadata-model.md), and
[VP verification matrix](./vp-verification-wallet-matrix.md).

DPC issuance responses include the SCA-Card display extension (`display[].card`),
with embedded PNG `card_art` for GRNET wallet card rendering. This is separate
from OpenID4VCI issuer discovery display metadata and stays inside encrypted
credential responses when encryption is requested. See
[request parameters](./vci-vp-request-parameters.md).

### CS-07 Digital Credentials API (DC API) Presentation

- The CS-07 target is the W3C Digital Credentials Working Draft dated
15 July 2026 together with OpenID4VP 1.0 Appendix A; the exact W3C draft is
pinned locally and must not be replaced by the moving editor's draft.
- The verifier-side CS-07 API consists of `POST /vp/dc-api/request`,
`POST /vp/dc-api/response/:sessionId`, and the polling endpoint
`GET /vp/dc-api/session/:sessionId`. After a successful presentation the
poll result includes `vp_response`, the decrypted Authorization Response
with reconstructed credential claims (not compact JWEs, JARs, or encryption
keys). The CS-07 JSON API does not invoke the
browser Digital Credentials API. For local ITB, the verifier also serves the
RP demo pages at `GET /payment` and `GET /demo` (plus `GET /rp-client.js`).
A separate `npm run dc-api:demo` server remains available when the RP origin
must differ from the verifier. The RP ESM adapter is under `clients/dc-api/`; it fetches
the signed request, invokes `navigator.credentials.get()` in the RP's own
user-activation handler, and forwards only `protocol` and `data`.
- The backend must authorize configured RP origins and profile identifiers,
bind `expected_origins` and proof audiences to the calling RP origin, and
keep DCQL queries in verifier-owned profile configuration. Its response path
validates the envelope, decrypts the JWE, checks DCQL shape, and dispatches
SD-JWT/mDoc and specialized workflows through shared validators.
Encrypted `dc_api.jwt` response parsing and shared SD-JWT/mDoc dispatch have
dedicated CS-07 success-flow coverage.
- A trusted checkout backend can request `credentialStatusCheck: "skip"`
  for a demo DC API presentation or TS-12 payment session. The verifier
  authorizes it with `DC_API_CHECKOUT_SERVICE_KEY` and reports `credentialStatus: "skipped"`
  after a successful SD-JWT presentation. See the
  [verifier integration guide](cs07-dc-api-verifier-api.md#demo-credential-status-override).
The browser flow must use
`openid4vp-v1-signed`, a compact signed request in `data.request`,
`response_mode=dc_api.jwt`, configured `expected_origins`, a request-object
`aud` of `https://self-issued.me/v2` (OpenID4VP 1.0 §5.8 static metadata),
`client_metadata.jwks` advertising an `EC`/`P-256` encryption key with
`alg: ECDH-ES`, and an audience of `origin:<verifier-origin>` for response
proofs.
- Profile and RP authorization are configured in `data/dc-api-config.json`
(or `DC_API_CONFIG_PATH`); ephemeral RP origins can be merged at startup via
`DC_API_RP_ORIGINS` (and optional `DC_API_RP_PROFILES`). Both env vars accept
comma-separated values or a JSON array of strings; multiple origins are
authorized with the same profile list. The checked-in file
intentionally has no relying parties enabled and must be populated for a deployment.
- CS-12 SCA payment profiles over DC API (workflow `ts12-payment`) are
`ts12-dpc`, `ts12-iban`, and `ts12-user` for the three in-scope VCTs, plus
`ts12-dpc-pid`, `ts12-iban-pid`, and `ts12-user-pid` which add the PID VCTs
`urn:eu.europa.ec.eudi:pid:1` (same VCT as `pid-basic`) and `urn:eudi:pid:1`
(official EU base PID VCT, PID Rulebook section 4.2) in the same DCQL query.
Those combined profiles request PID Rulebook claims
`given_name`, `family_name`, `birthdate`, and `nationalities` (name, surname,
date of birth, nationality), with `email`, `phone_number`, and `address`
optional through DCQL `claim_sets`. Omitting `claims` would ask for no
selectively disclosable PID attributes. `ts12-payment`
remains as an alias of `ts12-dpc`.
`POST /vp/dc-api/request` accepts payment payload fields for that
workflow only; other profiles still allow only `profile` and `sessionId`. The
RP demo page is `clients/dc-api/demo/payment.html` (`GET /payment` on the
verifier, or `npm run dc-api:demo`). Authorize the RP origin with
`DC_API_RP_PROFILES=pid-basic,qualified-signing,ts12-dpc,ts12-dpc-pid,ts12-iban,ts12-iban-pid,ts12-user,ts12-user-pid,ts12-payment`.
The response path runs the same
TS-12 KB-JWT / attestation checks as `/ts12/payment/request` sessions.
`WALTID_DEMO=true` skips those KB hash and CS-12 SCA KB claims for walt.id
Android demos; see TS-12 / CS-12 Payment SCA.
- DC API transport must remain a thin adapter over the CS-02 DCQL and
credential-verification core. It must distinguish wallet protocol errors in
fulfilled `DigitalCredential.data` values from browser promise rejection.

Sources: [CS-07](./core/cs-07-credential-presentation-dc-api-updated.md),
[pinned W3C DC API draft](./rfc/w3c-digital-credentials-WD-20260715.html), and
[verifier implementation plan](./cs07-dc-api-verifier-implementation-plan.md),
[verifier API integration guide](./cs07-dc-api-verifier-api.md).

### CS-03 test approval credential

The [mock SD-JWT VC](qes-approval-test-credential.md) `urn:webuild:itb:test:qes-approval:1` is issued for test
QES approval. Its holder may produce the CSC KB-JWT claim
`org.cloudsignatureconsortium.dm.1.qesApproval` for a `qesApprovalRequest`.
The ordinary X.509 transaction request endpoint now queries this credential
and uses the CSC qes-approval type. `signatureTestSuite.yml` includes its
issuance prerequisite and VP-004 request. This fixture simulates a QTSP account
and does not perform QTSP signature activation or claim qualified status.

### CS-03 Remote Qualified Signing Compatibility

- CS-03 routes use `CONFIG.CS03_DEFAULT_RESPONSE_MODE` (`direct_post`),
  independently of the strict CS-02 encrypted response default.
- CS-03 request generation remains explicitly selected with `cs03=1` on the
`/x509/generateVPRequestDCQL` route (and `cs03_oob=1` for callback delivery).
- The CSC X.509 DCQL format is not part of the strict CS-02 credential-format
set. To enable the intentional CS-03 compatibility allowance, set
`CS03_COMPATIBILITY=true`. The verifier may use the scoped alias
`VERIFIER_CS03_COMPATIBILITY=true`; the wallet may use
`WALLET_CS03_COMPATIBILITY=true`.
- The flag only permits the CSC X.509 DCQL format through the existing CS-03
flow. It does not enable CS-03 by itself, relax all CS-02 checks, or make
trust evaluation effective. Outgoing request metadata includes CSC only when
the DCQL query requests a CSC X.509 credential, so enabling CS-03 alongside
CS-02 does not add CSC capabilities to ordinary CS-02 requests.

Source: [CS-03 verifier flow summary](./cs03-verifier-flow-summary.md).

### Credential And Presentation Binding

- SD-JWT key-binding JWTs must be signed by the holder key in the issued
credential's `cnf.jwk`. The verifier checks its signature, `nonce`, `aud`,
and `sd_hash`.
- For any OpenID4VP `transaction_data` binding, calculate each KB-JWT hash
over the exact base64url string received in the Authorization Request; do not
decode the value before hashing.
- In strict CS-02 presentation, the Wallet also checks that its stored
presentation key is the credential's `cnf.jwk` before producing a KB-JWT.
- For mdoc issuance, construct ISO/IEC 18013-5 `IssuerSigned` and return
`base64url(CBOR(IssuerSigned))` as the OID4VCI credential value. When the proof
JWK includes `kid`, the MSO `deviceKeyInfo.deviceKey` COSE label 2 MUST be the
UTF-8 byte string of that identifier (RFC 9052 `bstr`), not a CBOR text string.
- mdoc metadata claim paths must contain both namespace and element identifier;
the PID `doctype` is the document identifier, not a format-suffixed
configuration identifier. A presented mdoc must be a proper `DeviceResponse`
with `deviceSigned` material.

Sources: [SD-JWT key-binding fixes](./sd-jwt-key-binding-interop.md),
[mdoc generation](./mdoc-credential-generation.md), and
[mdoc interop fixes](./mdoc-interop-fixes.md).

### TS-12 / CS-12 Payment SCA

- CS-12 in `docs/core/` is the WE BUILD profile of TS-12. ITB+ issues and
  presents the three in-scope attestation types
  `https://webuildconsortium.eu/sca/sca-iban/1.0`,
  `https://webuildconsortium.eu/sca/sca-user/1.0`, and
  `https://webuildconsortium.eu/sca/sca-card-dpc/1.0`. The URN
  `urn:eudi:sca:payment:1` is only the payment `transaction_data.type` and
  payload schema id, not a credential `vct`.
- Wallet request validation accepts signed, unencrypted SCA Request Objects
  retrieved with GET (including the default method) or POST. CS-12 §7.3(9)
  requires support for both encrypted and unencrypted requests; §7.4(2)
  recommends RP encryption and requires POST retrieval only when encryption
  is used. The reference verifier continues to choose POST plus encryption.
- `/ts12/payment/request` asks for exactly one of those VCTs (default
  `sca-iban`) and always uses `request_uri_method=post`. `include_pid=true`
  also requests `urn:eu.europa.ec.eudi:pid:1` with the same PID Rulebook
  claims as the CS-07 `ts12-*-pid` profiles. Payment
  `transaction_data.credential_ids` still names only the SCA DCQL id.
  The Request Object is encrypted with Wallet Unit `wallet_metadata` JWKs that advertise
  `use=enc`. The outer JWE protected header includes `typ:
  oauth-authz-req+jwt` and `cty: JWT` (RFC 7519 nested JWT). GET on
  `/ts12/payment/x509VPrequest/:id` is always rejected.
  The same payment `transaction_data` can be originated over Digital
  Credentials API via CS-07 profiles `ts12-dpc`, `ts12-iban`, and
  `ts12-user` (one SCA attestation each) and   `ts12-dpc-pid`,
  `ts12-iban-pid`, and `ts12-user-pid` (that SCA attestation plus
  `urn:eu.europa.ec.eudi:pid:1` with required PID Rulebook claims
  `given_name`, `family_name`, `birthdate`, and `nationalities`, plus
  optional `email`, `phone_number`, and `address` via `claim_sets`) using
  `dc_api.jwt` and no encrypted
  JAR POST.
  Optional TS12 payment payload fields (`purpose`, `amount_estimated`,
  `amount_earmarked`, `sct_inst`) are accepted. The CLI wallet does not
  render visualisation/`ui_labels`.
- CS-12 `urn:eudi:sca:payment:1` is a first-class verifier
  `transaction_data` type. `VERIFIER_TS12_COMPATIBILITY=true` remains
  accepted but is not required to generate or validate that type. The
  wallet also accepts this payment type in CS-02 request validation.
- The encoded OpenID4VP `transaction_data` contains its required
  `transaction_data_hashes_alg` algorithm list. For TS-12 dynamic linking, the
  KB-JWT separately contains `transaction_data_hashes` and the required
  `transaction_data_hashes_alg` string (`"sha-256"`). The verifier checks the
  hash against the exact encoded request entry (without base64url-decoding it),
  enforces the TS-12 `amr` factors, rejects reused KB-JWT `jti` values, and
  treats a validated `jti` as the PSD2 Authentication Code. `sca-user`
  presentations also require the credential `aud` to include the RP
  `client_id`.
- DCQL output projection keeps issuer-signed claims that SD-JWT VC does not
  make selectively disclosable (`iss`, `iat`, `nbf`, `exp`, `cnf`, `vct`,
  `status`) for every query, including PID queries that select the type only
  through `meta.vct_values`. Requested business claims are still the only
  selectively disclosable claims copied into the stored result.
- On `/direct_post` and `direct_post.jwt`, SCA `vct` and `aud` are checked
  on the issuer-signed reconstructed credential after presentation
  authentication. `aud` can be selectively disclosable, so a query that does
  not request it does not put `aud` in the stored claims. The DC API response
  path already validates the reconstructed SD-JWT claims.
- `WALTID_DEMO=true` (alias `VERIFIER_WALTID_DEMO=true`) is a non-conformant
  demo switch for the walt.id Android wallet. It skips KB-JWT
  `transaction_data_hashes` / `transaction_data_hashes_alg` checks and the
  remaining CS-12 SCA KB claims (`jti`, `amr`, `response_mode`). Signature,
  `nonce`, `aud`, `sd_hash`, DCQL, and credential-type checks still run.
  Default is off. Do not use it for ITB scoring or production SCA.

Sources: [CS-12 SCA payments](./core/cs-12-sca-payments%20(1).md) and
[TS-12 SCA with wallet](./ts12/ts12-electronic-payments-SCA-implementation-with-wallet%20(1).md),
Section 3.6 and Section 4.2.

### Wallet Attestation And Trust

- WUA-required issuance (and `trustFramework=true` issuance sessions) fetch
  and evaluate WIA and KA Token Status Lists. Incomplete `status_list.uri`/`idx`
  values fail closed. The issuer `GET`s each `status_list.uri` with
  `Accept: application/statuslist+jwt`, verifies the compact Status List JWT
  (`typ: statuslist+jwt`) using the Wallet Provider key that authenticated the
  WIA or KA when that key verifies, or the Status List Token protected-header
  `x5c` or `jwk` otherwise, inflates the ZLIB/LSB-first bitstring (`bits` 1, 2,
  4, or 8), and requires the value at `idx` to be VALID (0). Fetch follows a
  bounded number of HTTPS redirects with per-hop SSRF checks; Content-Type must
  be `application/statuslist+jwt`. Status List Token `exp` is draft-20
  RECOMMENDED and is checked only when present; CS-04 still requires WIA
  `client_status.exp` / KA `key_storage_status.exp`. Revoked, unavailable, or
  unverifiable lists fail PAR/token as `invalid_client` and `/credential` as
  `invalid_proof`. That fail-closed path is tied to the WUA credential-ID
  allowlist and session flags, not to publishing `key_attestations_required: {}`
  alone.
- `/credential` Key Attestation follows issuer metadata per proof type (`jwt` or
  `attestation`). If `key_attestations_required` is present (including `{}`), a
  valid KA is required; an empty object adds no level checks. Non-empty
  `key_storage` / `user_authentication` arrays require presented levels that meet
  or exceed the advertised ISO 18045 values (a stronger level satisfies a weaker
  minimum). When the member is omitted, KA is optional; invalid optional KA is
  warning-only in compatibility mode. Required KA still passes CS-04 structural
  checks (signature, `key_storage_status`, and related claims) even when level
  arrays are unconstrained.
- For CS-12 SCA-only issuance (`sca-iban`, `sca-user`, `sca-card-dpc`),
  `DISABLE_SCA_WIA_KA_CHECKS=true` (default when unset) skips WIA client
  attestation and WIA/KA Token Status List fail-closed checks on the SCA
  allowlist path. It does not waive a published `key_attestations_required`
  member; those configs publish `{}` and still require KA on `/credential`. Set
  `DISABLE_SCA_WIA_KA_CHECKS=false` for full CS-04 WIA/KA and status-list
  enforcement on SCA-only paths. Mixed issuance with `VerifiablePIDSDJWTWUA` or
  `trustFramework=true` still enforces WIA/KA regardless.
- CS-04 accepts a DPoP `jkt` distinct from the WIA `cnf` thumbprint
  (TS-03 v1.5.2); CS-05 still requires equality. Client
  Attestation PoP under WIA `cnf` remains required. The post-issuance 24-hour
  re-check cadence from CS-04 §7.2 is not implemented.
- WUA/key-attestation signature validation is shared by `proofs.jwt` protected
  header `key_attestation` and `proofs.attestation`. In compatibility mode,
  configured Wallet Provider keys are preferred, then a protected-header `jwk`
  or leaf `x5c` may be used when no configured key set exists. Set
  `ENFORCE_WUA_TRUST_FRAMEWORK=true` to require configured
  `wallet_unit_attestation_jwks` (or the compatibility alias
  `key_attestation_jwks`). This source-enforcement switch does not replace the
  opted-in `trustFramework=true` Trusted List decision, certificate-chain
  validation, issuer binding, or revocation checks.
- The Phase 0/1 WE BUILD trust-list consumer now exists under `trust/`, with
  the pilot profile in `data/trust/webuild-wp4-pilot.json`, synthetic signed
  JSON/XML fixtures, and the focused command `npm run test:trust`. Opted-in
  issuance and verification flows enforce it; sessions without
  `trustFramework=true` retain compatibility behavior. The live profile pins
  the current WP4 signer as documented pilot TOFU material; embedded-`x5c`
  bootstrap is available only through an explicit test-only override.
- WE BUILD’s published JAdES JSON is signed over WP4 canonical JSON: object
  keys are recursively sorted, JSON is compact, and non-ASCII characters are
  escaped. The verifier must reproduce those exact bytes after removing the
  `signature` member; ordinary `JSON.stringify` insertion order is not
  sufficient for live WP4 documents.
- Phase 2 adds the strict resolver contract, all eight WP4 role mappings, a
  loopback HTTP adapter, and CLI parity over injected authenticated snapshots.
  Existing issuer, verifier, and wallet flows still do not enforce these
  decisions. Future session-level opt-in uses
  `trustPolicy: { mode: "webuild", profile: "webuild-wp4-pilot" }`.
- Phase 3 now accepts `trustFramework=true` on issuance offer/session creation,
  verifier request generation, and the wallet test session. It persists that
  normalized policy and makes opted-in WIA/KA issuance fail closed unless the
  Wallet Provider certificate and identity resolve through the WP4 trust
  resolver. Each result, including missing or invalid attestation, is persisted
  as `trustDecision` and written to the session log; sessions without the flag
  retain compatibility behavior. Verifier credential trust remains Phase 4
  work.
- Phase 4 uses a shared verifier trust adapter. It consumes
  only cryptographically verified SD-JWT issuer evidence, maps credential
  context (`vct`/`doctype`) to explicit WP4 provider roles, and composes trust
  results with the existing signature, key-binding, DCQL, and status checks.
  Both shared and legacy mdoc paths extract the COSE issuer-authentication
  `x5chain` leaf and full certificate chain for trust evaluation. Trust-enabled
  mdoc issuance preserves the configured PID issuer chain in COSE header 33,
  allowing a listed CA anchor to match just as with SD-JWT `x5c`.
  Enforcement is activated only by the session policy created with
  `trustFramework=true` at VP request generation. Non-opted-in sessions retain
  compatibility behavior. mdoc issuer-certificate extraction and WRPAC/WRPRC
  evaluation are split: mdoc issuer certificates and WRPAC evaluation are now
  implemented for opted-in sessions. WRPRC is supported when deployment
  configuration supplies the distinct certificate through
  `TRUST_WRPRC_CERT_PATH`; otherwise no WRPRC decision is attempted.
- Listed certificates are accepted as an exact service leaf or as a CA anchor
  for a presented chain. Candidate selection also tries listed CA anchors absent
  from the presented chain; a WIA need not carry the anchor or an `iss` lookup
  hint. Required intermediates must still be supplied. WIA `iss` is ignored for
  Wallet Provider lookup and is not required by the legacy WIA validator
  (TS3 v1.5+). The separate Client Attestation PoP `iss` must still equal WIA `sub`.
  CS-04 WIA validation requires a non-blank string `wallet_name`. For opted-in
  WIA trust decisions it must exactly match the certificate-matched service's
  `ServiceName` (case-sensitive, without trimming or alias normalization).
  KA trust decisions do not require a wallet name.
  Presented `x5c` chains must be ordered signer-first, with each following
  certificate issuing the previous one. The listed anchor may be included or
  omitted. WIA verification checks the same `x5c` leaf used for LoTE trust;
  configured attester JWKS remain an additional signature constraint. Validity, chain signatures, CA constraints, and
  digital-signature key usage are checked. If a certificate advertises CRL
  distribution points, invalid, stale, unavailable, or revoking CRLs fail an
  opted-in decision; certificates without endpoints are recorded as
  `not-advertised`.
- A trust role can have multiple compatible pointers in the WE BUILD LoTL. The
  resolver authenticates, validates, and freshness-checks each pointer
  independently, including publishers whose MIME type differs from the LoTL
  document that was loaded. It trusts a provider only if its identity/certificate
  matches at least one eligible list. Invalid or unavailable unrelated lists
  are included as diagnostic evidence; if no list for the role authenticates,
  the opted-in result is indeterminate and fails closed. A profile may set
  `pointerUrl` to deliberately restrict a role to one LoTL publisher.
- A trust-enforced access-certificate decision is the trusted-list result.
  A chain to PID Issuer CA 02 does not override `ENTITY_NOT_LISTED` or any
  other LoTE rejection. The same rule covers signed issuer metadata.
- Registrars are generic: registration data may describe approved attestation
  types, while LoTEs publish provider anchors and status. NXD's current EAA
  LoTE has provider services and anchors but no registrar reference or
  `vct`/`doctype` scope. Trusted registrar scope evidence is enforced when
  available; absent evidence is temporarily allowed as `scope-unverified` and
  must be revisited before production hardening.
- Wallet-side trust enforcement follows the same session opt-in model. Issuer
  metadata discovery uses the stored session, including the `credential_issuer`
  binding and access-certificate check described under Credential Issuer
  Metadata Discovery. With
  `trustFramework=true`, wallet and verifier credential gates share a local,
  versioned [rulebook resolver](./rulebook-trust-resolution.md). It identifies
  exact types or integrity-checked VCT `extends` chains and normalizes the
  verified credential's legal category. PID, QEAA and public EAA use only the
  selected category's list; recognized policies cannot fall back to another
  provider role. Locally recognized non-qualified EAAs with a verified issuer
  signature may be stored in either trust mode without checking trust roots:
  the wallet records `accepted: true`, `trusted: false`, `state: "not_checked"`
  and issuer authorization as not checked. SCA-User SD-JWT presentations can
  instead pass the verifier's VCT-referenced JWKS strategy, using an explicit
  local issuer/VCT/RP/anchor/key-thumbprint registration. The shipped registry
  is empty; discovery alone never authorizes an issuer. Other non-qualified
  policies and unsupported formats still reject at the verifier. See the
  [JWKS configuration and binding rules](./rulebook-trust-resolution.md#sca-user-verifier-jwks-strategy).
  Decode-only JWT VC fallback
  cannot enable this exception. List-based credentials still require the same
  presented certificate to verify the signature. Issuer metadata WRPAC/WRPRC,
  status and holder-binding checks retain their existing behavior.
  The wallet checks an X.509 verifier's WRPAC plus WRPRC before disclosure;
  registration is read from `verifier_info.registration_cert` first, then the
  configured TS5 Registrar URL (`WALLET_TRUST_REGISTRAR_URL`). DID verifier
  identities remain outside this pilot enforcement path.
  For unmapped types, the wallet retains listed-issuer role discovery without
  granting the non-qualified exception. An authenticated WRPRC without declared
  credential/claim scope remains accepted for pilot interoperability, with
  `TRUST_SCOPE_NOT_DECLARED`; explicit scope remains enforced. The previous
  `wallet-client/data/trust-role-map.json` is no longer runtime configuration.
- Production/conformance hardening still needs trusted Wallet Provider material
  beyond issuance-time Status List bit evaluation; keep any self-contained-key
  fallback development-only when that work lands.
- The WE BUILD trust framework lives upstream at
  [wp4-trust-group](https://github.com/webuild-consortium/wp4-trust-group)
  and locally in [`docs/trust/`](./trust/SOURCE.md). Issuer evaluation of a
  Wallet Unit is UC-TE-03; LoTL/LoTE fetch and signature checks are UC-TE-06.
  The Wallet Provider LoTE profile is TS 119 602 Annex E (JSON preferred,
  Compact JAdES; `ServiceStatus` shall not be used). The pilot IDunion
  pointer is [`lotl/tl_entries/wallet-provider/idunion.json`](./trust/lotl/tl_entries/wallet-provider/idunion.json).
- Runtime trust consumption fetches the published WP4 LoTL and follows its
  pointers; the local `docs/trust/lotl/tl_entries/*` files are a documentation
  snapshot only. The XML consumer parses TS 119 602 `TrustedEntity` LoTEs as
  well as TS 119 612 `TSPService` lists. Enveloped XML-DSig verification
  accepts `rsa-sha256` and `ecdsa-sha256` when listed in the trust profile;
  JAdES JSON lists use the configured JWS algorithms. Opted-in issuance
  fail-closes at `/token` with `TRUST_EVALUATION_INDETERMINATE` when no
  authenticated list is available for the role; a listed Wallet Provider still
  must match an entity on that list.

Source: [WP4 trust snapshot](./trust/SOURCE.md),
[future WUA enforcement](./futureWUAstricterEnforcements.md).

### Certificate Chains For X.509 JAR

Presentation request `x5c` headers preserve the signing leaf and intermediate
certificates, excluding self-signed CA roots (HAIP 1.0 §5; ETSI TS 119 472-2
§6.4.2). Full loaded chains remain available for local trust validation.
A leaf issued directly by the trusted root is transmitted alone. The older
[JAR x5c chain plan](./jar-x5c-certificate-chain-plan.md) is historical; its
root-inclusion and minimum-two-certificate expectations are superseded.

### Key And Certificate Inventory

The canonical development key paths are recorded in
[`utils/keyMaterialPaths.js`](../utils/keyMaterialPaths.js). The key roles are
deliberately separate:

- `private-key.pem` and `public-key.pem` are the application/issuer signing
  pair. `private-key-pkcs8.pem` is retained only for consumers that require
  PKCS#8 input.
- `didjwks/did_private_pkcs8.key` and `didjwks/did_public.pem` are the DID
  signing pair used by DID-based verifier requests and DID documents.
- `x509EC/ec_private_pkcs8.key` is the verifier response-encryption private
  key. It must match the EC P-256 `use=enc` JWK in `data/verifier-config.json`
  and `x509EC/client_certificate.crt`.
- `certs/WE-BUILD-Verifier.p12` remains available for legacy verifier requests. `certs/pidissuerca02_eu.pem` is the CA used to
  extend the JAR `x5c` chain. It is not a trust-decision anchor.
- Explicit `trustFramework=true` verifier requests, CS-03, and CS-07
  are signed with the Raidiam sandbox WRPAC
  `certs/raidiam/uAaqzBHXMTOW0maXduvtPyAgFWY2RppjzxH5ucvky7U.pem` and its P-256 EC private key
  (`TRUST_WRPAC_CERT_PATH`, `TRUST_WRPAC_KEY_PATH`). The JAR `x5c` is that
  leaf followed by `certs/raidiam/eudi-sandbox-issuing-ca-g1.pem`
  (`TRUST_WRPAC_CA_PATH`). The EUDI Sandbox Root CA - G1 trust anchor stays
  out of `x5c`. The JAR uses ES256; strict CS-02 generation and wallet validation reject
  RS256. Callers that do not supply this material keep the preprod P12 and
  ES256. x509 credential issuance on a
  `trustFramework=true` session is signed with
  `certs/id-union-pid-certificate.pem` and
  `certs/dev-i4mlab.aegean.gr.key.pem`
  (`TRUST_PID_ISSUER_CERT_PATH`, `TRUST_PID_ISSUER_KEY_PATH`).
  Issuance without that flag keeps `x509EC/client_certificate.crt`. A missing
  trust-framework certificate fails generation instead of falling back.
- Wallet-client credentials remain protocol-specific fixtures. DID, X.509,
  EC, CS-03, X25519, wallet-provider, and device keys must not be merged
  unless their protocol role and public-key identity are identical.

Historical backup material is kept under `deprecated/` for this testing
repository and must not be referenced by runtime code. The inventory tests
enforce private/public/certificate alignment and prevent backup paths from
re-entering active protocol directories.

## Documentation Map



### Canonical Specifications


| Document                                                                                             | Use it for                                                                                                                  | Status                       |
| ---------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- | ---------------------------- |
| [CS-01 credential issuance](./core/cs-01-credential-issuance%20%281%29.md)                           | WE BUILD issuance roles, flows, requirements, and interfaces                                                                | Normative profile            |
| [CS-02 credential presentation](./core/cs-02-credential-presentation%20%281%29.md)                   | WE BUILD presentation and verifier requirements                                                                             | Normative profile            |
| [CS-03 remote signing](./core/cs-03-remote-signing-with-wallet-units%20%283%29.md)                   | Wallet- and QTSP-centric remote signing                                                                                     | Normative profile            |
| [CS-04 WUA lifecycle](./core/cs-04-wua-lifecycle.md)                                                 | WUA lifecycle, binding, revocation, and key attestation                                                                     | Normative profile            |
| [Token Status List draft-20](./rfc/draft-ietf-oauth-status-list-20.txt)                              | CS-04-pinned WIA/KA revocation Status List Token wire format (JWT, bits, compression, HTTP)                                 | Pinned Internet-Draft        |
| [CS-07 DC API presentation and issuance](./core/cs-07-credential-presentation-dc-api-updated.md)     | Pre-flight browser-mediated credential presentation and issuance requirements                                               | Normative pre-flight profile |
| [CS-12 SCA payments](./core/cs-12-sca-payments%20(1).md)                                             | WE BUILD profile of TS-12 for `sca-iban`, `sca-user`, and `sca-card-dpc` payment presentations                              | Normative pre-flight profile |
| [TS-12 SCA with wallet](./ts12/ts12-electronic-payments-SCA-implementation-with-wallet%20(1).md)     | Wallet-based strong customer authentication and transaction data                                                            | External specification       |
| `[docs/rfc/](./rfc/)`                                                                                | Local copies of OpenID4VCI 1.0, OpenID4VP 1.0, the CS-07-pinned W3C DC API draft, HAIP 1.0 draft 03, RFC 7591, RFC 9449, and Token Status List draft-20 | Reference copies             |
| [WP4 Trust Group snapshot](./trust/SOURCE.md)                                                        | WE BUILD LoTL/LoTE, onboarding, UC-TE-03/06, Annex E Wallet Provider profile; refresh from upstream `main` | Local snapshot (`c1b94bb`, 2026-09-03) |




### Current Design, Behaviour, And Interoperability


| Document                                                                         | Primary question answered                                                           |
| -------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| [WP4 trust snapshot index](./trust/SOURCE.md)                                    | Where is the local WE BUILD trust-framework documentation, and which UC/profile to read first? |
| [Wallet attestation options](./haip-etsi-wallet-attestation-options.md)          | What is CS-01-conformant WUA, PAR, proof binding, and deferred issuance behaviour?  |
| [OpenID4VP CS-02 verifier metadata](./openid4vp-cs02-verifier-metadata-model.md) | Which verifier metadata model and endpoints should new work use?                    |
| [CS-03 verifier flow summary](./cs03-verifier-flow-summary.md)                   | How do inline and OOB signature flows work, including PAdES/CAdES payloads?         |
| [VP verification wallet matrix](./vp-verification-wallet-matrix.md)              | What does the verifier support versus actually enforce?                             |
| [CS-07 DC API issuer implementation](./cs07-dc-api-issuer-implementation-plan.md) | Current browser-mediated issuer flow, API, security boundaries, and native acceptance status |
| [VCI authorization-code matrix](./vci-authorization-code-wallet-matrix.md)       | What a wallet must send and what the issuer enforces in authorization-code issuance |
| [VCI pre-auth PID X.509 matrix](./vci-preauth-pid-x509-wallet-matrix.md)         | Compatibility-mode pre-authorized PID issuance requirements and gaps                |
| [mdoc credential generation](./mdoc-credential-generation.md)                    | How issuer-side ISO 18013-5 mdoc construction maps to OID4VCI                       |
| [mdoc interop fixes](./mdoc-interop-fixes.md)                                    | Fixed mdoc metadata and wallet-presentation defects, plus porting checks            |
| [SD-JWT key-binding fixes](./sd-jwt-key-binding-interop.md)                      | Required holder-key continuity between issuance and presentation                    |
| [Pre-ship ITB flow](./pre-ship-itb-flow.md)                                      | Manual issuer, verifier, and wallet-client run of the CTS v1.1 trust-framework cases |




### Plans And Deferred Decisions

The [CS-05 issuer acceptance plan](./cs05-issuer-acceptance-plan.md) records the
common BWIA/SKA acceptance scope. The issuer implementation now supports a
session `walletAttestationProfile` (`auto`, `cs04`, or `cs05`), verified-claim
classification, BWIA continuity through issuance, CS-05 DPoP nonce and replay
controls, SKA status checks, and binding a JWT proof to any SKA-attested key.
This is an issuer acceptance slice; discovery, business-provider trust-list
integration, multi-proof batch issuance, periodic lifecycle monitoring, and
full CS-05 conformance remain out of scope. Confirm the current route and test
coverage before relying on any listed behavior.


| Document                                                                          | Decision or work that remains conditional/pending                                                                           |
| --------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| [CS-01 pre-auth relaxation plan](./cs01-pre-authorized-flow-relaxation-plan.md)   | Historical v1.0 reading; superseded by normative pre-auth support in CS-01 v1.3                                          |
| [Future WUA stricter enforcement](./futureWUAstricterEnforcements.md)             | Status-list completeness and configured Wallet Provider trust material                                                      |
| [JAR x5c certificate-chain plan](./jar-x5c-certificate-chain-plan.md)             | Supply an X.509 JAR chain for wallets that validate it                                                                      |
| [CS-07 DC API verifier plan](./cs07-dc-api-verifier-implementation-plan.md)       | Add browser-mediated `openid4vp-v1-signed` presentation without weakening the CS-02 verification core                       |
| [WE BUILD-constrained FCAF alignment](./fcaf-we-build-alignment-plan.md)          | Align non-data-model FCAF coverage without weakening WE BUILD profiles or enabling trust decisions                          |
| [WE BUILD FCAF applicability register](./FCAFs/we-build-fcaf-applicability.json) | Machine-readable scope, disposition, and evidence policy for the alignment work; 301 explicit catalogue rows are classified |




## Working Rules

- Start new issuer work with CS-01 and the relevant VCI matrix; start verifier
work with CS-02, the metadata model, and the VP matrix.
- Treat every matrix as an implementation snapshot. Confirm assertions against
current routes, configuration, and tests before changing security behaviour.
- Record a new non-obvious decision here only when it changes project-wide
direction. Put detailed reasoning, protocol examples, and implementation
steps in a focused companion document and link it from this file.
- When a plan is implemented, change its entry here from pending to current
behaviour and retain the plan as historical rationale.
- Update this file in the same change set as any change to a linked decision,
profile interpretation, protocol support claim, or documentation location.
- When a security concept is accepted through multiple transports, share its
  parsing, key resolution, cryptographic verification, claim validation, and
  trust-policy functions. Transport handlers may add only transport-specific
  nonce, proof-of-possession, or binding checks, and every accepted transport
  needs parity tests.
- When fixing a bug, add or extend an automated test in the same change set
  that would have failed before the fix. See [`AGENTS.md`](../AGENTS.md).
- Protocol checks, including CS-10 attestation revocation, are implemented in
  this codebase as well: the issuer, the verifier, and `wallet-client/` perform
  them. An ITB suite drives those implementations the same way the CS-01 and
  CS-02 suites drive issuance and presentation. The GITB messaging service only
  forwards calls those components already expose.



### Mock micro-credential demo

The issuer supports a mock SD-JWT VC micro-credential under credential configuration
`MicroCredential` with rulebook VCT
`https://webuildconsortium.eu/credentials/microcredential/1.0`. Its fixture represents
formally assessed learning and exposes a focused remote presentation query through
`/vp/request?profile=dcql&credential_profile=microcredential`. The query omits optional
identity fields and asks only for learning achievement evidence. The rulebook's
MC-IR-01 workload wording (`notionalWorkload`) differs from its claim tables
(`ECTS` or `volumeOfLearning`); this demo currently uses `ECTS`. See
[mock micro-credential plan](./mock-microcredential-plan.md) and
[rulebook](https://github.com/webuild-consortium/webuild-attestation-rulebooks-catalog/blob/main/rulebooks/rb-microcredential/README.md).

## Fast Lookup


| If you are changing...                                      | Read first                                                                |
| ----------------------------------------------------------- | ------------------------------------------------------------------------- |
| Credential offers, PAR, token, proofs, or deferred issuance | CS-01, attestation options, relevant VCI matrix, OpenID4VCI JWT proof `iss` |
| Minimum profiles, happy-path inventory, negative cases and verdicts | [ITB+ interoperability implementation plan](./itb-minimum-profile-and-negative-tests-plan.md) |
| Pre-ship check of issuer, verifier, and wallet-client | [Pre-ship ITB flow](./pre-ship-itb-flow.md) |
| CS-10 attestation revocation                                | CS-10, issuer status-list routes, verifier status check, `wallet-client/`    |
| ITB browser auth handoff (headless wallet `/session`)       | [wallet-client auth handoff](../wallet-client/docs/auth-handoff-itb.md)   |
| WUA/WIA/KA validation, trust, or status-list publication    | CS-04, Token Status List draft-20, wallet-client publisher, future WUA enforcement |
| Trust framework, LoTL/LoTE, or `trustFramework=true`        | [`docs/trust/SOURCE.md`](./trust/SOURCE.md), UC-TE-03/06, Annex E profile; runtime in `trust/` |
| VP requests, metadata, response modes, or DCQL              | CS-02, verifier metadata model, VP matrix                                 |
| Browser-mediated DC API presentation                        | CS-07, pinned W3C DC API draft, OpenID4VP Appendix A, CS-07 verifier plan |
| Browser-mediated DC API issuance                            | CS-07 §6.3, OpenID4VCI, and the issuer implementation note                  |
| Remote qualified signing                                    | CS-03 and CS-03 verifier flow summary                                     |
| SD-JWT holder binding                                       | SD-JWT key-binding fixes                                                  |
| TS-12 / CS-12 payment SCA and transaction data              | CS-12 SCA payments, then TS-12 SCA with wallet                |
| mdoc metadata, issuance, or presentation                    | mdoc generation and mdoc interop fixes                                    |
| X.509 JAR signing certificates                              | JAR x5c certificate-chain plan                                            |

### Native Android wallet evidence

`routes/walletReporting.js` adds `/itb-wallet/v1` pairing and telemetry endpoints.
One UUID maps to one ITB execution; native wallet protocol handling stays upstream.
Evidence uses separate Redis keys with atomic updates, ordered events and idempotent
completion. ITB displays wallet outcomes, not independent verifier verdicts.
Configure ITB_WALLET_SERVICE_KEY and ITB_WALLET_TOKEN_SECRET (32+ characters).
The same service key and ITB_WALLET_BACKEND service base URL (including reverse-proxy prefix) are configured on Java test services.
See [wallet reporting](wallet-reporting.md) for operation and wire format.

Native Android wallet reporting executions allow four minutes for pairing/testing;
the native-wallet ITB suite uses millisecond receive timeouts, four-minute polling
and a one-minute callback margin. Existing executions retain their original expiry.

### SCA-User RP URL audience

Set `RP_URL=https://<bank-presentation-service>` explicitly for SCA-User issuance
and payment requests. Normal and trust framework flows issue this exact URL in
credential `aud` and pin it as `ts12_rp_url` in each SCA-User payment session.
The verifier checks exact audience membership using the verified credential,
independently of request `client_id`, KB-JWT audience and DC API origin. Missing
or invalid `RP_URL` prevents SCA-User issuance/request generation. Configuration
changes do not rewrite an existing session's pinned audience. Existing sessions
without this binding require a new payment request. The URL must represent the
issuing organization's own RP service; it is not derived from a hostname,
certificate hash or organization identifier. Trust framework checks still apply.

The reference wallet-client's URL-to-authenticated-request binding remains
unresolved. The wallet continues presentation and records a warning in the wallet
session logs that audience binding was skipped and not validated; the verifier
still enforces credential audience membership. See the
[draft CS-12 clarification issue](issues/cs12-sca-user-rp-url-binding.md).

### Mock PID domain-specific issuance

The PID catalogue scenario uses the existing `/offer-code-sd-jwt` endpoint with
configuration and VCT `urn:eudi:pid:1`, format `dc+sd-jwt`, and X.509 signing.
The companion Java catalogue registers `pid-test-suite` under PID v1.0.
See [mock PID issuance](./mock-pid-issuance.md) for the offer, scope and checks.
