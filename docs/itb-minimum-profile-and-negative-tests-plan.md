# ITB+ minimum profiles and negative tests

Implementation plan · 16 December 2026 · [ITB #64](https://github.com/webuild-consortium/wp4-interop-test-bed/issues/64)

The first release covers CS-01 issuance and CS-02 presentation. A green result must identify the role, versions, capabilities and cases exercised. It requires successful full and minimum exchanges, applicable valid alternatives, specific rejection evidence and the required trust suite. A local no-trust run proves only its declared subset. Existing CTS identifiers and endpoints stay available.

## Agent handoff

1. Read [AGENTS.md](../AGENTS.md), [project knowledge](knowledge.md) and the [project skill](../.cursor/skills/project-knowledge/SKILL.md). Check both working trees before editing. Treat this document as planned work. Check off deliverables only with test evidence.
2. Start with Phase 0 for issuance and the existing happy paths. Then implement Phase 1 in this repository. The first end-to-end target is `MIN-VCI-001` with working full-profile control `VCI-001`. Follow with `MIN-VCI-002` and `VCI-007`. Do not wait for unrelated version decisions or verifier fixtures.
3. For each change, add a failing focused regression first, plus route or wallet coverage for protocol behavior. Run it and the nearest suite after the change. Record commands, results, unresolved requirements and missing infrastructure. Update [knowledge.md](knowledge.md) as behavior ships. Never mark an unexecuted case passed.
4. Implement protocol behavior here. The companion repository at `/home/ni/code/java/ewc-poc` owns the catalog under `itb-catalog-suites/01-base-protocols`, scriptlets and vendor verdicts. Add suite `we-build-cs01-cs02-interop` alongside CTS v1.1. Use `getcredentialrequestallparams` for generation query inputs. Blank values are dropped. Verify the wallet session POST body separately. Keep protocol logic out of the messaging service.
5. The local runner uses [preShipItbCases.js](../scripts/preShipItbCases.js) and [preShipItbFlow.js](../scripts/preShipItbFlow.js). It does not execute the Java XML. Verify both runners against the same case definitions and verdict fixtures. Keep existing pre-ship commands working.

## Status

Checkboxes below stay open until the named deliverable has execution evidence. A configured inventory row is not that evidence.

`node scripts/conformanceCoverage.js` reports configured entries and `execution: not-run`. Its `pending` list is only the cases with neither a local runner entry nor a catalog entry. `missingCatalog` and `missingLocal` list each missing side on its own, including catalog-only verifier faults and local-only rows. Those lists do not make a combined release gate. `MIN-VER-001` now has a local runner entry and a catalog entry. Neither has been executed.

## Phase 0 — Requirements, positive controls and scoring

### Authoritative inventory

- [ ] Create versioned machine-readable files under `docs/conformance/` for protocol versions, role requirements, profiles and **all cases**, with schema validation and a coverage report. JSON is the default for direct use by Node. Keep one authoritative case record per ID. Generate or validate runner manifests and catalog mappings against it.
- [ ] Import every existing full happy path first, including CTS wallet and relying-party cases, pre-ship cases, optional invocations, and trust cases. Reconcile IDs by suite and version. Mark catalog-only and local-only coverage explicitly. Inventory each new positive, omission, alternative and negative case as it is introduced.
- [ ] For each requirement record stable ID, spec/version/section and link, obligated role, operation, MUST/MUST NOT/SHOULD/MAY, conditional trigger, effective default, wire field or behavior, evidence, coverage and decision status. Distinguish producer constraints from receiver duties and protocol behavior from advertising support.
- [ ] For each case record suite/version, ID, requirement IDs, role under test, counterpart, profile, grant or transport, credential, trust mode, capability prerequisites, control ID or baseline marker, one variation, expected outcome, evidence source and correlation, applicable HTTP/error rules, local test and catalog paths, implementation and execution status. Separate required, conditional, optional and historical classifications.
- [ ] Validate unique IDs, references, control availability, supported profile combinations and parity of expected outcomes. Fail CI on missing required cases, unmapped happy paths, contradictory definitions or orphaned faults. Report uncovered requirements separately from failed tests. Include a manifest revision in each run.
- [ ] Audit `VCI-006` and `VCI-008` against CS-01 §7.2. Preserve no-code flows for compatibility if they omit the mandatory transaction code. Exclude them from current CS-01 positive evidence. Use `VCI-007` for the SD-JWT pre-authorized control.

Start with these pins and check the normative references for each operation before coding.

| Source | Decision |
| --- | --- |
| [CS-01 v1.4](core/cs-01-credential-issuance%20%281%29.md) | OpenID4VCI 1.0, HAIP Implementers Draft 1, SD-JWT VC draft 09. Follow Appendix E and its attestation-based client authentication draft 07 reference. |
| [CS-02 v1.3](core/cs-02-credential-presentation%20%281%29.md) | OpenID4VP 1.0, HAIP Final, SD-JWT VC draft 09. Use the current WRPRC rule in NOTE_CS02_04. |
| [CS-04 v1.2](core/cs-04-wua-lifecycle.md) | Check Annex A and TS-03 v1.5.2 for WIA identity. Keep WIA, key attestation, credential proof and credential issuer identities separate. |
| [CS-18](core/cs-18-baseline-trust-validation.md) and [trust sources](trust/SOURCE.md) | Map applicable trust requirements separately. Check the actual version in force before combining claims across profiles. |

An unresolved interpretation belongs in the requirements inventory with its source and decision owner. **Do not create a case or reject an implementation for an unsettled requirement.** Continue independent work. Revisit [architecture #439](https://github.com/webuild-consortium/wp4-architecture/issues/439) before Phase 5.

### Evidence and verdict contract

Each run declares its role, scope, capabilities, required cases and trust mode before execution. Correlate evidence by run, case, attempt, session, actor, protocol stage and stable rule ID. Record the observed outcome, error code and timestamp. Keep secrets, credentials, transaction codes and personal claims out of reports. Do not send the expected answer to a vendor wallet.

| Verdict | Condition |
| --- | --- |
| PASS | A valid control and the expected exchange or specific rejection are demonstrated. A standalone baseline passes on its own complete evidence. |
| FAIL | Observed SUT behavior contradicts a settled obligation, including accepting the fault, rejecting a valid input for a forbidden reason, or returning a wrong mandated error. |
| INCONCLUSIVE | Insufficient or unrelated evidence, cancellation, timeout, uncorrelated response or unknown cause. |
| ERROR | Broken fixture, unavailable required test material, harness failure or failed prerequisite that prevents diagnosis. Retain the control's own verdict. |
| NOT_APPLICABLE | A declared capability condition excludes this case. Record the condition. Never infer this from a failed attempt. |

- A positive issuance needs correct discovery, completed issuance and evidence the wallet accepted the intended credential. For the reference wallet require session success and validated credential state. For vendors use correlated completion evidence or a subsequent presentation proving possession. A successful presentation needs verifier acceptance and validated requested claims. Test each happy path against its actual requirements.
- A negative pass requires the intended rejection and no contradictory success in the same attempt. An explicit successful exchange overrides a purported rejection. A generic failed session, HTTP 500, missing callback or arbitrary OAuth error is insufficient. Classify attributable SUT failures separately from harness faults.
- Prefer a structured headless validation event or a correlated protocol error when appropriate. For local vendor rejection support authenticated test reporting via [wallet reporting](wallet-reporting.md) or supervised tester evidence with case, session, observed reason and reviewer. Label manual outcomes separately. If the reason cannot be established, return INCONCLUSIVE. [OpenID4VP privacy considerations](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-15) permit local cancellation.
- Only green when every required applicable case is present and PASS, including required trust results for the same implementation build and profile. Empty, missing, skipped, incomplete or inconclusive mandatory coverage blocks green. A selected subset reports only that subset. Return nonzero for an incomplete required run. Preserve distinct reasons in the report.

### Test the evaluator independently

- [ ] Feed recorded or synthetic observations directly into the verdict function without a live protocol exchange. For the same wrong-code case, a fresh valid control plus correlated `invalid_grant` passes. A successful token response fails. A timeout is inconclusive. An expired fixture is an error even if it returns `invalid_grant`.
- [ ] Add cases for wrong mandatory error, unrelated rejection, generic server error, stale or foreign session, late success after initial rejection, malformed fixture, missing baseline, valid manual evidence, and optional capability exclusion. Test positive cases with wrong profile, wrong credential or missing claims.
- [ ] Run identical vectors through local and catalog assertions. Extend [preShipItbCases.test.js](../tests/preShipItbCases.test.js) and test the CLI exit code and aggregate report. Replace the current failure-only exit check and route expected wallet rejections through the case evaluator before the generic wallet failure branch.

## Phase 1 — Minimum issuer and discovery

[Architecture #440](https://github.com/webuild-consortium/wp4-architecture/issues/440) was resolved as an ITB test gap. A wallet must complete issuance without `authorization_servers` and use the credential issuer identifier for AS discovery.

| Profile | Identifier | Grants |
| --- | --- | --- |
| Full | Existing issuer | Existing configuration |
| Minimum | `{issuer-base}/issuer/minimum` | Authorization code only |
| Minimum with pre-authorization | `{issuer-base}/issuer/minimum-preauth` | Authorization code and pre-authorized code with transaction code |

Both reduced profiles support only SD-JWT PID `urn:eu.europa.ec.eudi:pid:1`. Reuse process and keys. Keep protocol profiles independent of credential roles such as pid and qeaa. Inventory every emitted field recursively before freezing exact JSON fixtures. Retain selected advertisements below with their rationale. Remove further optional fields wherever the applicable specifications permit and test permitted alternatives independently.

### Credential-issuer metadata

Served from the well-known URL formed by inserting `/.well-known/openid-credential-issuer` between the origin and the path of `credential_issuer`, which is the rule this wallet already implements.

| Field | Rule |
| --- | --- |
| `credential_issuer` | REQUIRED. OpenID4VCI 1.0 §12.2.4. Must equal the issuer identifier used to construct the discovery URL, excluding the well-known insertion. |
| `credential_endpoint` | REQUIRED. OpenID4VCI 1.0 §12.2.4. May be the shared credential endpoint on this process. |
| `nonce_endpoint` | REQUIRED for this issuer. OpenID4VCI §7: an issuer that requires `c_nonce` in proofs must offer a nonce endpoint. This issuer requires it. |
| `credential_configurations_supported` | REQUIRED. One entry, for `urn:eu.europa.ec.eudi:pid:1`. |
| `format` | `dc+sd-jwt`. OpenID4VCI Appendix A.3. |
| `vct` | REQUIRED for `dc+sd-jwt`. OpenID4VCI Appendix A.3.2. Value `urn:eu.europa.ec.eudi:pid:1`. |
| `scope` | REQUIRED here. Optional in OpenID4VCI §12.2.4, mandatory in CS-01 §7.7 and HAIP §4.5. |
| `cryptographic_binding_methods_supported` | `["jwk"]`. OpenID4VCI §12.2.4 requires this when key binding is required. |
| `proof_types_supported.jwt.proof_signing_alg_values_supported` | Required because binding methods are present. CS-01 §7.5 and HAIP require the `jwt` proof type. Include `ES256`. |
| `key_attestations_required` | Absent. OpenID4VCI says the parameter must be absent when a key attestation is not required. CS-01 §7.7 makes publishing it a MAY. |

A normal GET returns unsigned JSON. A signed JWT is returned only when the client sends `Accept: application/jwt`, which is the current behaviour in `routes/metadataroutes.js`. OpenID4VCI allows either form.

Absent from this document, even though the full issuer publishes them today:

- `authorization_servers`
- `deferred_credential_endpoint` (CS-01 §7.6 OPTIONAL)
- `notification_endpoint` (OpenID4VCI OPTIONAL)
- `display`
- `credential_response_encryption` and `credential_request_encryption`
- `batch_credential_issuance`
- `credential_metadata` display and claim decorations
- `credential_signing_alg_values_supported` (OPTIONAL in OpenID4VCI)

### Authorization-server metadata

Because `authorization_servers` is omitted, the wallet fetches authorization-server metadata with the credential-issuer identifier as the issuer (OpenID4VCI §12.2.4, RFC 8414 §3). For `credential_issuer` `https://host/rfc-issuer/issuer/minimum`, that document is `https://host/.well-known/oauth-authorization-server/rfc-issuer/issuer/minimum`. Its `issuer` value must equal the credential-issuer URL. Use profile-specific paths backed by shared handlers. They must be present in this document so the wallet does not look them up on the full profile.

| Field | Rule |
| --- | --- |
| `issuer` | REQUIRED. RFC 8414. Equals the minimum credential-issuer URL. |
| `authorization_endpoint` | REQUIRED. CS-01 §7.7. |
| `token_endpoint` | REQUIRED. CS-01 §7.7. |
| `pushed_authorization_request_endpoint` | REQUIRED. CS-01 §7.3 requires PAR and §7.7 requires the endpoint in metadata. |
| `response_types_supported` | `["code"]`. RFC 8414 requires it once the authorization-code grant is supported. OpenID4VCI allows omitting it only for a pre-authorized-only server. This profile is not pre-authorized-only. |
| `grant_types_supported` | `authorization_code` only on `minimum`. Add `urn:ietf:params:oauth:grant-type:pre-authorized_code` on `minimum-preauth`. CS-01 §7.7. No `refresh_token`. |
| `code_challenge_methods_supported` | `["S256"]`. CS-01 §7.1 and HAIP require PKCE S256. Selected advertisement for the baseline. Inventory omission separately. |
| `dpop_signing_alg_values_supported` | Use `["ES256"]`. HAIP and CS-01 §7.1 require DPoP. RFC 9449 marks the metadata parameter itself optional; this profile publishes it so the wallet can select the algorithm. |
| `pre-authorized_grant_anonymous_access_supported` | Must not be `true`. CS-01 §7.4 and §7.7. Omit on both profiles. Explicit false is a valid alternative. |
| `token_endpoint_auth_methods_supported` | `["attest_jwt_client_auth"]` on both profiles. Selected authentication advertisement. |
| `client_attestation_signing_alg_values_supported` | `["ES256"]` on both. Required given that advertisement. |
| `client_attestation_pop_signing_alg_values_supported` | `["ES256"]` on both. Required given that advertisement. |

CS-01 §7.4 mandates WIA authentication and proof of possession. Section 7.7 does not enumerate every discovery field. [ABCA draft 07](https://www.ietf.org/archive/id/draft-ietf-oauth-attestation-based-client-auth-07.html) recommends advertising the method and requires both algorithm arrays when advertised. Omission of the method list also has a [RFC 8414 §2 default](https://www.rfc-editor.org/rfc/rfc8414.html#section-2). Include all three. Document applicable defaults before deciding whether any omission is valid. Do the same for S256 and DPoP advertisements. Never relax the underlying authentication, PKCE or DPoP checks.

### Implementation checklist

- [ ] Extend [issuerProfiles.js](../utils/issuerProfiles.js) and [metadataroutes.js](../routes/metadataroutes.js). Build fresh objects per request. Serve both path-aware well-known documents and the applicable OpenID discovery alias under direct and reverse-proxy mounting. Match the requested identifier exactly. Verify signed and unsigned metadata agree. Test concurrent full and reduced requests for leakage.
- [ ] Generate offers with the selected issuer, valid configuration ID and grant. Omit grant-level AS for both reduced profiles. Require `tx_code` for pre-authorization. Reject unsupported grants, credentials and any fault parameter on reduced URLs. Check optional `issuer_state` handling against the chosen flow.
- [ ] Persist profile, issuer and AS identifiers server-side at session creation. Use distinct endpoint paths backed by shared handlers. Bind PAR, authorization, token, nonce and credential handling to the expected context. Verify the applicable WIA PoP audience, proof audience, DPoP endpoint, credential identity, key resolution and evidence separately. A full endpoint cannot complete a minimum session. Allow legitimate cached discovery.
- [ ] Check [sharedIssuanceFlows.js](../routes/issue/sharedIssuanceFlows.js) for both token creation paths. Prevent refresh token creation, persistence and redemption for reduced sessions. Return immediate credentials. Do not depend on deferred, notification or encryption endpoints. With no key attestation requirement the reference wallet sends no key attestation. WIA is still required.
- [ ] Consolidate the AS selection paths in [server.js](../wallet-client/src/server.js) and [authorizationCodeIssuance.js](../wallet-client/src/lib/authorizationCodeIssuance.js). Validate returned issuer identity before accepting discovery or fallback. Prove selection with distinct endpoint paths and correlated events, including a test where full discovery cannot help.
- [ ] Extend [metadataDiscovery.test.js](../tests/metadataDiscovery.test.js), [cs01MetadataPublication.test.js](../tests/cs01MetadataPublication.test.js), [asMetadataValidation.test.js](../wallet-client/test/asMetadataValidation.test.js), offer and token routes and wallet end-to-end tests. Scope existing array requirements to full metadata. Assert exact nested field sets and the actual token and credential responses.

Exercise this matrix for each supported grant. Validate the issuer's output directly. Score a wallet rejection only where a receiving obligation is established. An issuer formatting violation alone cannot establish one.

| AS array | Grant AS | Expected producer or discovery result |
| --- | --- | --- |
| Absent | Absent | Use credential issuer |
| One | Absent | Select that AS |
| Multiple | Matching, select second | Use the selected AS |
| Absent | Present | Invalid offer |
| One | Matching | Invalid even though membership succeeds |
| One | Different | Invalid offer |
| Multiple | Outside list | Invalid offer |
| Multiple | Absent | Violates CS-01 §8.2 |
| Empty | Absent | Invalid metadata under [OpenID4VCI §12.2.4](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.4) |

**Exit** — Live authorization-code issuance on both reduced profiles, pre-authorized issuance on the enabled profile, full controls, exact discovery and cross-profile isolation all pass. Preserve valid optional fields on full exchanges.

## Phase 2 — Wallet catalog and isolated faults

- [ ] Add the suite and applicable issuance rows below. Add VP rows only after the Phase 3 baseline passes. Run the new wallet cases through `npm run test:pre-ship-no-trust` where prerequisites permit. Retain `npm run test:pre-ship` for trust-enabled controls. Declare trust mode explicitly in the manifest and verify the forwarded selection. Missing required material blocks the affected cases.
- [ ] For wallet tests the reference issuer or verifier generates an offer or request. Accept a nonblank enumerated `fault` only at the intended full-generation endpoint in an explicitly enabled ITB environment. Persist it per session. Reject unknown, repeated, blank, incompatible or multiple faults. Verify the actually retrieved offer or JAR, including by-reference retrieval. Ordinary deployments and sessions stay unchanged.
- [ ] For every fault first run a valid matched control with fresh session state. Hold credential, trust mode, capability set, transport, signing and other relevant conditions constant. Normalize only expected dynamic differences. Mutate before signing when a valid signature is required. Assert a single semantic change, validate unrelated requirements independently, and test the observed verdict. Never count fixture generation failure as rejection.
- [ ] Store stable rule-specific wallet events and applicable verifier errors. Preserve the underlying reason through the wallet session boundary. Verify both vendor reporting and headless paths. A vendor run cannot borrow the reference wallet's verdict.

**Exit** — Catalog and local runner agree for positive and negative evidence, including a deliberately accepting test double and a silent one. Every optional feature required by a control is declared.

## Phase 3 — Minimum verifier and minimum wallet

### CS-02 verifier baseline

Before generating VP cases, map every field emitted by `/x509/generateVPRequestDCQL`, its retrieval endpoint, JAR and metadata to CS-02 §§6–9, OpenID4VP and HAIP Final. Record the actual JSON path, presence condition and test. Review [routeUtils.js](../utils/routeUtils.js), [cryptoUtils.js](../utils/cryptoUtils.js), [verifier request checks](../utils/cs02VerifierRequest.js) and [wallet validation](../wallet-client/src/lib/cs02RequestValidation.js). Start with these explicit obligations.

| Surface | Required baseline |
| --- | --- |
| Deployment and invocation (§§7.2, 8.1) | Same-device and cross-device support. Exercise `openid4vp://` and `eu-eaap://` separately. Preserve optional `haip-vp://` as VP-013. |
| Request (§§6.1.1, 7.2, 8.2) | Signed JAR with P-256/ES256, consistent `x509_hash` identity, required certificate material, nonce, audience, expiry, DCQL credential type and minimal disclosure constraints, proof requirements and valid response parameters. Map semantic requirements to actual wire fields. |
| Registration (NOTE_CS02_04, §8.2) | `verifier_info` array with `format: registration_cert` and base64url WRPRC in `data`. Omit `registrar_dataset` on minimum. CS-02 v1.3 permits legacy inclusion and does not require wallet processing of it. |
| Metadata (§8.4) | Publish presentation endpoint, supported VP formats, proof mechanisms, request-signing JWK set and required credential types. Map to the specified serialization and distinguish signing from response encryption keys. |
| Response (§§7.1–7.2, 8.3) | `direct_post.jwt`, valid encryption metadata and response endpoint. Receive form-encoded compact JWE in `response`, validate DCQL-keyed `vp_token`, echo and verify state if sent. Verify signature, credential authenticity, disclosures, holder KB-JWT, nonce, audience and query constraints. |
| Wallet behavior (§7.1) | Validate signed request, identifier and registration information. Require holder consent, no unsolicited claims and selective disclosure. Automated protocol runs cannot establish the user experience on their own. |

**Trust boundary.** Passing trust cases proves behavior in those sessions. A different request missing both WRPRC and the required identifier could be rejected for either reason. Use valid matching registration material even in reduced protocol controls. Reuse trusted fixture generation or run the pair trust-enabled if necessary. Do not fabricate registration data or weaken validation. Without a valid control, report ERROR. Test missing `verifier_info` separately. Update stale registrar-dataset assumptions in the runner. Require the separate trust suite for the combined claim.

- [ ] Add `/verifier/minimum` generation with all unnecessary optional fields removed according to the inventory. Test valid optional choices separately. Extend `tests/cs02MetadataPublication.test.js`, `cs02VerifierRequest.test.js`, `cs02PresentationRoutes.test.js` and wallet tests. Seed a known valid PID for each presentation independently.
- [ ] For the identifier fault use signed `x509_san_dns` with matching DNS SAN, response host, registration material and outer/inner identifiers. Validate the underlying mechanism independently. Use strict CS-02 without CS-03 exceptions. If another check would fail, block the fixture. Avoid `redirect_uri` because [OpenID4VP §5.9.3](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-5.9.3) precludes signed requests with that prefix.
- [ ] Add wallet session `profile: minimum`, default `full`. Inventory outbound PAR, token, credential, proof, request retrieval and presentation messages. Omit optional additions across all of them while honoring selected capabilities, consent and conditional fields. Lock actual outgoing messages with tests. Keep all required authentication, encryption, cryptographic bindings and verification intact. Use valid vendor-provided offers or requests in the existing pasted-URI flow.

**Exit** — All three roles have full and minimum controls. Both invocations and device modes have recorded coverage. No optional feature remains unexplained. Required trust evidence is separately identifiable.

## Phase 4 — Vendor issuer and verifier rejection

- [ ] Inventory explicit receiver obligations first. Map condition, source, transport, permitted HTTP status and error codes, stage, correlated evidence and successful-control preconditions. Assert exact codes only where mandated. An example in a spec does not mandate that code.
- [ ] Start from a valid vendor offer or request. In an ITB-enabled full wallet session accept a single allowlisted `fault` in the session body and send the specified variation once. Disable automatic recovery that would obscure the first result. Apply Phase 2 isolation rules. Pasting a malformed vendor URI tests the wallet instead.
- [ ] Use fresh unexpired, unused codes with valid WIA and DPoP for transaction-code cases. Verify the request reached the intended stage. [Redis redemption](../services/cacheServiceRedis.js) also returns `invalid_grant` for unrelated causes. Sending a code where none is expected belongs outside the CS-01 mandatory baseline. Verify the returned error at the HTTP route as well as the helper.
- [ ] Test issuer and verifier routes locally with the reference wallet, capture outbound evidence and run the paired vendor cases in the catalog. For mandatory rejection without a specified error require affirmative evidence of rejection and no successful processing.

**Exit** — Each scored rejection has a settled receiver requirement, isolated fixture and matched control. Vendor status is never inferred from the reference wallet refusing to start.

## First-release case register

The following IDs reserve coverage. Activate a row only after Phase 0 confirms the stated obligation and prerequisites. For producer-only violations use the ID for producer fixture assertions, never for a speculative vendor rejection. Each negative uses a fresh full control identical except for the named variation. Track controls explicitly in the inventory.

| ID | Input or fault | Expected evidence |
| --- | --- | --- |
| MIN-VCI-001 | Minimum code offer | Wallet uses issuer as AS and accepts PID |
| MIN-VCI-002 | Minimum-preauth with transaction code | Same fallback and successful redemption |
| MIN-VCI-003 | Code flow with pre-authorized support removed relative to minimum-preauth | Successful issuance with only code grant. Reuse 001 execution with a paired code control on minimum-preauth |
| OPT-VCI-001 | Single explicit AS | Correct AS and success |
| OPT-VCI-002 | Two servers, grant selects second | Second AS and success |
| NEG-VCI-001 | `grant-authorization-server`, one matching entry | CS-01 §8.2 cardinality violation |
| NEG-VCI-002 | `grant-as-outside-list`, two entries | Membership violation |
| NEG-VCI-003 | `grant-as-missing`, two entries | CS-01 selection omitted |
| MIN-VP-001 | Minimum openid4vp invocation | Wallet presents and verifier validates |
| MIN-VP-002 | Minimum eu-eaap invocation | Same |
| NEG-VP-001 | `client-id-x509-san-dns` | Wallet rejects CS-02 prefix |
| NEG-VP-002 | `unsigned-request` | Wallet rejects missing signature |
| NEG-VP-003 | `missing-verifier-info` | Wallet rejects missing registration information |
| MIN-ISS-001 | Minimum wallet, code | Issuer completes valid issuance |
| MIN-ISS-002 | Minimum wallet, pre-authorized where supported | Issuer completes valid issuance |
| NEG-ISS-001 | `wrong-tx-code` | Issuer returns `invalid_grant` |
| NEG-ISS-002 | `missing-tx-code` | Issuer returns `invalid_request` |
| NEG-ISS-003 | `missing-wia` at pre-authorized token endpoint | Issuer rejects unauthenticated request |
| NEG-ISS-004 | `bypass-par` | Issuer returns `invalid_request` |
| MIN-VER-001 | Minimum wallet, requested disclosures only | Verifier accepts valid response |
| NEG-VER-001 | `wrong-proof-nonce` | Verifier rejects nonce binding |
| NEG-VER-002 | `invalid-proof-signature` inside valid protected response | Verifier rejects presentation proof |

## Phase 5 — Versions and identity

- [ ] Compare pinned standards by observable wire differences. Identical messages cannot demonstrate which draft produced them. Use a valid alternative where acceptance is required and a rejection only for a settled receiver obligation. Never infer a version failure from a library version.
- [ ] WIA identity example. If both the signing certificate and `iss` say A, successful issuance cannot distinguish certificate-based identification from dependence on `iss`. CS-01 §7.4 identifies the provider through the verified `x5c` certificate. CS-04 Annex A intentionally omits `iss`. Confirm the applicable format against the ABCA reference before registering a positive omission case. Keep a valid trusted chain, signature, expiry, `sub` matching `client_id`, `cnf` and PoP. A permitted omission should succeed. Validate the chosen identity source directly where instrumentation permits. A different `iss` value is a separate format question. Do not add a mismatch case without an explicit resolution.
- [ ] Document SD-JWT VC metadata and certificate key resolution, issuer identity and SAN requirements per role and trust profile. If the CS does not settle a combination, leave it out of the case register and verdicts. Never transfer WIA identity rules to credential `iss`.

**Exit** — For resolved rules, replay applicable #439 examples with matched controls. List unresolved source conflicts in the coverage report without assigning verdicts.

## Phase 6 — Release evidence and expansion

- [ ] Replay #440 with a wallet that depends on the array and a corrected wallet. Verify the first cannot receive green and the second completes both grants. Repeat with independent vendor implementations where available. Distinguish simulated and vendor evidence.
- [ ] Publish a role-by-role coverage report with versions, required full and minimum cases, valid alternatives, named rejections, trust evidence, manual observations, exclusions and remaining gaps. Demonstrate that a missing suite or incomplete required case blocks combined green.
- [ ] Extend inventories to domain PID, mdoc, QES, payments, DC API and additional trust rules in later releases. Map OpenID Foundation coverage once the testing group determines the level under [ITB #3](https://github.com/webuild-consortium/wp4-interop-test-bed/issues/3). Keep #64 open for remaining scope.

### Verification starting points

Run from the relevant package root with installed dependencies and the repository's test environment. Check scripts before running. Add new test files to the corresponding invocation.

```sh
npx mocha tests/metadataDiscovery.test.js tests/cs01MetadataPublication.test.js tests/preShipItbCases.test.js
(cd wallet-client && npx mocha test/asMetadataValidation.test.js)
npx mocha tests/cs02MetadataPublication.test.js tests/cs02VerifierRequest.test.js tests/cs02PresentationRoutes.test.js
npm run test:pre-ship-no-trust
npm run test:pre-ship
```

Record catalog execution separately, including suite revision and role. A passing Node run alone does not establish a vendor or catalog result.
