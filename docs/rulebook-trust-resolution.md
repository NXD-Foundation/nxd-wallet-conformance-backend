# Local rulebook trust resolution

`trust/rulebookResolver.js` is shared by wallet storage and verifier credential
trust checks. `data/trust/rulebook-policies.v1.json` is the deployed policy
catalogue: schema version 1, policy-set version `2026-12-21.1`, and individual
policy revisions. Rulebook Markdown is never fetched or interpreted at runtime.
The policies pin catalogue commit `a18e79f825c0974634c202fa29830c18774cd48e`.

## Type and category

Exact VCT/doctype matches select a local policy. For issuer-specific HTTPS VCTs,
the resolver fetches Type Metadata and follows `extends` until it reaches a
configured base type. Each parent reference requires `extends#integrity`;
SHA-256/384/512 digests cover the original response bytes. A signed
`vct#integrity`, when supplied, also binds the initial document. Hashes are
rechecked on cache hits. Matching metadata `vct` is required. Cycles, missing
integrity, malformed documents, HTTP locations and depth overflow fail closed.
A known local type without `vct#integrity` needs no metadata fetch; this retains
compatibility with the reference issuer's directly issued SCA base VCTs.
Inheritance stops at the configured base, whose policy is the local authority.
Inheritance identifies a type; it does not prove issuer authorization.

Fetches use the existing HTTPS/private-address checks in `trust/fetch.js`, with
redirects disabled, a five-second timeout and a 256 KB document limit. The
process-local cache holds at most 100 documents for five minutes. Expired
metadata is never used after a failed refresh. These are metadata freshness
limits, separate from trusted-list and status-list caches.

The initial catalogue covers SCA-User, SCA-IBAN, SCA-Card DPC, microcredentials,
Power of X, and compatibility entries for the previous PID/public EAA/EAA
wallet mappings. Compatibility entries are deployment choices, not a claim that
all corresponding rulebooks fix that legal category. Extend or revise the local
policies when adopting further rulebooks or correcting those choices.

The resolver normalizes `category`, legacy `attestation_legal_category`, and
policy-specific category paths (Power of X uses `credential.legal_category`).
The mdoc path reads the ETSI category namespace
`org.etsi.01947201.010101`; SCA legacy category paths are also configured.
An authenticated mdoc doctype takes precedence over an issuer-metadata VCT.
A multi-category policy requires an instance category. A fixed-category policy
can establish the expected category even when the claim is absent. Unknown,
conflicting, or disallowed values reject the credential. Category strings are
matched explicitly; VCT substrings are not used to infer qualification.

## Non-qualified EAA acceptance

The locally selected non-qualified EAA policies explicitly enable
`walletNonQualified: "store-unchecked"`. This implements the consortium wallet
policy discussed by Filip and the wallet storage case in the checked-in
CS-18 WU-TV-17/UP-TV-16. It applies in both `pilot` and `cs18-draft` modes:

- A positive issuer-signature result is mandatory. SD-JWT and JWT VC transport
  validators supply their signature result independently of X.509 binding;
  mdoc supplies its issuer signature/data-integrity result. Decode-only JWT VC
  fallback cannot enable this policy.
- The wallet stores the credential with `accepted: true`, `trusted: false`,
  `state: "not_checked"`, reason `NON_QUALIFIED_EAA_ROOT_NOT_CHECKED` and
  `issuerAuthorization: "not_checked"`.
- Issuer metadata WRPAC/WRPRC validation, holder binding, credential validity,
  status checks and other issuance checks retain their existing behavior.
- The RP/verifier does not inherit the wallet exception. The SCA-User SD-JWT
  policy now supports the VCT-referenced JWKS strategy described below. Other
  non-qualified policies still reject with `RULEBOOK_TRUST_ANCHOR_UNAVAILABLE`;
  the mere presence of a JWKS URL does not enable that strategy.

QEAA, public EAA and PID policies select only their category's existing trusted
list resolver. Recognized policies cannot fall back to another provider role.
For previously unmapped opaque types the wallet retains its legacy listed-issuer
role discovery; that path never grants the non-qualified storage exception.
Unknown HTTPS VCT metadata must resolve successfully before that legacy path can
be used. The verifier has no category-substring fallback.

Decisions preserve the local policy and policy-set versions, VCT chain, legal
category, selected mechanism, signature result and issuer authorization result.
`trusted` and `accepted` must remain distinct in logs and downstream consumers.

## SCA-User verifier JWKS strategy

The pinned [SCA-User section 10](https://github.com/webuild-consortium/webuild-attestation-rulebooks-catalog/blob/a18e79f825c0974634c202fa29830c18774cd48e/rulebooks/rb-sca-user/README.md#10-trust-framework)
requires a VCT-referenced JWKS and the issuing bank's internal VCT-to-signing-key
registry. Its local non-qualified policy selects `vct-jwks`, with
`verifierJwks.metadataPath: ["trust_anchor_url"]` and `twoParty: true`.
`trust_anchor_url` is our explicitly configured metadata convention; the
rulebook does not standardize that property name. It is read from the
issuer-specific Type Metadata, not from an unverified credential claim, and
must match the locally registered anchor URL exactly.

The local registry is `data/trust/rulebook-issuer-bindings.v1.json`, or a local
file named by `RULEBOOK_ISSUER_BINDINGS_PATH`. It ships with no authorized
issuers. Register each bank/VCT explicitly, for example:

```json
{
  "schemaVersion": 1,
  "version": "bank-registration-1",
  "bindings": [
    {
      "rulebookId": "sca-user",
      "issuer": "https://bank.example/issuer",
      "vct": "https://bank.example/types/sca-user/1.0",
      "rpUrl": "https://bank.example/payments",
      "anchorUrl": "https://bank.example/.well-known/jwt-vc-issuer/issuer",
      "keyThumbprints": ["<SHA-256 JWK thumbprint of an approved signing key>"]
    }
  ]
}
```

Replace the thumbprint placeholder with `calculateJwkThumbprint(publicJwk,
"sha256")` from `jose`. It is the RFC 7638 base64url JWK thumbprint, not the
certificate fingerprint or `kid`. Multiple approved thumbprints support a
controlled rotation overlap. Matching issuer, VCT and rulebook is exact; a base
VCT registration does not authorize every bank extending that type. Duplicate
matching registrations fail closed. No issuer registration is inferred from a
TLS domain, signed category declaration or key discovery response.

The verifier uses the payment session's pinned `ts12_rp_url`, or deployment
`RP_URL` when there is no pinned payment RP. That URL must equal the local
binding's `rpUrl`. The issuer JWT's signed `aud` must contain the same URL.
This credential audience is separate from the KB-JWT audience/client ID.
The local registry is the operator's assertion that this issuer and RP are the
same bank; hosting both under the same origin is not required or inferred.

Verification proceeds as follows:

1. Resolve the local rulebook and VCT inheritance, including integrity checks.
2. Match the exact issuer, actual VCT and RP against the local registry.
3. Read the Type Metadata anchor reference and require the registered URL.
4. Fetch either raw JWKS or SD-JWT VC section 5 issuer metadata. For an envelope,
   `issuer` must exactly equal the signed `iss`, and exactly one of `jwks` and
   `jwks_uri` is permitted. Raw JWKS identity is bound by the exact registered
   URL and signing-key thumbprints; a present `issuer` must also match.
5. A referenced `jwks_uri` must be same-origin with the registered metadata
   endpoint, or appear exactly in that binding's optional `jwksUris` array.
6. Select a unique public EC signing key with a registered thumbprint and
   matching `kid` when present. `use`, `alg` and `key_ops` restrictions apply.
   Missing `kid` works only when exactly one approved eligible key is found.
7. Verify the actual issuer JWT using ES256/ES384, its exact issuer and bank
   audience, required identity/validity claims, and the existing 300-second
   credential clock tolerance. A caller's signature flag, injected verification
   key, or unrelated `x5c` does not replace these checks.
8. Continue normal disclosure, holder-binding and credential-status validation.
   The discovered signing key is also supplied to the existing status verifier.

The success decision is `trusted: true`, `accepted: true`, reason
`RULEBOOK_JWKS_TRUSTED`. Evidence records the policy and registry versions,
issuer, VCT, RP, anchor/JWKS URLs and signing-key thumbprint. Unavailable,
malformed or unauthorized evidence never falls back to unchecked RP acceptance
or a different provider category, in either trust mode.

Registry and JWKS are read afresh for each verification; no stale JWKS is used
on retrieval failure. Type Metadata retains its bounded five-minute cache.
Removing a binding or key pin takes effect on the next check, including when
Type Metadata was cached. Fetches use HTTPS and the existing private-address
checks, disallow redirects, limit responses to 256 KB, and time out after five
seconds. JSON and JWK Set JSON media types are accepted; key sets are capped at
100 entries. Private/symmetric key material is rejected.

This strategy currently applies to SCA-User **SD-JWT VC**. JWT VC and mdoc do not
inherit this SD-JWT-specific issuer/VCT/audience mapping. SCA-Card section 10
is TBD; SCA-IBAN retains the contradictory trusted-list statement described
below. Neither enables JWKS acceptance. Other rulebooks, including eReceipt's
OpenID4VCI metadata mechanism and microcredentials' deployment-specific
accreditation mechanisms, need their own reviewed policy/adapter rather than
silently inheriting SCA-User's bank model.

## Updating policies

Review a pinned rulebook revision, update its exact types, allowed/fixed
categories, field paths and trust mechanism, then bump the individual revision
and policy-set version. Add regression cases for its category and acceptance
rules. Policy-catalogue changes require a process restart; the separate issuer registry
is reread on each verification. The old
`wallet-client/data/trust-role-map.json` is retained as a historical fixture and
is no longer read; `WALLET_TRUST_ROLE_MAP_PATH` no longer overrides runtime rules.

SCA-IBAN section 10 in the pinned catalogue still combines a non-qualified
VCT-referenced anchor branch with an "in all cases" trusted-list-root statement.
This deployment deliberately adopts the wallet-only non-qualified exception;
it does not claim that contradiction is resolved or relax RP acceptance.

## Validation

Focused tests are `tests/rulebookResolver.test.js`, `tests/rulebookJwks.test.js`,
`tests/trustFrameworkPolicy.test.js`,
`wallet-client/test/walletTrustFramework.test.js`, and the signed SD-JWT
presentation regression in `tests/cs02VerifierResponse.test.js`. JWKS tests cover
raw/enveloped keys, inheritance, issuer/VCT/RP/anchor/key bindings, unavailable
or malformed evidence, signature tampering, holder nonce and status revocation.
