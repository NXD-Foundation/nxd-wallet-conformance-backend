# ITB QES approval test credential

The SD-JWT VC type `urn:webuild:itb:test:qes-approval:1` is a mock service-user
credential issued specifically for CS-03 QTSP-centric signing authorization.
The issuer binds it to the holder's proof key using `cnf.jwk`. The selectively
disclosable `credentialId` identifies the mock signing account.

This test issuance policy explicitly permits its holder key to sign the
KB-JWT claim `org.cloudsignatureconsortium.dm.1.qesApproval` as defined in
CSC Data Model Bindings §7.2.1.2 and WE BUILD CS-03 §6.2. The approval claim
belongs in the presentation KB-JWT. It is computed at presentation time,
using standard base64 of the SHA-256 digest of the exact base64url-encoded
`qesApprovalRequest` string received in the authorization request.

The fixture supports one long-term approval request using SHA-256
(`hashAlgorithmOID` `2.16.840.1.101.3.4.2.1`). Its transaction type is
`https://cloudsignatureconsortium.org/2025/qes-approval`, with DCQL ID
`qes-approval-01`. The mock account and document digest are test fixtures.
Qualified status and QTSP accreditation are not asserted by this credential.
A production QTSP must supply its own credential policy, account binding,
trust material and RSSP signature activation.

For Trust Framework VP-004, the local `itb-qes-approval` policy uses the
`pid-provider` trusted list because the default pilot issuer signs with its
PID issuer certificate. `ITB-QES-approval` is a local test category only.
The credential conveys neither PID attributes nor QTSP qualification.

Issue via `/vci/offer?flow=authorization_code&credential_type=urn:webuild:itb:test:qes-approval:1&credential_format=sd-jwt&signature_type=x509`.
Then request `/x509/generateVPRequestTransaction?response_mode=direct_post.jwt`.
The explicit `cs03=1` selector retains the CSC wallet-centric signing flow.

Both adjacent ITB wallet catalogues register `tc_vci_qes_approval_001` and
`tc_vp_004`. Run issuance first. VP-004 validates wallet approval with the
reference verifier as mock QTSP. Actual RSSP signature creation is outside
that test. Catalogue XML has been parsed locally, with live ITB execution
requiring deployment and a wallet supporting this test credential policy.
