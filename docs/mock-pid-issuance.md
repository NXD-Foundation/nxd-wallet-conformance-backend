# Mock rulebook PID issuance

The domain-specific PID scenario uses the existing authorization-code offer endpoint:

```text
GET /offer-code-sd-jwt?credentialType=urn%3Aeudi%3Apid%3A1&signatureType=x509&sessionId=<unique-session-id>
```

The response contains `qr`, `deepLink`, and `sessionId`. The wallet retrieves the
referenced offer and receives configuration `urn:eudi:pid:1`, whose format is
`dc+sd-jwt` and whose VCT is `urn:eudi:pid:1`, as specified in section 3.2.3 of the
[WE BUILD PID rulebook](https://github.com/webuild-consortium/webuild-attestation-rulebooks-catalog/tree/main/rulebooks/rb-pid).
The existing fixture supplies fictional Hanna Matkalainen identity data and
selectively disclosable PID claims. This is a mock interoperability scenario;
it does not establish qualified issuer status or complete rulebook conformance.

The companion Java repository contains authoritative source `pid-test-suite/`,
registered in `itb-catalog.yml`. Its generated copy is under
`itb-catalog-suites/02-domain-specific-functionalities-and-generic-use-cases/03-pid-v1-0/01-we-build-pid-test-suite/`.
It follows QES issuance: generate an X.509 offer, show the QR, poll `/issueStatus`,
and retrieve `/logs`. Its verdict checks issuer completion, not the contents of
the credential stored by the wallet. Presentation is outside this case.

`tests/pidIssuance.test.js` checks the QR/offer configuration selection, actual
credential generation, X.509 signature, VCT, holder binding, mock identity and
hash-bound selective disclosures. Run with the adjacent data-model tests:

```sh
npx mocha tests/pidIssuance.test.js tests/pidRulebookDataModel.test.js --exit
```
