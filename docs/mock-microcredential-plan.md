# Mock micro-credential issuance and presentation

Plan a mock micro-credential that follows the WE BUILD micro-credential rulebook and can be presented through the repository’s existing verifier and wallet flows.

## In scope

- Issue the mock micro-credential through the existing SD-JWT VC demo issuance flow, using the rulebook’s required claims and credential type.
- Present the issued credential end to end through the existing wallet and verifier flows, including a dedicated verifier DCQL profile/query.
- Keep the presentation request focused on claims needed to confirm the learning achievement; do not request optional identity data such as date of birth without a justified matching use case.

## Decisions

- The first version covers issuing the credential and presenting it end to end through the existing wallet and verifier flows.
- The verifier requests only the minimum claims needed to confirm the learning achievement; it does not request optional identity data or optional fields such as level and grade.

## Implementation plan

1. Confirm the rulebook claim shape for workload, then add the SD-JWT VC configuration and representative mock payload.
2. Add the `microcredential` DCQL profile to `/vp/request` and connect it to the verifier and wallet presentation path.
3. Add regression tests for the issued payload/configuration and generated presentation request. Run those tests and the nearest existing suites.

## Proposed design

- Add a credential configuration for `https://webuildconsortium.eu/credentials/microcredential/1.0`, with issuer metadata claims matching the chosen mock payload.
- Add a mock payload with learner name, credential title and identifier, issuing country, awarding body, issuance date, learning outcomes, workload, assessment type, participation mode, and quality assurance. Include the required non-qualified EAA category claim. Use `ECTS` for the formal-learning example and omit `volumeOfLearning`.
- Add a `microcredential` option to the standardized `/vp/request` `credential_profile` selector. Its DCQL query requests only the achievement details the demo verifier needs.
- Cover configuration/payload selection and the generated verifier request with regression tests, then run those focused tests and the nearest suites.

## Rulebook edge to resolve in implementation

- Integrity rule MC-IR-01 names `notionalWorkload`, while the attribute and SD-JWT claim tables specify `ECTS` for formal learning and `volumeOfLearning` for non-formal learning. The mock should use `ECTS` because the example represents formal education; verify whether the rulebook’s schema/sample artifacts clarify the `notionalWorkload` wording before settling the exact claim shape.

## Deferred implementation check

- The rulebook integrity rule names `notionalWorkload`, while the claims tables specify `ECTS` or `volumeOfLearning`. Resolve the exact claim shape from rulebook artifacts during implementation.
