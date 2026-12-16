export function buildPreAuthorizedTokenPayload({
  walletClientId,
  preAuthorizedCode,
  txCode,
  credentialSelection,
  legacyBodyClientAssertionJwt,
}) {
  return {
    grant_type: "urn:ietf:params:oauth:grant-type:pre-authorized_code",
    "pre-authorized_code": preAuthorizedCode,
    client_id: walletClientId,
    ...(txCode ? { tx_code: txCode } : {}),
    ...(credentialSelection.includeAuthorizationDetails
      ? { authorization_details: JSON.stringify(credentialSelection.authorizationDetails) }
      : {}),
    ...(legacyBodyClientAssertionJwt
      ? {
          client_assertion: legacyBodyClientAssertionJwt,
          client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        }
      : {}),
  };
}
