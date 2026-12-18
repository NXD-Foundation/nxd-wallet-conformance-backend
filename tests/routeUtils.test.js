import { expect } from 'chai';
import {
  createCredentialOfferConfig,
  createCredentialOfferResponse,
  createPreAuthSessionData,
  createCodeFlowSession,
  generateNumericTxCode,
  DEFAULT_MDL_DCQL_QUERY,
  TS12_DPC_PID_DCQL_QUERY,
} from '../utils/routeUtils.js';

describe('Route Utils', () => {
  it('requests the official EU PID base VCT for ts12-dpc-pid', () => {
    expect(TS12_DPC_PID_DCQL_QUERY.credentials).to.have.lengthOf(1);
    const [credential] = TS12_DPC_PID_DCQL_QUERY.credentials;
    expect(credential.id).to.equal('ts12-dpc-pid');
    expect(credential.format).to.equal('dc+sd-jwt');
    expect(credential.meta.vct_values).to.deep.equal(['urn:eudi:pid:1']);
    expect(credential.claims.map(claim => claim.path)).to.deep.equal([
      ['given_name'], ['family_name'], ['birthdate'], ['place_of_birth'],
      ['nationalities'], ['issuing_authority'], ['issuing_country'],
    ]);
  });

  describe('createCredentialOfferConfig', () => {
    it('should set issuer_state for authorization code flow', () => {
      const config = createCredentialOfferConfig(
        'urn:eu.europa.ec.eudi:pid:1',
        'test-session-123',
        false,
        'authorization_code'
      );

      expect(config).to.have.property('grants');
      expect(config.grants).to.have.property('authorization_code');
      expect(config.grants.authorization_code).to.have.property('issuer_state');
      expect(config.grants.authorization_code.issuer_state).to.equal('test-session-123');
      expect(config.grants.authorization_code).to.not.have.property('pre-authorized_code');
    });

    it('should set pre-authorized_code for pre-authorized code flow', () => {
      const config = createCredentialOfferConfig(
        'urn:eu.europa.ec.eudi:pid:1',
        'test-session-123',
        false,
        'urn:ietf:params:oauth:grant-type:pre-authorized_code'
      );

      expect(config).to.have.property('grants');
      expect(config.grants).to.have.property('urn:ietf:params:oauth:grant-type:pre-authorized_code');
      expect(config.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']).to.have.property('pre-authorized_code');
      expect(config.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']['pre-authorized_code']).to.equal('test-session-123');
      expect(config.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']).to.not.have.property('issuer_state');
    });

    it('should include transaction code when specified', () => {
      const config = createCredentialOfferConfig(
        'urn:eu.europa.ec.eudi:pid:1',
        'test-session-123',
        true,
        'authorization_code'
      );

      expect(config).to.have.property('grants');
      expect(config.grants).to.have.property('authorization_code');
      expect(config.grants.authorization_code).to.have.property('issuer_state');
      expect(config.grants.authorization_code).to.have.property('tx_code');
      expect(config.grants.authorization_code.tx_code).to.have.property('input_mode');
      expect(config.grants.authorization_code.tx_code).to.have.property('length');
      expect(config.grants.authorization_code.tx_code).to.have.property('description');
    });

    it('should use default grant type when not specified', () => {
      const config = createCredentialOfferConfig(
        'urn:eu.europa.ec.eudi:pid:1',
        'test-session-123'
      );

      expect(config).to.have.property('grants');
      expect(config.grants).to.have.property('urn:ietf:params:oauth:grant-type:pre-authorized_code');
      expect(config.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']).to.have.property('pre-authorized_code');
    });

    it('should include credential configuration IDs', () => {
      const config = createCredentialOfferConfig(
        'urn:eu.europa.ec.eudi:pid:1',
        'test-session-123',
        false,
        'authorization_code'
      );

      expect(config).to.have.property('credential_configuration_ids');
      expect(config.credential_configuration_ids).to.be.an('array');
      expect(config.credential_configuration_ids).to.include('urn:eu.europa.ec.eudi:pid:1');
    });

    it('should include credential issuer URL', () => {
      const config = createCredentialOfferConfig(
        'urn:eu.europa.ec.eudi:pid:1',
        'test-session-123',
        false,
        'authorization_code'
      );

      expect(config).to.have.property('credential_issuer');
      expect(config.credential_issuer).to.be.a('string');
      expect(config.credential_issuer).to.match(/^https?:\/\//);
    });

    it('should not add scope to pre-authorized grants', () => {
      const config = createCredentialOfferConfig(
        'urn:eu.europa.ec.eudi:pid:1',
        'test-session-123',
        false,
        'urn:ietf:params:oauth:grant-type:pre-authorized_code',
      );

      const grant = config.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code'];
      expect(grant).to.not.have.property('scope');
    });
  });

  describe('pre-auth session helpers (Phase 4)', () => {
    it('generates numeric tx_code values', () => {
      const code = generateNumericTxCode(4);
      expect(code).to.match(/^\d{4}$/);
    });

    it('records tx_code metadata when txCodeRequired is true', () => {
      const session = createPreAuthSessionData({ txCodeRequired: true });
      expect(createPreAuthSessionData({credentialType:'urn:eu.europa.ec.eudi:pid:1'}).cs01ClientAttestationRequired).to.equal(true);
      expect(session.txCodeRequired).to.equal(true);
      expect(session.expectedTxCode).to.match(/^\d{4}$/);
    });

    it('persists the explicit trust framework policy on issuance sessions', () => {
      const preAuth = createPreAuthSessionData({ trustFramework: true });
      const code = createCodeFlowSession('did:jwk', 'code', false, false, null, {
        trustPolicy: { mode: 'webuild', profile: 'webuild-wp4-pilot' },
      });
      expect(preAuth.trustPolicy).to.deep.equal({ mode: 'webuild', profile: 'webuild-wp4-pilot' });
      expect(code.trustPolicy).to.deep.equal({ mode: 'webuild', profile: 'webuild-wp4-pilot' });
    });

    it('stores revocation on the canonical session for pre-auth and code flows', () => {
      const enabled = createPreAuthSessionData({ additionalProps: { revocationEnabled: true } });
      const disabled = createCodeFlowSession('redirect_uri', 'code', false, false, null, {
        revocationEnabled: false,
      });
      expect(enabled.revocationEnabled).to.equal(true);
      expect(enabled.sessionContext.revocation).to.deep.equal({ enabled: true });
      expect(disabled.revocationEnabled).to.equal(false);
      expect(disabled.sessionContext.revocation).to.deep.equal({ enabled: false });
    });
  });

  describe('createCredentialOfferResponse', () => {
    it('returns qr, deepLink, and sessionId without txCode by default', async () => {
      const response = await createCredentialOfferResponse(
        'openid-credential-offer://?credential_offer_uri=https%3A%2F%2Fexample.test%2Foffer%2Fabc',
        'abc',
      );

      expect(response).to.include.keys('qr', 'deepLink', 'sessionId');
      expect(response).to.not.have.property('txCode');
      expect(response.sessionId).to.equal('abc');
      expect(response.qr).to.match(/^data:image\/PNG;base64,/);
    });

    it('includes txCode when provided for tx-code offer endpoints', async () => {
      const response = await createCredentialOfferResponse(
        'openid-credential-offer://?credential_offer_uri=https%3A%2F%2Fexample.test%2Foffer%2Fabc',
        'abc',
        '9876',
      );

      expect(response).to.include.keys('qr', 'deepLink', 'sessionId', 'txCode');
      expect(response.txCode).to.equal('9876');
    });

    it('omits txCode when the value is undefined', async () => {
      const response = await createCredentialOfferResponse(
        'openid-credential-offer://?credential_offer_uri=https%3A%2F%2Fexample.test%2Foffer%2Fabc',
        'abc',
        undefined,
      );

      expect(response).to.not.have.property('txCode');
    });
  });

  describe('DEFAULT_MDL_DCQL_QUERY', () => {
    it('uses the PID namespace for mso_mdoc claim paths', () => {
      const claimPaths = DEFAULT_MDL_DCQL_QUERY.credentials[0].claims.map(
        ({ path }) => path
      );

      claimPaths.forEach((path) => {
        expect(path[0]).to.equal('urn:eu.europa.ec.eudi:pid:1');
        expect(path[0]).to.not.equal('urn:eu.europa.ec.eudi:pid:1:mso_mdoc');
      });
    });

    it('requests PID Rulebook attributes present on issued mso_mdoc PIDs', () => {
      const claimNames = DEFAULT_MDL_DCQL_QUERY.credentials[0].claims.map(
        ({ path }) => path[1]
      );

      expect(claimNames).to.deep.equal([
        'family_name',
        'given_name',
        'nationality',
      ]);
      expect(claimNames).to.not.include('age_over_18');
    });
  });
}); 
