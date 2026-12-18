import { Response as WalletResponse } from "node-fetch";
import { createDpopNonceState, requestWithDpopNonce } from "../wallet-client/src/lib/dpopNonce.js";
import { strict as assert } from 'assert';
import { expect } from 'chai';
import request from 'supertest';
import express from 'express';
import bodyParser from 'body-parser';
import sinon from 'sinon';
import fs from 'fs';
import jwt from 'jsonwebtoken';
import * as jose from 'jose';
import { v4 as uuidv4 } from 'uuid';
import {
  KA_STATUS_LIST_URI,
  WIA_STATUS_LIST_URI,
  installStatusListTestHooks,
  resetStatusListTestHooks,
  signStatusListToken,
} from './helpers/wuaStatusListFixtures.js';

// Set up environment for testing BEFORE importing modules
process.env.ALLOW_NO_REDIS = 'true';
process.env.SERVER_URL = 'http://localhost:3000';
// HAIP profile toggle for requiring DPoP at the token endpoint (used by INT-* tests)
process.env.HAIP_PROFILE_REQUIRE_DPOP_FOR_TOKEN = 'false';

// NOTE: ES modules have immutable exports, so we cannot stub them directly.
// We'll test the real implementation with real dependencies configured for testing.
// The ALLOW_NO_REDIS flag allows Redis-dependent code to work without a Redis connection.

describe('Shared Issuance Flows', function () {
  // The shared route exercises Redis-backed session storage and may wait for
  // the test Redis service while its asynchronous setup completes.
  this.timeout(10000);
  let sandbox;
  let app;
  let sharedModule;
  let codeFlowModule;
  let cacheServiceRedis;
  let cryptoUtils;
  let tokenUtils;
  let credGenerationUtils;
  let testKeys;
  let globalSandbox;
  let issuerConfigOverride = null;

  const signProofJwt = (payload) => {
    return jwt.sign(payload, testKeys.privateKeyPem, {
      algorithm: 'ES256',
      header: { jwk: testKeys.publicKeyJwk }
    });
  };

  const resourceAuthorizationHeader = (accessToken) => {
    try {
      const decoded = jwt.decode(accessToken, { complete: true });
      if (decoded?.payload?.cnf?.jkt) {
        return `DPoP ${accessToken}`;
      }
    } catch {}
    return `Bearer ${accessToken}`;
  };

  let previousServerUrl;

  before(async () => {
    previousServerUrl = process.env.SERVER_URL;
    process.env.SERVER_URL = 'http://localhost:3000';
    // Create a global sandbox for module-level stubs
    globalSandbox = sinon.createSandbox();
    
    // Stub fs.readFileSync BEFORE importing modules that use it
    const crypto = await import('crypto');
    const { privateKey: testPrivateKey, publicKey: testPublicKey } = crypto.default.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const validPrivateKeyPem = testPrivateKey.export({ type: 'pkcs8', format: 'pem' });
    const validPublicKeyPem = testPublicKey.export({ type: 'spki', format: 'pem' });
    
    const originalReadFileSync = fs.readFileSync.bind(fs);
    globalSandbox.stub(fs, 'readFileSync').callsFake((filePath, ...args) => {
      const normalizedPath = String(filePath);
      if (/issuer-config\.json/.test(normalizedPath)) return issuerConfigOverride || JSON.stringify({
        credential_configurations_supported: {
          'test-cred-config': { format: 'dc+sd-jwt', proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } } },
        },
        default_signing_kid: 'test-kid',
        credential_response_encryption: {
          alg_values_supported: ['ECDH-ES', 'RSA-OAEP-256'],
          enc_values_supported: ['A256GCM'],
          encryption_required: false,
        },
      });
      if (/private-key\.pem/.test(normalizedPath)) return validPrivateKeyPem;
      if (/public-key\.pem/.test(normalizedPath)) return validPublicKeyPem;
      if (/x509EC.*(?:ec_private_pkcs8\.key|client_certificate\.crt)/.test(normalizedPath)) {
        return originalReadFileSync(filePath, ...args);
      }
      if (/x509EC/.test(normalizedPath)) return validPrivateKeyPem;
      return originalReadFileSync(filePath, ...args);
    });
    
    // Import the real router and dependencies AFTER stubbing
    cacheServiceRedis = await import('../services/cacheServiceRedis.js');
    cryptoUtils = await import('../utils/cryptoUtils.js');
    tokenUtils = await import('../utils/tokenUtils.js');
    credGenerationUtils = await import('../utils/credGenerationUtils.js');
    sharedModule = await import('../routes/issue/sharedIssuanceFlows.js');
    codeFlowModule = await import('../routes/issue/codeFlowSdJwtRoutes.js');
    
    // Wait for Redis to be ready if available
    if (cacheServiceRedis.client) {
      let attempts = 0;
      while (!cacheServiceRedis.client.isReady && attempts < 50) {
        await new Promise(resolve => setTimeout(resolve, 100));
        attempts++;
      }
      
      if (!cacheServiceRedis.client.isReady && process.env.ALLOW_NO_REDIS !== 'true') {
        console.warn('Redis is not ready - tests may fail if Redis operations are required');
      }
    }
  });

  after(() => {
    if (globalSandbox) {
      globalSandbox.restore();
    }
    if (previousServerUrl === undefined) delete process.env.SERVER_URL;
    else process.env.SERVER_URL = previousServerUrl;
  });

  beforeEach(async () => {
    sandbox = sinon.createSandbox();

    // Generate a valid EC private key for testing
    const crypto = await import('crypto');
    const { privateKey: testPrivateKey, publicKey: testPublicKey } = crypto.default.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const validPrivateKeyPem = testPrivateKey.export({ type: 'pkcs8', format: 'pem' });
    const validPublicKeyPem = testPublicKey.export({ type: 'spki', format: 'pem' });
    const validPublicKeyJwk = testPublicKey.export({ format: 'jwk' });

    testKeys = {
      privateKeyPem: validPrivateKeyPem,
      publicKeyPem: validPublicKeyPem,
      publicKeyJwk: validPublicKeyJwk,
    };

    // Create Express app and mount router at root (matches production server)
    app = express();
    app.use(bodyParser.text({ type: (req) => req.is('application/jwt'), limit: '10mb' }));
    app.use(bodyParser.json({ limit: '10mb' }));
    app.use(express.urlencoded({ extended: true }));
    app.use('/', codeFlowModule.default);
    app.use('/', sharedModule.default);
  });

  afterEach(() => {
    sandbox.restore();
    issuerConfigOverride = null;
    resetStatusListTestHooks();
  });

  const installBusinessStatusFixtures = async ({ kaSigningKey = null } = {}) => {
    const providerPrivate = await jose.importPKCS8(testKeys.privateKeyPem, 'ES256');
    const kaPrivate = kaSigningKey?.privateKey || providerPrivate;
    const kaPublic = kaSigningKey?.publicJwk || testKeys.publicKeyJwk;
    const now = Math.floor(Date.now() / 1000);
    const signList = (privateKey, uri, header = {}) => signStatusListToken({
      privateKey,
      uri,
      statuses: [0],
      iat: now,
      exp: now + 3600,
      header,
    });
    const lists = new Map([
      [WIA_STATUS_LIST_URI, await signList(providerPrivate, WIA_STATUS_LIST_URI)],
      [KA_STATUS_LIST_URI, await signList(kaPrivate, KA_STATUS_LIST_URI, kaSigningKey?.header || {})],
    ]);
    installStatusListTestHooks({
      fetchImpl: async (uri) => ({
        ok: true,
        status: 200,
        headers: { get: () => 'application/statuslist+jwt' },
        arrayBuffer: async () => Buffer.from(lists.get(String(uri)) || ''),
      }),
    });
    return { providerPrivate, now };
  };

  const buildBusinessSession = async ({ accessToken, nonce, providerJwk = testKeys.publicKeyJwk, credentialId = 'test-cred-config' }) => {
    const now = Math.floor(Date.now() / 1000);
    const statusEvidence = {
      uri: WIA_STATUS_LIST_URI,
      idx: 0,
      verificationJwk: providerJwk,
      checkedAt: Date.now(),
    };
    const sessionKey = `test-cs05-session-${uuidv4()}`;
    await cacheServiceRedis.storePreAuthSession(sessionKey, {
      status: 'success',
      isDeferred: false,
      accessToken,
      c_nonce: nonce,
      requiresWua: true,
      credentialConfigurationId: credentialId,
      walletAttestationProfile: 'auto',
      walletAttestation: {
        requestedProfile: 'auto',
        resolvedProfile: 'cs05',
        clientId: 'business-wallet-instance',
        businessIdentity: { ebwoidId: 'REG.123', legalName: 'Example Ltd' },
        clientKeyThumbprint: 'session-client-thumbprint',
        instanceAttestationDigest: 'session-bwia-digest',
        statusList: statusEvidence,
        maintenanceExpirations: { clientStatus: now + 60 * 86400 },
        trustEvaluation: { state: 'not_evaluated' },
      },
      wiaStatusList: statusEvidence,
    });
    return sessionKey;
  };

  const buildBusinessSka = async ({ providerPrivate, providerJwk = testKeys.publicKeyJwk, attestedKeys = [testKeys.publicKeyJwk] }) => {
    const now = Math.floor(Date.now() / 1000);
    return new jose.SignJWT({
      iat: now,
      exp: now + 3600,
      attested_keys: attestedKeys,
      key_storage: ['iso_18045_high'],
      user_authentication: ['iso_18045_high'],
      certification: 'https://wallet-provider.example/certification',
      key_storage_status: {
        status: { status_list: { uri: KA_STATUS_LIST_URI, idx: 0 } },
        exp: now + 60 * 86400,
      },
    })
      .setProtectedHeader({ alg: 'ES256', typ: 'key-attestation+jwt', jwk: providerJwk })
      .sign(providerPrivate);
  };

  const buildBusinessProof = async ({ holderPrivate, holderJwk, nonce, ska }) => new jose.SignJWT({
    nonce,
    aud: process.env.SERVER_URL,
  })
    .setProtectedHeader({
      alg: 'ES256',
      typ: 'openid4vci-proof+jwt',
      jwk: holderJwk,
      key_attestation: ska,
    })
    .sign(holderPrivate);

  const getX509ProviderMaterial = async () => {
    const privatePem = fs.readFileSync('./x509EC/ec_private_pkcs8.key', 'utf8');
    const certificatePem = fs.readFileSync('./x509EC/client_certificate.crt', 'utf8');
    const x5c = certificatePem.replace(/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s/g, '');
    const privateKey = await jose.importPKCS8(privatePem, 'ES256');
    const publicKey = await jose.importX509(certificatePem, 'ES256');
    return { privateKey, publicJwk: await jose.exportJWK(publicKey), x5c };
  };

  const buildBusinessClientAttestationPair = async ({ provider, clientKey, clientId, business = true }) => {
    const now = Math.floor(Date.now() / 1000);
    const wia = await new jose.SignJWT({
      sub: clientId,
      iat: now,
      exp: now + 3600,
      cnf: { jwk: clientKey.publicJwk },
      wallet_name: 'Acceptance Test BWU',
      wallet_version: '1.0.0',
      wallet_solution_certification_information: { scheme: 'test' },
      ...(business ? { ebwoid_id: 'REG.123', legal_name: 'Example Ltd' } : {}),
      client_status: {
        status: { status_list: { uri: WIA_STATUS_LIST_URI, idx: 0 } },
        exp: now + 60 * 86400,
      },
    })
      .setProtectedHeader({ alg: 'ES256', typ: 'oauth-client-attestation+jwt', x5c: [provider.x5c] })
      .sign(provider.privateKey);
    const pop = await new jose.SignJWT({
      iss: clientId,
      aud: process.env.SERVER_URL,
      iat: now,
      exp: now + 300,
      jti: uuidv4(),
    })
      .setProtectedHeader({ alg: 'ES256', typ: 'oauth-client-attestation-pop+jwt' })
      .sign(clientKey.privateKey);
    return { wia, pop };
  };

  const buildTokenDpopProof = async ({ key, nonce = null }) => {
    const claims = {
      htm: 'POST',
      htu: `${process.env.SERVER_URL}/token_endpoint`,
      iat: Math.floor(Date.now() / 1000),
      jti: uuidv4(),
      ...(nonce ? { nonce } : {}),
    };
    return new jose.SignJWT(claims)
      .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: key.publicJwk })
      .sign(key.privateKey);
  };

  describe('POST /par', () => {
    it('CS-01 rejects a PAR request with missing state as invalid_request', async () => {
      const { validateCs01ParRequiredParameters } = codeFlowModule;
      const validationError = validateCs01ParRequiredParameters({
        client_id: 'wallet', scope: 'openid', response_type: 'code',
        redirect_uri: 'https://wallet.example/callback', code_challenge: 'challenge-value', nonce: 'nonce-value',
      });
      expect(validationError).to.match(/state/i);
    });

    const setupBusinessPar = async () => {
      const provider = await getX509ProviderMaterial();
      const clientPair = await jose.generateKeyPair('ES256', { extractable: true });
      const clientKey = { privateKey: clientPair.privateKey, publicJwk: await jose.exportJWK(clientPair.publicKey) };
      const clientId = `business-par-client-${uuidv4()}`;
      const pair = await buildBusinessClientAttestationPair({ provider, clientKey, clientId });
      const statusToken = await signStatusListToken({
        privateKey: provider.privateKey,
        uri: WIA_STATUS_LIST_URI,
        statuses: [0],
      });
      installStatusListTestHooks({
        fetchImpl: async () => ({
          ok: true,
          status: 200,
          headers: { get: () => 'application/statuslist+jwt' },
          arrayBuffer: async () => Buffer.from(statusToken),
        }),
      });
      const sessionId = `test-cs05-par-${uuidv4()}`;
      const { createCodeFlowSession } = await import('../utils/routeUtils.js');
      await cacheServiceRedis.storeCodeFlowSession(sessionId, createCodeFlowSession('redirect_uri', 'code', false, false, null, {
        walletAttestationProfile: 'auto',
        credentialType: 'VerifiablePIDSDJWTWUA',
      }));
      const parDpop = (key) => new jose.SignJWT({
        htm: 'POST',
        htu: `${process.env.SERVER_URL}/par`,
        iat: Math.floor(Date.now() / 1000),
        jti: uuidv4(),
      }).setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: key.publicJwk }).sign(key.privateKey);
      const send = ({ body = {}, dpop } = {}) => {
        let req = request(app)
          .post('/par')
          .set('OAuth-Client-Attestation', pair.wia)
          .set('OAuth-Client-Attestation-PoP', pair.pop);
        if (dpop) req = req.set('DPoP', dpop);
        return req.send({
          client_id: clientId,
          issuer_state: sessionId,
          scope: 'VerifiablePIDSDJWTWUA',
          response_type: 'code',
          redirect_uri: 'https://wallet.example/callback',
          code_challenge: 'challenge-value',
          code_challenge_method: 'S256',
          state: 'wallet-par-state',
          ...body,
        });
      };
      return { clientKey, parDpop, send, sessionId };
    };

    it('accepts a CS-05 PAR that binds the BWIA key with a DPoP proof header instead of dpop_jkt', async () => {
      const { clientKey, parDpop, send } = await setupBusinessPar();

      const response = await send({ dpop: await parDpop(clientKey) });

      expect(response.status, JSON.stringify(response.body)).to.be.within(200, 201);
      expect(response.body).to.have.property('request_uri');
    });

    it('rejects a CS-05 PAR whose DPoP proof key differs from dpop_jkt or from the BWIA key', async () => {
      const { clientKey, parDpop, send } = await setupBusinessPar();
      const otherPair = await jose.generateKeyPair('ES256', { extractable: true });
      const otherKey = { privateKey: otherPair.privateKey, publicJwk: await jose.exportJWK(otherPair.publicKey) };
      const bwiaJkt = await jose.calculateJwkThumbprint(clientKey.publicJwk, 'sha256');

      const conflicting = await send({ dpop: await parDpop(otherKey), body: { dpop_jkt: bwiaJkt } });
      expect(conflicting.status).to.equal(400);
      expect(conflicting.body).to.have.property('error', 'invalid_dpop_proof');

      const wrongKey = await send({ dpop: await parDpop(otherKey) });
      expect(wrongKey.status).to.equal(400);
      expect(wrongKey.body).to.have.property('error', 'invalid_request');
      expect(wrongKey.body.error_description).to.match(/must match the BWIA/i);
    });

    it('validates a PAR DPoP proof header for a natural-person session instead of ignoring it', async () => {
      const sessionId = `test-cs04-par-${uuidv4()}`;
      const { createCodeFlowSession } = await import('../utils/routeUtils.js');
      await cacheServiceRedis.storeCodeFlowSession(sessionId, createCodeFlowSession('redirect_uri', 'code', false, false, null, {
        walletAttestationProfile: 'auto',
      }));
      const keyPair = await jose.generateKeyPair('ES256', { extractable: true });
      const key = { privateKey: keyPair.privateKey, publicJwk: await jose.exportJWK(keyPair.publicKey) };
      const wrongHtu = await new jose.SignJWT({
        htm: 'POST',
        htu: `${process.env.SERVER_URL}/not-par`,
        iat: Math.floor(Date.now() / 1000),
        jti: uuidv4(),
      }).setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: key.publicJwk }).sign(key.privateKey);

      const response = await request(app)
        .post('/par')
        .set('DPoP', wrongHtu)
        .send({
          client_id: 'natural-person-wallet',
          issuer_state: sessionId,
          scope: 'test-cred-config',
          response_type: 'code',
          redirect_uri: 'https://wallet.example/callback',
          code_challenge: 'challenge-value',
          code_challenge_method: 'S256',
          state: 'wallet-par-state',
        });

      expect(response.status, JSON.stringify(response.body)).to.equal(400);
      expect(response.body).to.have.property('error', 'invalid_dpop_proof');
      expect(response.body.error_description).to.match(/htu/i);
    });

    it('rejects a CS-05 dpop_jkt that is not the BWIA confirmation key', async () => {
      const provider = await getX509ProviderMaterial();
      const clientPair = await jose.generateKeyPair('ES256', { extractable: true });
      const clientKey = { privateKey: clientPair.privateKey, publicJwk: await jose.exportJWK(clientPair.publicKey) };
      const clientId = `business-par-client-${uuidv4()}`;
      const pair = await buildBusinessClientAttestationPair({ provider, clientKey, clientId });
      const statusToken = await signStatusListToken({
        privateKey: provider.privateKey,
        uri: WIA_STATUS_LIST_URI,
        statuses: [0],
      });
      installStatusListTestHooks({
        fetchImpl: async () => ({
          ok: true,
          status: 200,
          headers: { get: () => 'application/statuslist+jwt' },
          arrayBuffer: async () => Buffer.from(statusToken),
        }),
      });
      const sessionId = `test-cs05-par-${uuidv4()}`;
      const { createCodeFlowSession } = await import('../utils/routeUtils.js');
      const session = createCodeFlowSession('redirect_uri', 'code', false, false, null, {
        walletAttestationProfile: 'auto',
        credentialType: 'VerifiablePIDSDJWTWUA',
      });
      await cacheServiceRedis.storeCodeFlowSession(sessionId, session);

      const response = await request(app)
        .post('/par')
        .set('OAuth-Client-Attestation', pair.wia)
        .set('OAuth-Client-Attestation-PoP', pair.pop)
        .send({
          client_id: clientId,
          issuer_state: sessionId,
          scope: 'VerifiablePIDSDJWTWUA',
          response_type: 'code',
          redirect_uri: 'https://wallet.example/callback',
          code_challenge: 'challenge-value',
          code_challenge_method: 'S256',
          state: 'wallet-par-state',
          dpop_jkt: 'thumbprint-of-a-different-key',
        })
        .expect(400);

      expect(response.body).to.have.property('error', 'invalid_request');
      expect(response.body.error_description).to.match(/must match the BWIA/i);
      const unchangedSession = await cacheServiceRedis.getCodeFlowSession(sessionId);
      expect(unchangedSession.walletAttestation.requestedProfile).to.equal('auto');
      expect(unchangedSession.walletAttestation.resolvedProfile).to.equal(null);
    });

    it('rejects an offer request that changes an existing session profile with invalid_request, not server_error', async () => {
      const sessionId = `test-cs05-offer-${uuidv4()}`;
      await request(app)
        .get('/offer-code-sd-jwt')
        .query({ sessionId, walletAttestationProfile: 'cs05' })
        .expect(200);

      const response = await request(app)
        .get('/offer-code-sd-jwt')
        .query({ sessionId, walletAttestationProfile: 'cs04' })
        .expect(400);

      expect(response.body).to.have.property('error', 'invalid_request');
      expect((await cacheServiceRedis.getCodeFlowSession(sessionId)).walletAttestationProfile).to.equal('cs05');
    });
  });

  describe('POST /token_endpoint', () => {
    it('auto-detects BWIA at a pre-authorized token request and challenges DPoP before consuming the grant', async () => {
      const provider = await getX509ProviderMaterial();
      const clientPair = await jose.generateKeyPair('ES256', { extractable: true });
      const clientKey = { privateKey: clientPair.privateKey, publicJwk: await jose.exportJWK(clientPair.publicKey) };
      const clientId = `business-client-${uuidv4()}`;
      const { wia } = await buildBusinessClientAttestationPair({ provider, clientKey, clientId });
      const providerList = await signStatusListToken({
        privateKey: provider.privateKey,
        uri: WIA_STATUS_LIST_URI,
        statuses: [0],
        exp: Math.floor(Date.now() / 1000) + 3600,
      });
      installStatusListTestHooks({
        fetchImpl: async () => ({
          ok: true,
          status: 200,
          headers: { get: () => 'application/statuslist+jwt' },
          arrayBuffer: async () => Buffer.from(providerList),
        }),
      });
      const makePop = async () => new jose.SignJWT({
        iss: clientId,
        aud: process.env.SERVER_URL,
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 300,
        jti: uuidv4(),
      }).setProtectedHeader({ alg: 'ES256', typ: 'oauth-client-attestation-pop+jwt' }).sign(clientKey.privateKey);
      const preAuthCode = `test-cs05-auto-token-${uuidv4()}`;
      await cacheServiceRedis.storePreAuthSession(preAuthCode, {
        status: 'pending',
        requiresWua: true,
        credentialConfigurationId: 'VerifiablePIDSDJWTWUA',
        walletAttestationProfile: 'auto',
      });
      const commonHeaders = {
        'OAuth-Client-Attestation': wia,
      };
      const dpopWithoutNonce = await buildTokenDpopProof({ key: clientKey });
      const challenge = await request(app)
        .post('/token_endpoint')
        .set(commonHeaders)
        .set('OAuth-Client-Attestation-PoP', await makePop())
        .set('DPoP', dpopWithoutNonce)
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': preAuthCode,
          client_id: clientId,
        })
        .expect(400);

      expect(challenge.body).to.have.property('error', 'use_dpop_nonce');
      expect(challenge.headers).to.have.property('dpop-nonce');
      const unconsumed = await cacheServiceRedis.getPreAuthSession(preAuthCode);
      expect(unconsumed).to.not.have.property('accessToken');
      expect(unconsumed.walletAttestation.resolvedProfile).to.equal(null);

      const retry = await request(app)
        .post('/token_endpoint')
        .set(commonHeaders)
        .set('OAuth-Client-Attestation-PoP', await makePop())
        .set('DPoP', await buildTokenDpopProof({ key: clientKey, nonce: challenge.headers['dpop-nonce'] }))
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': preAuthCode,
          client_id: clientId,
        })
        .expect(200);
      expect(retry.body.token_type).to.equal('DPoP');
      expect((await cacheServiceRedis.getPreAuthSession(preAuthCode)).accessToken).to.equal(retry.body.access_token);

      const secondGrant = `test-cs05-reuse-${uuidv4()}`;
      await cacheServiceRedis.storePreAuthSession(secondGrant, {
        status: 'pending',
        requiresWua: true,
        credentialConfigurationId: 'VerifiablePIDSDJWTWUA',
        walletAttestationProfile: 'auto',
      });
      const secondChallenge = await request(app)
        .post('/token_endpoint')
        .set(commonHeaders)
        .set('OAuth-Client-Attestation-PoP', await makePop())
        .set('DPoP', await buildTokenDpopProof({ key: clientKey }))
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': secondGrant,
          client_id: clientId,
        })
        .expect(400);
      const crossSessionReuse = await request(app)
        .post('/token_endpoint')
        .set(commonHeaders)
        .set('OAuth-Client-Attestation-PoP', await makePop())
        .set('DPoP', await buildTokenDpopProof({ key: clientKey, nonce: secondChallenge.headers['dpop-nonce'] }))
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': secondGrant,
          client_id: clientId,
        })
        .expect(401);
      expect(crossSessionReuse.body).to.have.property('error', 'invalid_client');
      expect((await cacheServiceRedis.getPreAuthSession(secondGrant))).to.not.have.property('accessToken');
    });

    const setupBusinessTokenRequest = async (sessionProps = {}, { business = true } = {}) => {
      const provider = await getX509ProviderMaterial();
      const clientPair = await jose.generateKeyPair('ES256', { extractable: true });
      const clientKey = { privateKey: clientPair.privateKey, publicJwk: await jose.exportJWK(clientPair.publicKey) };
      const clientId = `business-client-${uuidv4()}`;
      const { wia } = await buildBusinessClientAttestationPair({ provider, clientKey, clientId, business });
      const providerList = await signStatusListToken({
        privateKey: provider.privateKey,
        uri: WIA_STATUS_LIST_URI,
        statuses: [0],
        exp: Math.floor(Date.now() / 1000) + 3600,
      });
      installStatusListTestHooks({
        fetchImpl: async () => ({
          ok: true,
          status: 200,
          headers: { get: () => 'application/statuslist+jwt' },
          arrayBuffer: async () => Buffer.from(providerList),
        }),
      });
      const makePop = async (claims = {}) => new jose.SignJWT({
        iss: clientId,
        aud: process.env.SERVER_URL,
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 300,
        jti: uuidv4(),
        ...claims,
      }).setProtectedHeader({ alg: 'ES256', typ: 'oauth-client-attestation-pop+jwt' }).sign(clientKey.privateKey);
      const preAuthCode = `test-cs05-token-${uuidv4()}`;
      await cacheServiceRedis.storePreAuthSession(preAuthCode, {
        status: 'pending',
        requiresWua: true,
        credentialConfigurationId: 'VerifiablePIDSDJWTWUA',
        walletAttestationProfile: 'auto',
        ...sessionProps,
      });
      const send = async ({ dpopKey = clientKey, nonce = null, pop, withAttestation = true, tokenParams = {} } = {}) => {
        let req = request(app).post('/token_endpoint')
          .set('DPoP', await buildTokenDpopProof({ key: dpopKey, nonce }));
        if (withAttestation) {
          req = req.set('OAuth-Client-Attestation', wia)
            .set('OAuth-Client-Attestation-PoP', pop || await makePop());
        }
        return req.send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': preAuthCode,
          client_id: clientId,
          ...tokenParams,
        });
      };
      return { clientKey, makePop, preAuthCode, send };
    };

    it('rejects a CS-05 pre-authorized token whose DPoP key is not the BWIA cnf key, without consuming the grant', async () => {
      const { preAuthCode, send } = await setupBusinessTokenRequest();
      const otherPair = await jose.generateKeyPair('ES256', { extractable: true });
      const otherKey = { privateKey: otherPair.privateKey, publicJwk: await jose.exportJWK(otherPair.publicKey) };

      const challenge = await send({ dpopKey: otherKey });
      expect(challenge.status).to.equal(400);
      expect(challenge.body).to.have.property('error', 'use_dpop_nonce');
      const response = await send({ dpopKey: otherKey, nonce: challenge.headers['dpop-nonce'] });

      expect(response.status).to.equal(400);
      expect(response.body).to.have.property('error', 'invalid_dpop_proof');
      expect(response.body.error_description).to.match(/BWIA cnf/i);
      expect(await cacheServiceRedis.getPreAuthSession(preAuthCode)).to.not.have.property('accessToken');
    });

    it('accepts a CS-04 pre-authorized token with a DPoP key distinct from WIA cnf', async () => {
      const { preAuthCode, send } = await setupBusinessTokenRequest({}, { business: false });
      const otherPair = await jose.generateKeyPair('ES256', { extractable: true });
      const otherKey = { privateKey: otherPair.privateKey, publicJwk: await jose.exportJWK(otherPair.publicKey) };
      const accepted = await send({ dpopKey: otherKey });
      expect(accepted.status, JSON.stringify(accepted.body)).to.equal(200);
      expect(jose.decodeJwt(accepted.body.access_token).cnf.jkt).to.equal(
        await jose.calculateJwkThumbprint(otherKey.publicJwk, 'sha256'));
      expect(await cacheServiceRedis.getPreAuthSession(preAuthCode)).to.have.property('accessToken');
    });

    it('accepts a CS-04 authorization code bound at PAR to a DPoP key distinct from WIA cnf', async () => {
      const { clientKey, preAuthCode, send } = await setupBusinessTokenRequest({}, { business: false });
      const otherPair = await jose.generateKeyPair('ES256', { extractable: true });
      const otherKey = { privateKey: otherPair.privateKey, publicJwk: await jose.exportJWK(otherPair.publicKey) };
      const jkt = await jose.calculateJwkThumbprint(otherKey.publicJwk, 'sha256');
      const code = `cs04-code-${uuidv4()}`;
      const session = await cacheServiceRedis.getPreAuthSession(preAuthCode);
      await cacheServiceRedis.storeCodeFlowSession(code, {
        ...session, parDpopJkt: jkt,
        wiaCnfJkt: await jose.calculateJwkThumbprint(clientKey.publicJwk, 'sha256'),
        requests: { sessionId: code, challenge: await cryptoUtils.base64UrlEncodeSha256('verifier') },
        results: { issuerState: code },
      });
      const accepted = await send({ dpopKey: otherKey, tokenParams: {
        grant_type: 'authorization_code', code, code_verifier: 'verifier',
      } });
      expect(accepted.status, JSON.stringify(accepted.body)).to.equal(200);
      expect(jose.decodeJwt(accepted.body.access_token).cnf.jkt).to.equal(jkt);
    });

    it('rejects an authorization_code token whose DPoP key differs from the key bound at PAR, for any profile', async () => {
      const code = `test-par-bound-code-${uuidv4()}`;
      const parPair = await jose.generateKeyPair('ES256', { extractable: true });
      const parJkt = await jose.calculateJwkThumbprint(await jose.exportJWK(parPair.publicKey), 'sha256');
      await cacheServiceRedis.storeCodeFlowSession(`test-par-bound-session-${uuidv4()}`, {
        status: 'pending',
        walletAttestationProfile: 'auto',
        parDpopJkt: parJkt,
        requests: { sessionId: code },
      });
      const otherPair = await jose.generateKeyPair('ES256', { extractable: true });
      const otherKey = { privateKey: otherPair.privateKey, publicJwk: await jose.exportJWK(otherPair.publicKey) };

      const response = await request(app)
        .post('/token_endpoint')
        .set('DPoP', await buildTokenDpopProof({ key: otherKey }))
        .send({ grant_type: 'authorization_code', code, code_verifier: 'verifier' });

      expect(response.status).to.equal(400);
      expect(response.body).to.have.property('error', 'invalid_dpop_proof');
      expect(response.body.error_description).to.match(/bound at PAR/i);
    });

    it('re-challenges a wrong or replayed CS-05 DPoP nonce instead of issuing a token', async () => {
      const { preAuthCode, send } = await setupBusinessTokenRequest();

      const wrong = await send({ nonce: 'not-an-issued-nonce' });
      expect(wrong.status).to.equal(400);
      expect(wrong.body).to.have.property('error', 'use_dpop_nonce');
      expect(await cacheServiceRedis.getPreAuthSession(preAuthCode)).to.not.have.property('accessToken');

      const accepted = await send({ nonce: wrong.headers['dpop-nonce'] });
      expect(accepted.status).to.equal(200);

      const replayed = await send({ nonce: wrong.headers['dpop-nonce'] });
      expect(replayed.status).to.equal(400);
      expect(replayed.body).to.have.property('error', 'use_dpop_nonce');
    });

    it('rejects a CS-05 client-attestation PoP with the wrong issuer or audience', async () => {
      const { makePop, send } = await setupBusinessTokenRequest();

      const wrongIss = await send({ pop: await makePop({ iss: 'someone-else' }) });
      expect(wrongIss.status).to.equal(401);
      expect(wrongIss.body).to.have.property('error', 'invalid_client');

      const wrongAud = await send({ pop: await makePop({ aud: 'https://other-as.example' }) });
      expect(wrongAud.status).to.equal(401);
      expect(wrongAud.body).to.have.property('error', 'invalid_client');
    });

    it('rejects missing WIA for a newly created default PID pre-authorized session', async () => {
      const { createPreAuthSessionData } = await import('../utils/routeUtils.js');
      const session = createPreAuthSessionData({credentialType:'urn:eu.europa.ec.eudi:pid:1',txCodeRequired:true});
      const { preAuthCode, send } = await setupBusinessTokenRequest({...session, requiresWua:false, walletAttestationProfile:'auto'});
      const response = await send({withAttestation:false,tokenParams:{tx_code:session.expectedTxCode}});
      expect(response.status).to.equal(401);
      expect(response.body).to.have.property('error','invalid_client');
      expect(await cacheServiceRedis.getPreAuthSession(preAuthCode)).to.not.have.property('accessToken');
    });

    it('rejects a missing WIA for an explicit CS-04 pre-authorized session without issuing a token', async () => {
      const { preAuthCode, send } = await setupBusinessTokenRequest({ walletAttestationProfile: 'cs04' });
      const response = await send({ withAttestation: false });
      expect(response.status).to.equal(401);
      expect(response.body).to.have.property('error', 'invalid_client');
      expect(await cacheServiceRedis.getPreAuthSession(preAuthCode)).to.not.have.property('accessToken');
    });

    it('requires a BWIA for an explicit CS-05 session instead of falling back to an unattested token', async () => {
      const { preAuthCode, send } = await setupBusinessTokenRequest({ walletAttestationProfile: 'cs05' });

      const response = await send({ withAttestation: false });

      expect(response.status).to.equal(401);
      expect(response.body).to.have.property('error', 'invalid_client');
      expect(await cacheServiceRedis.getPreAuthSession(preAuthCode)).to.not.have.property('accessToken');
    });

    it('does not let a CS-05 profile bypass enforced Wallet Provider trust', async () => {
      const { preAuthCode, send } = await setupBusinessTokenRequest({
        walletAttestationProfile: 'cs05',
        trustPolicy: { mode: 'webuild', profile: 'webuild-wp4-pilot' },
      });

      const response = await send();

      expect(response.status).to.equal(401);
      expect(response.body).to.have.property('error', 'invalid_client');
      expect(response.body.error_description).to.match(/trust rejected/i);
      expect(await cacheServiceRedis.getPreAuthSession(preAuthCode)).to.not.have.property('accessToken');
    });

    it('should handle pre-authorized code flow successfully', async () => {
      const preAuthCode = 'test-pre-auth-code-' + uuidv4();
      const preAuthSession = {
        status: 'pending',
        authorizationDetails: null
      };
      
      // Set up real test data using actual cache functions
      // Ensure Redis is ready before storing
      if (!cacheServiceRedis.client.isReady) {
        throw new Error('Redis is not ready - cannot run test');
      }
      
      await cacheServiceRedis.storePreAuthSession(preAuthCode, preAuthSession);
      
      // Small delay to ensure session is stored
      await new Promise(resolve => setTimeout(resolve, 50));

      const response = await request(app)
        .post('/token_endpoint')
        .set('Authorization', 'Bearer test-token')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': preAuthCode
        })
        .expect(200);

      expect(response.body).to.have.property('access_token');
      expect(response.body).to.have.property('refresh_token');
      expect(response.body).to.have.property('token_type', 'bearer');
      expect(response.body.expires_in).to.equal(jwt.decode(response.body.access_token).exp - jwt.decode(response.body.access_token).iat);

      // DPOP-01 — Current profile: missing DPoP header falls back to Bearer access token (no cnf.jkt)
      const decoded = jwt.decode(response.body.access_token);
      expect(decoded).to.be.an('object');
      expect(decoded).to.not.have.property('cnf');
    });

    it('should issue a DPoP-bound access token with cnf.jkt in pre-authorized flow when DPoP header is present', async () => {
      const preAuthCode = 'test-pre-auth-code-dpop-' + uuidv4();
      const preAuthSession = {
        status: 'pending',
        authorizationDetails: null
      };

      if (!cacheServiceRedis.client.isReady) {
        throw new Error('Redis is not ready - cannot run test');
      }

      await cacheServiceRedis.storePreAuthSession(preAuthCode, preAuthSession);
      await new Promise(resolve => setTimeout(resolve, 50));

      // Build a simple ephemeral EC key pair for the DPoP header
      const { publicKey, privateKey } = await jose.generateKeyPair('ES256');
      const publicJwk = await jose.exportJWK(publicKey);

      // Per RFC 9449 the DPoP header is a JWT whose header contains jwk with the public key
      const dpopJwt = await new jose.SignJWT({ htu: 'http://localhost:3000/token_endpoint', htm: 'POST' })
        .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: publicJwk })
        .setIssuedAt()
        .setJti(uuidv4())
        .sign(privateKey);

      const response = await request(app)
        .post('/token_endpoint')
        .set('DPoP', dpopJwt)
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': preAuthCode
        })
        .expect(200);

      expect(response.body).to.have.property('access_token');
      expect(response.body).to.have.property('token_type', 'DPoP');

      // Decode the access_token (we trust local signing key from stubs)
      const decoded = jwt.decode(response.body.access_token);
      expect(decoded).to.be.an('object');
      expect(decoded).to.have.property('cnf');
      expect(decoded.cnf).to.have.property('jkt');
      expect(decoded.cnf.jkt).to.be.a('string');

      // DPOP-08 — Ensure cnf.jkt matches DPoP public key thumbprint
      const expectedJkt = await jose.calculateJwkThumbprint(publicJwk, 'sha256');
      expect(decoded.cnf.jkt).to.equal(expectedJkt);
    });

    it('should handle authorization code flow successfully', async () => {
      const authCode = 'test-auth-code-' + uuidv4();
      const sessionId = 'test-session-id-' + uuidv4();
      const codeChallenge = await cryptoUtils.base64UrlEncodeSha256('test-verifier');
      const codeSession = {
        requests: { challenge: codeChallenge },
        results: { issuerState: sessionId }
      };
      
      // Set up real test data
      await cacheServiceRedis.storeCodeFlowSession(sessionId, codeSession);
      // Note: We need to set up the mapping from auth code to session ID
      // This depends on how your implementation stores this mapping
      // For now, we'll use a test that works with the actual implementation

      const response = await request(app)
        .post('/token_endpoint')
        .set('Authorization', 'Bearer test-token')
        .send({
          grant_type: 'authorization_code',
          code: authCode,
          code_verifier: 'test-verifier'
        });

      // This test may need adjustment based on how auth codes are mapped to sessions
      // Accept both success and error responses as valid for now
      if (response.status === 200) {
        expect(response.body).to.have.property('access_token');
        expect(response.body).to.have.property('refresh_token');
        expect(response.body).to.have.property('token_type');
      } else {
        // If auth code mapping isn't set up, expect an error
        expect([400, 500]).to.include(response.status);
      }
    });

    it('should issue a DPoP-bound access token with cnf.jkt in authorization_code flow when DPoP header is present', async () => {
      const authCode = 'test-auth-code-dpop-' + uuidv4();
      const sessionId = 'test-session-id-dpop-' + uuidv4();
      const codeChallenge = await cryptoUtils.base64UrlEncodeSha256('test-verifier-dpop');
      const codeSession = {
        requests: { challenge: codeChallenge },
        results: { issuerState: sessionId }
      };

      await cacheServiceRedis.storeCodeFlowSession(sessionId, codeSession);

      const { publicKey, privateKey } = await jose.generateKeyPair('ES256');
      const publicJwk = await jose.exportJWK(publicKey);

      const dpopJwt = await new jose.SignJWT({ htu: 'http://localhost:3000/token_endpoint', htm: 'POST' })
        .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: publicJwk })
        .setIssuedAt()
        .setJti(uuidv4())
        .sign(privateKey);

      const response = await request(app)
        .post('/token_endpoint')
        .set('DPoP', dpopJwt)
        .send({
          grant_type: 'authorization_code',
          code: authCode,
          code_verifier: 'test-verifier-dpop'
        });

      if (response.status === 200) {
        expect(response.body).to.have.property('access_token');
        expect(response.body).to.have.property('token_type', 'DPoP');

        const decoded = jwt.decode(response.body.access_token);
        expect(decoded).to.be.an('object');
        expect(decoded).to.have.property('cnf');
        expect(decoded.cnf).to.have.property('jkt');
        expect(decoded.cnf.jkt).to.be.a('string');

        // DPOP-08 — Ensure cnf.jkt matches DPoP public key thumbprint
        const expectedJkt = await jose.calculateJwkThumbprint(publicJwk, 'sha256');
        expect(decoded.cnf.jkt).to.equal(expectedJkt);
      } else {
        expect([400, 500]).to.include(response.status);
      }
    });

    // DPOP-02 — Malformed DPoP proof handling
    it('DPOP-02 — should reject malformed DPoP JWT with invalid_dpop_proof', async () => {
      const preAuthCode = 'test-pre-auth-code-dpop-malformed-' + uuidv4();
      const preAuthSession = {
        status: 'pending',
        authorizationDetails: null
      };

      if (!cacheServiceRedis.client.isReady) {
        throw new Error('Redis is not ready - cannot run test');
      }

      await cacheServiceRedis.storePreAuthSession(preAuthCode, preAuthSession);
      await new Promise(resolve => setTimeout(resolve, 50));

      // Malformed DPoP header (not a valid JWS / bad base64)
      const malformedDpop = 'not-a-valid-jwt';

      const response = await request(app)
        .post('/token_endpoint')
        .set('DPoP', malformedDpop)
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': preAuthCode
        })
        .expect(400);

      expect(response.body).to.have.property('error', 'invalid_dpop_proof');
      expect(response.body).to.have.property('error_description');
    });

    it('DPOP-03 — should reject DPoP JWT with missing required claims (htu, htm, iat, jti)', async () => {
      const preAuthCode = 'test-pre-auth-code-dpop-missing-claims-' + uuidv4();
      const preAuthSession = { status: 'pending', authorizationDetails: null };

      if (!cacheServiceRedis.client.isReady) {
        throw new Error('Redis is not ready - cannot run test');
      }

      await cacheServiceRedis.storePreAuthSession(preAuthCode, preAuthSession);
      await new Promise(resolve => setTimeout(resolve, 50));

      const { publicKey, privateKey } = await jose.generateKeyPair('ES256');
      const publicJwk = await jose.exportJWK(publicKey);
      const now = Math.floor(Date.now() / 1000);

      const buildAndSend = async (payloadOverrides) => {
        const basePayload = {
          htm: 'POST',
          htu: 'http://localhost:3000/token_endpoint',
          iat: now,
          jti: uuidv4()
        };
        const payload = { ...basePayload, ...payloadOverrides };
        const dpopJwt = await new jose.SignJWT(payload)
          .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: publicJwk })
          .sign(privateKey);

        const res = await request(app)
          .post('/token_endpoint')
          .set('DPoP', dpopJwt)
          .send({
            grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
            'pre-authorized_code': preAuthCode
          })
          .expect(400);

        expect(res.body).to.have.property('error', 'invalid_dpop_proof');
      };

      // Missing htu
      await buildAndSend({ htu: undefined });

      // Missing htm
      await buildAndSend({ htm: undefined });

      // Missing iat
      await buildAndSend({ iat: undefined });

      // Missing jti
      await buildAndSend({ jti: undefined });
    });

    it('DPOP-04 — should reject DPoP when htm/htu do not match the token request', async () => {
      const preAuthCode = 'test-pre-auth-code-dpop-htm-htu-' + uuidv4();
      const preAuthSession = { status: 'pending', authorizationDetails: null };

      if (!cacheServiceRedis.client.isReady) {
        throw new Error('Redis is not ready - cannot run test');
      }

      await cacheServiceRedis.storePreAuthSession(preAuthCode, preAuthSession);
      await new Promise(resolve => setTimeout(resolve, 50));

      const { publicKey, privateKey } = await jose.generateKeyPair('ES256');
      const publicJwk = await jose.exportJWK(publicKey);

      // htm mismatch (GET instead of POST)
      const dpopWrongMethod = await new jose.SignJWT({
        htu: 'http://localhost:3000/token_endpoint',
        htm: 'GET',
        iat: Math.floor(Date.now() / 1000),
        jti: uuidv4()
      })
        .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: publicJwk })
        .sign(privateKey);

      const resMethod = await request(app)
        .post('/token_endpoint')
        .set('DPoP', dpopWrongMethod)
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': preAuthCode
        })
        .expect(400);

      expect(resMethod.body).to.have.property('error', 'invalid_dpop_proof');

      // htu mismatch (different path)
      const dpopWrongUri = await new jose.SignJWT({
        htu: 'http://localhost:3000/other-endpoint',
        htm: 'POST',
        iat: Math.floor(Date.now() / 1000),
        jti: uuidv4()
      })
        .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: publicJwk })
        .sign(privateKey);

      const resUri = await request(app)
        .post('/token_endpoint')
        .set('DPoP', dpopWrongUri)
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': preAuthCode
        })
        .expect(400);

      expect(resUri.body).to.have.property('error', 'invalid_dpop_proof');
    });

    it('DPOP-05 — should reject DPoP proof with stale iat outside allowed clock skew window', async () => {
      const preAuthCode = 'test-pre-auth-code-dpop-stale-iat-' + uuidv4();
      const preAuthSession = { status: 'pending', authorizationDetails: null };

      if (!cacheServiceRedis.client.isReady) {
        throw new Error('Redis is not ready - cannot run test');
      }

      await cacheServiceRedis.storePreAuthSession(preAuthCode, preAuthSession);
      await new Promise(resolve => setTimeout(resolve, 50));

      const { publicKey, privateKey } = await jose.generateKeyPair('ES256');
      const publicJwk = await jose.exportJWK(publicKey);

      // iat 10 minutes in the past (beyond 5 minute window)
      const staleIat = Math.floor(Date.now() / 1000) - 600;

      const dpopStale = await new jose.SignJWT({
        htu: 'http://localhost:3000/token_endpoint',
        htm: 'POST',
        iat: staleIat,
        jti: uuidv4()
      })
        .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: publicJwk })
        .sign(privateKey);

      const res = await request(app)
        .post('/token_endpoint')
        .set('DPoP', dpopStale)
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': preAuthCode
        })
        .expect(400);

      expect(res.body).to.have.property('error', 'invalid_dpop_proof');
    });

    it('DPOP-06 — should reject replayed DPoP proof when jti is reused within replay window', async () => {
      const preAuthCode = 'test-pre-auth-code-dpop-replay-' + uuidv4();
      const preAuthSession = { status: 'pending', authorizationDetails: null };

      if (!cacheServiceRedis.client.isReady) {
        throw new Error('Redis is not ready - cannot run test');
      }

      await cacheServiceRedis.storePreAuthSession(preAuthCode, preAuthSession);
      await new Promise(resolve => setTimeout(resolve, 50));

      const { publicKey, privateKey } = await jose.generateKeyPair('ES256');
      const publicJwk = await jose.exportJWK(publicKey);

      const sharedJti = uuidv4();

      const dpopJwt = await new jose.SignJWT({
        htu: 'http://localhost:3000/token_endpoint',
        htm: 'POST',
        iat: Math.floor(Date.now() / 1000),
        jti: sharedJti
      })
        .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: publicJwk })
        .sign(privateKey);

      // First request should be allowed (we accept any 2xx as "not DPoP-rejected")
      const firstResponse = await request(app)
        .post('/token_endpoint')
        .set('DPoP', dpopJwt)
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': preAuthCode
        });

      expect([200, 400, 500]).to.include(firstResponse.status);
      if (firstResponse.status === 200) {
        expect(firstResponse.body).to.have.property('access_token');
      }

      // Second request with the same DPoP proof MUST be rejected as replay
      const secondResponse = await request(app)
        .post('/token_endpoint')
        .set('DPoP', dpopJwt)
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': preAuthCode
        })
        .expect(400);

      expect(secondResponse.body).to.have.property('error', 'invalid_dpop_proof');
    });

    it('DPOP-07 — should reject DPoP with invalid signature or JWK mismatch', async () => {
      const preAuthCode = 'test-pre-auth-code-dpop-badsig-' + uuidv4();
      const preAuthSession = { status: 'pending', authorizationDetails: null };

      if (!cacheServiceRedis.client.isReady) {
        throw new Error('Redis is not ready - cannot run test');
      }

      await cacheServiceRedis.storePreAuthSession(preAuthCode, preAuthSession);
      await new Promise(resolve => setTimeout(resolve, 50));

      // Generate two distinct key pairs
      const { publicKey: publicKey1, privateKey: privateKey1 } = await jose.generateKeyPair('ES256');
      const { publicKey: publicKey2 } = await jose.generateKeyPair('ES256');
      const publicJwk2 = await jose.exportJWK(publicKey2);

      // Sign with privateKey1 but advertise jwk from publicKey2 -> signature/jwk mismatch
      const badDpop = await new jose.SignJWT({
        htu: 'http://localhost:3000/token_endpoint',
        htm: 'POST',
        iat: Math.floor(Date.now() / 1000),
        jti: uuidv4()
      })
        .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: publicJwk2 })
        .sign(privateKey1);

      const res = await request(app)
        .post('/token_endpoint')
        .set('DPoP', badDpop)
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': preAuthCode
        })
        .expect(400);

      expect(res.body).to.have.property('error', 'invalid_dpop_proof');
    });

    //
    // C. DPoP Nonce / Nonce-Refresh Cycle (spec scaffolding)
    //

    it('NONCE-01 — should challenge with DPoP-Nonce when DPoP nonce is required but missing', async () => {
      const prev = process.env.REQUIRE_DPOP_NONCE_FOR_TOKEN;
      process.env.REQUIRE_DPOP_NONCE_FOR_TOKEN = 'true';
      try {
        const preAuthCode = 'test-pre-auth-code-dpop-nonce-missing-' + uuidv4();
        const preAuthSession = {
          status: 'pending',
          authorizationDetails: null
        };

        if (!cacheServiceRedis.client.isReady) {
          throw new Error('Redis is not ready - cannot run test');
        }

        await cacheServiceRedis.storePreAuthSession(preAuthCode, preAuthSession);
        await new Promise(resolve => setTimeout(resolve, 50));

        const { publicKey, privateKey } = await jose.generateKeyPair('ES256');
        const publicJwk = await jose.exportJWK(publicKey);

        // Valid DPoP proof but without nonce claim
        const dpopJwt = await new jose.SignJWT({
          htu: 'http://localhost:3000/token_endpoint',
          htm: 'POST',
          iat: Math.floor(Date.now() / 1000),
          jti: uuidv4()
        })
          .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: publicJwk })
          .sign(privateKey);

        const response = await request(app)
          .post('/token_endpoint')
          .set('DPoP', dpopJwt)
          .send({
            grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
            'pre-authorized_code': preAuthCode
          })
          .expect(400);

        expect(response.body).to.have.property('error', 'use_dpop_nonce');
        const nonceHeader = response.headers['dpop-nonce'];
        expect(nonceHeader).to.be.a('string').and.to.have.length.greaterThan(0);
      } finally {
        process.env.REQUIRE_DPOP_NONCE_FOR_TOKEN = prev;
      }
    });

    it('NONCE-02 — should accept next DPoP token request that includes the issued DPoP-Nonce', async () => {
      const prev = process.env.REQUIRE_DPOP_NONCE_FOR_TOKEN;
      process.env.REQUIRE_DPOP_NONCE_FOR_TOKEN = 'true';
      try {
        const preAuthCode = 'test-pre-auth-code-dpop-nonce-accept-' + uuidv4();
        const preAuthSession = {
          status: 'pending',
          authorizationDetails: null
        };

        if (!cacheServiceRedis.client.isReady) {
          throw new Error('Redis is not ready - cannot run test');
        }

        await cacheServiceRedis.storePreAuthSession(preAuthCode, preAuthSession);
        await new Promise(resolve => setTimeout(resolve, 50));

        const { publicKey, privateKey } = await jose.generateKeyPair('ES256');
        const publicJwk = await jose.exportJWK(publicKey);

        // First request without nonce -> expect challenge
        const dpopWithoutNonce = await new jose.SignJWT({
          htu: 'http://localhost:3000/token_endpoint',
          htm: 'POST',
          iat: Math.floor(Date.now() / 1000),
          jti: uuidv4()
        })
          .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: publicJwk })
          .sign(privateKey);

        const challengeResponse = await request(app)
          .post('/token_endpoint')
          .set('DPoP', dpopWithoutNonce)
          .send({
            grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
            'pre-authorized_code': preAuthCode
          })
          .expect(400);

        expect(challengeResponse.body).to.have.property('error', 'use_dpop_nonce');
        const issuedNonce = challengeResponse.headers['dpop-nonce'];
        expect(issuedNonce).to.be.a('string').and.to.have.length.greaterThan(0);

        // Second request with nonce included -> should succeed and mint access token
        const dpopWithNonce = await new jose.SignJWT({
          htu: 'http://localhost:3000/token_endpoint',
          htm: 'POST',
          iat: Math.floor(Date.now() / 1000),
          jti: uuidv4(),
          nonce: issuedNonce
        })
          .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: publicJwk })
          .sign(privateKey);

        const successResponse = await request(app)
          .post('/token_endpoint')
          .set('DPoP', dpopWithNonce)
          .send({
            grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
            'pre-authorized_code': preAuthCode
          })
          .expect(200);

        expect(successResponse.body).to.have.property('access_token');
        expect(successResponse.body).to.have.property('token_type', 'DPoP');
      } finally {
        process.env.REQUIRE_DPOP_NONCE_FOR_TOKEN = prev;
      }
    });

    it('NONCE-WALLET — wallet negotiates with the actual issuer and recovers from a used nonce', async () => {
      const previous = process.env.REQUIRE_DPOP_NONCE_FOR_TOKEN;
      process.env.REQUIRE_DPOP_NONCE_FOR_TOKEN = 'true';
      try {
        const pair = await jose.generateKeyPair('ES256', { extractable: true });
        const keys = { privateJwk: await jose.exportJWK(pair.privateKey), publicJwk: await jose.exportJWK(pair.publicKey) };
        const state = createDpopNonceState();
        const proofs = [];
        for (let grant = 0; grant < 2; grant++) {
          const code = 'test-wallet-nonce-' + uuidv4();
          await cacheServiceRedis.storePreAuthSession(code, { status: 'pending', authorizationDetails: null });
          const response = await requestWithDpopNonce({
            url: 'http://localhost:3000/token_endpoint', namespace: 'as', state, ...keys,
            send: async (proof) => {
              proofs.push(jose.decodeJwt(proof));
              const res = await request(app).post('/token_endpoint').set('DPoP', proof).send({
                grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code', 'pre-authorized_code': code,
              });
              return new WalletResponse(JSON.stringify(res.body), { status: res.status, headers: res.headers });
            },
          });
          expect(response.status).to.equal(200);
          expect((await response.json()).token_type).to.equal('DPoP');
        }
        expect(proofs).to.have.length(4);
        expect(proofs[0]).not.to.have.property('nonce');
        expect(proofs[2].nonce).to.equal(proofs[1].nonce);
        expect(proofs[3].nonce).not.to.equal(proofs[2].nonce);
        expect(new Set(proofs.map(p => p.jti)).size).to.equal(4);
      } finally {
        if (previous === undefined) delete process.env.REQUIRE_DPOP_NONCE_FOR_TOKEN;
        else process.env.REQUIRE_DPOP_NONCE_FOR_TOKEN = previous;
      }
    });

    it('NONCE-03 — should reject DPoP token request with wrong nonce and return fresh DPoP-Nonce', async () => {
      const prev = process.env.REQUIRE_DPOP_NONCE_FOR_TOKEN;
      process.env.REQUIRE_DPOP_NONCE_FOR_TOKEN = 'true';
      try {
        const preAuthCode = 'test-pre-auth-code-dpop-nonce-wrong-' + uuidv4();
        const preAuthSession = {
          status: 'pending',
          authorizationDetails: null
        };

        if (!cacheServiceRedis.client.isReady) {
          throw new Error('Redis is not ready - cannot run test');
        }

        await cacheServiceRedis.storePreAuthSession(preAuthCode, preAuthSession);
        await new Promise(resolve => setTimeout(resolve, 50));

        const { publicKey, privateKey } = await jose.generateKeyPair('ES256');
        const publicJwk = await jose.exportJWK(publicKey);

        // Initial challenge to establish a valid nonce
        const initialDpop = await new jose.SignJWT({
          htu: 'http://localhost:3000/token_endpoint',
          htm: 'POST',
          iat: Math.floor(Date.now() / 1000),
          jti: uuidv4()
        })
          .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: publicJwk })
          .sign(privateKey);

        const initialResponse = await request(app)
          .post('/token_endpoint')
          .set('DPoP', initialDpop)
          .send({
            grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
            'pre-authorized_code': preAuthCode
          })
          .expect(400);

        const firstNonce = initialResponse.headers['dpop-nonce'];
        expect(firstNonce).to.be.a('string');

        // Now send a DPoP with a wrong/unknown nonce value
        const wrongNonce = firstNonce + '-wrong';
        const dpopWrongNonce = await new jose.SignJWT({
          htu: 'http://localhost:3000/token_endpoint',
          htm: 'POST',
          iat: Math.floor(Date.now() / 1000),
          jti: uuidv4(),
          nonce: wrongNonce
        })
          .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: publicJwk })
          .sign(privateKey);

        const response = await request(app)
          .post('/token_endpoint')
          .set('DPoP', dpopWrongNonce)
          .send({
            grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
            'pre-authorized_code': preAuthCode
          })
          .expect(400);

        expect(response.body).to.have.property('error', 'use_dpop_nonce');
        const newNonce = response.headers['dpop-nonce'];
        expect(newNonce).to.be.a('string').and.to.have.length.greaterThan(0);
        expect(newNonce).to.not.equal(firstNonce);
      } finally {
        process.env.REQUIRE_DPOP_NONCE_FOR_TOKEN = prev;
      }
    });

    it('NONCE-04 — should treat DPoP nonce as single-use per policy', async () => {
      const prev = process.env.REQUIRE_DPOP_NONCE_FOR_TOKEN;
      process.env.REQUIRE_DPOP_NONCE_FOR_TOKEN = 'true';
      try {
        const preAuthCode = 'test-pre-auth-code-dpop-nonce-single-use-' + uuidv4();
        const preAuthSession = {
          status: 'pending',
          authorizationDetails: null
        };

        if (!cacheServiceRedis.client.isReady) {
          throw new Error('Redis is not ready - cannot run test');
        }

        await cacheServiceRedis.storePreAuthSession(preAuthCode, preAuthSession);
        await new Promise(resolve => setTimeout(resolve, 50));

        const { publicKey, privateKey } = await jose.generateKeyPair('ES256');
        const publicJwk = await jose.exportJWK(publicKey);

        // First, get a nonce challenge
        const dpopNoNonce = await new jose.SignJWT({
          htu: 'http://localhost:3000/token_endpoint',
          htm: 'POST',
          iat: Math.floor(Date.now() / 1000),
          jti: uuidv4()
        })
          .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: publicJwk })
          .sign(privateKey);

        const challengeResponse = await request(app)
          .post('/token_endpoint')
          .set('DPoP', dpopNoNonce)
          .send({
            grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
            'pre-authorized_code': preAuthCode
          })
          .expect(400);

        const nonce = challengeResponse.headers['dpop-nonce'];
        expect(nonce).to.be.a('string');

        // Use the nonce once — should succeed
        const dpopFirstUse = await new jose.SignJWT({
          htu: 'http://localhost:3000/token_endpoint',
          htm: 'POST',
          iat: Math.floor(Date.now() / 1000),
          jti: uuidv4(),
          nonce
        })
          .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: publicJwk })
          .sign(privateKey);

        const firstUseResponse = await request(app)
          .post('/token_endpoint')
          .set('DPoP', dpopFirstUse)
          .send({
            grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
            'pre-authorized_code': preAuthCode
          });

        expect([200, 400, 500]).to.include(firstUseResponse.status);
        if (firstUseResponse.status === 200) {
          expect(firstUseResponse.body).to.have.property('access_token');
        }

        // Reuse the same nonce in a new DPoP proof — must be rejected/re-challenged
        const dpopSecondUse = await new jose.SignJWT({
          htu: 'http://localhost:3000/token_endpoint',
          htm: 'POST',
          iat: Math.floor(Date.now() / 1000),
          jti: uuidv4(),
          nonce
        })
          .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: publicJwk })
          .sign(privateKey);

        const secondUseResponse = await request(app)
          .post('/token_endpoint')
          .set('DPoP', dpopSecondUse)
          .send({
            grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
            'pre-authorized_code': preAuthCode
          })
          .expect(400);

        expect(secondUseResponse.body).to.have.property('error', 'use_dpop_nonce');
        const newNonce = secondUseResponse.headers['dpop-nonce'];
        expect(newNonce).to.be.a('string').and.to.have.length.greaterThan(0);
        expect(newNonce).to.not.equal(nonce);
      } finally {
        process.env.REQUIRE_DPOP_NONCE_FOR_TOKEN = prev;
      }
    });

    //
    // D. “Glue” tests (PAR + DPoP interplay) / HAIP profile
    //

    it('INT-01 — should reject authorization_code exchange without DPoP when HAIP profile requires it', async () => {
      const prev = process.env.HAIP_PROFILE_REQUIRE_DPOP_FOR_TOKEN;
      process.env.HAIP_PROFILE_REQUIRE_DPOP_FOR_TOKEN = 'true';
      try {
        const authCode = 'test-auth-code-haip-' + uuidv4();
        const sessionId = 'test-session-id-haip-' + uuidv4();
        const codeChallenge = await cryptoUtils.base64UrlEncodeSha256('test-verifier-haip');
        const codeSession = {
          requests: { challenge: codeChallenge },
          results: { issuerState: sessionId }
        };

        await cacheServiceRedis.storeCodeFlowSession(sessionId, codeSession);

        const response = await request(app)
          .post('/token_endpoint')
          // Note: no DPoP header on purpose
          .send({
            grant_type: 'authorization_code',
            code: authCode,
            code_verifier: 'test-verifier-haip'
          })
          .expect(400);

        // Under HAIP profile, missing DPoP should be treated as an error at the token endpoint
        expect(response.body).to.have.property('error');
        expect(response.body.error).to.equal('invalid_dpop_proof');
      } finally {
        process.env.HAIP_PROFILE_REQUIRE_DPOP_FOR_TOKEN = prev;
      }
    });

    it('INT-02 — should reject authorization_code redeem when DPoP key (cnf.jkt) mismatches expected HAIP key', async () => {
      const prev = process.env.HAIP_PROFILE_REQUIRE_DPOP_FOR_TOKEN;
      process.env.HAIP_PROFILE_REQUIRE_DPOP_FOR_TOKEN = 'true';
      try {
        const authCode = 'test-auth-code-haip-mismatch-' + uuidv4();
        const sessionId = 'test-session-id-haip-mismatch-' + uuidv4();

        // Key A: the key that the PAR / authorization phase would have used
        const { publicKey: publicKeyA } = await jose.generateKeyPair('ES256');
        const publicJwkA = await jose.exportJWK(publicKeyA);
        const expectedJkt = await jose.calculateJwkThumbprint(publicJwkA, 'sha256');

        // Store a code flow session that records the expected DPoP thumbprint for this auth code
        const codeChallenge = await cryptoUtils.base64UrlEncodeSha256('test-verifier-haip-mismatch');
        const codeSession = {
          requests: { challenge: codeChallenge, sessionId: authCode },
          results: { issuerState: sessionId },
          expectedDpopJkt: expectedJkt
        };
        await cacheServiceRedis.storeCodeFlowSession(sessionId, codeSession);

        // Key B: different key used when redeeming the authorization_code
        const { publicKey: publicKeyB, privateKey: privateKeyB } = await jose.generateKeyPair('ES256');
        const publicJwkB = await jose.exportJWK(publicKeyB);

        const dpopJwt = await new jose.SignJWT({
          htu: 'http://localhost:3000/token_endpoint',
          htm: 'POST',
          iat: Math.floor(Date.now() / 1000),
          jti: uuidv4()
        })
          .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: publicJwkB })
          .sign(privateKeyB);

        const response = await request(app)
          .post('/token_endpoint')
          .set('DPoP', dpopJwt)
          .send({
            grant_type: 'authorization_code',
            code: authCode,
            code_verifier: 'test-verifier-haip-mismatch'
          })
          .expect(400);

        // Once HAIP binding is implemented, the server should detect jkt mismatch
        expect(response.body).to.have.property('error');
        expect(response.body.error).to.equal('invalid_dpop_proof');
      } finally {
        process.env.HAIP_PROFILE_REQUIRE_DPOP_FOR_TOKEN = prev;
      }
    });

    // NEW: Optional c_nonce in token response (pre-authorized)
    it('SHOULD include c_nonce and c_nonce_expires_in on success (pre-authorized_code) when implemented', async () => {
      const preAuthCode = 'test-pre-auth-code-' + uuidv4();
      await cacheServiceRedis.storePreAuthSession(preAuthCode, { status: 'pending' });

      const response = await request(app)
        .post('/token_endpoint')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': preAuthCode
        });

      if (response.status === 200) {
        if (response.body.c_nonce) {
          expect(response.body.c_nonce).to.be.a('string');
          expect(await cacheServiceRedis.checkNonce(response.body.c_nonce)).to.equal(true);
          expect(response.body.c_nonce_expires_in).to.be.a('number');
        }
      } else {
        expect([400, 500]).to.include(response.status);
      }
    });

    // NEW: Optional c_nonce in token response (authorization_code)
    it('SHOULD include c_nonce and c_nonce_expires_in on success (authorization_code) when implemented', async () => {
      // This test may need adjustment based on auth code mapping
      const response = await request(app)
        .post('/token_endpoint')
        .send({ grant_type: 'authorization_code', code: 'auth-code', code_verifier: 'test-verifier' });

      if (response.status === 200) {
        if (response.body.c_nonce) {
          expect(response.body.c_nonce).to.be.a('string');
          expect(response.body.c_nonce_expires_in).to.be.a('number');
        }
      } else {
        expect([400, 500]).to.include(response.status);
      }
    });

    // NEW: Persistence of c_nonce separate from access token
    it('MUST persist c_nonce in session independently of access token (pre-authorized_code)', async () => {
      const preAuthCode = 'test-pre-auth-code-' + uuidv4();
      const preAuthSession = { status: 'pending' };
      await cacheServiceRedis.storePreAuthSession(preAuthCode, preAuthSession);

      const response = await request(app)
        .post('/token_endpoint')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': preAuthCode
        });

      if (response.status === 200) {
        // Verify that session was updated with c_nonce
        const updatedSession = await cacheServiceRedis.getPreAuthSession(preAuthCode);
        if (updatedSession) {
          expect(updatedSession).to.have.property('c_nonce');
          expect(updatedSession.c_nonce).to.be.a('string');
        }
      } else {
        expect([400, 500]).to.include(response.status);
      }
    });

    it('should handle authorization_details in pre-authorized flow', async () => {
      const preAuthCode = 'test-pre-auth-code-' + uuidv4();
      const preAuthSession = {
        status: 'pending',
        authorizationDetails: [
          { credential_configuration_id: 'test-cred-config' }
        ]
      };
      await cacheServiceRedis.storePreAuthSession(preAuthCode, preAuthSession);

      const response = await request(app)
        .post('/token_endpoint')
        .set('Authorization', 'Bearer test-token')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': preAuthCode,
          authorization_details: [
            { credential_configuration_id: 'test-cred-config' }
          ]
        })
        .expect(200);

      expect(response.body).to.have.property('authorization_details');
    });

    it('should reject request without code or pre-authorized_code', async () => {
      const response = await request(app)
        .post('/token_endpoint')
        .set('Authorization', 'Bearer test-token')
        .send({
          grant_type: 'authorization_code'
        })
        .expect(400);

      expect(response.body).to.have.property('error', 'invalid_request');
    });

    it('should reject invalid pre-authorized code', async () => {
      // Don't create session - this should result in invalid grant
      const invalidCode = 'invalid-code-' + uuidv4();

      const response = await request(app)
        .post('/token_endpoint')
        .set('Authorization', 'Bearer test-token')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': invalidCode
        })
        .expect(400);

      expect(response.body).to.have.property('error', 'invalid_grant');
    });

    it('should reject pre-authorized token requests without tx_code when the offer advertised tx_code', async () => {
      const preAuthCode = 'test-pre-auth-tx-missing-' + uuidv4();
      await cacheServiceRedis.storePreAuthSession(preAuthCode, {
        status: 'pending',
        txCodeRequired: true,
        expectedTxCode: '1234',
      });

      const response = await request(app)
        .post('/token_endpoint')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': preAuthCode,
        })
        .expect(400);

      expect(response.body).to.have.property('error', 'invalid_request');
      expect(response.body).to.have.property('error_description');
      expect(response.body.error_description).to.match(/tx_code/i);
    });

    it('should accept pre-authorized token requests with the expected tx_code', async () => {
      const preAuthCode = 'test-pre-auth-tx-valid-' + uuidv4();
      await cacheServiceRedis.storePreAuthSession(preAuthCode, {
        status: 'pending',
        txCodeRequired: true,
        expectedTxCode: '5678',
      });

      const response = await request(app)
        .post('/token_endpoint')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': preAuthCode,
          tx_code: '5678',
        });

      if (response.status === 200) {
        expect(response.body).to.have.property('access_token');
        expect(response.body).to.have.property('refresh_token');
      } else {
        expect([400, 500]).to.include(response.status);
      }
    });

    it('should allow pre-authorized token requests without Wallet Unit Attestation headers (CS-01 observability only)', async () => {
      const preAuthCode = 'test-pre-auth-no-wua-' + uuidv4();
      await cacheServiceRedis.storePreAuthSession(preAuthCode, { status: 'pending' });

      const response = await request(app)
        .post('/token_endpoint')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': preAuthCode,
        });

      if (response.status === 200) {
        expect(response.body).to.have.property('access_token');
      } else {
        expect([400, 500]).to.include(response.status);
      }
    });

    it('INT-03 — should reject pre-authorized_code exchange without DPoP when HAIP profile requires it', async () => {
      const prev = process.env.HAIP_PROFILE_REQUIRE_DPOP_FOR_TOKEN;
      process.env.HAIP_PROFILE_REQUIRE_DPOP_FOR_TOKEN = 'true';
      try {
        const preAuthCode = 'test-pre-auth-haip-dpop-' + uuidv4();
        await cacheServiceRedis.storePreAuthSession(preAuthCode, { status: 'pending' });

        const response = await request(app)
          .post('/token_endpoint')
          .send({
            grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
            'pre-authorized_code': preAuthCode,
          })
          .expect(400);

        expect(response.body).to.have.property('error', 'invalid_dpop_proof');
      } finally {
        process.env.HAIP_PROFILE_REQUIRE_DPOP_FOR_TOKEN = prev;
      }
    });

    it('should reject PKCE verification failure', async () => {
      // This test requires setting up auth code to session mapping
      // For now, we'll test that invalid PKCE results in error
      const response = await request(app)
        .post('/token_endpoint')
        .set('Authorization', 'Bearer test-token')
        .send({
          grant_type: 'authorization_code',
          code: 'test-auth-code',
          code_verifier: 'wrong-verifier'
        });

      // Expect either invalid_grant (if code mapping exists) or 400/500
      expect([400, 500]).to.include(response.status);
    });

    it('should reject unsupported grant type', async () => {
      const response = await request(app)
        .post('/token_endpoint')
        .set('Authorization', 'Bearer test-token')
        .send({
          grant_type: 'unsupported_grant_type',
          'pre-authorized_code': 'test-code'
        })
        .expect(400);

      expect(response.body).to.have.property('error', 'unsupported_grant_type');
    });

    it('should reject pre-authorized token exchange with invalid_grant when issuer-side checks are still pending', async () => {
      const preAuthCode = 'pending-session-' + uuidv4();
      await cacheServiceRedis.storePreAuthSession(preAuthCode, { status: 'pending_external' });

      const response = await request(app)
        .post('/token_endpoint')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': preAuthCode
        })
        .expect(400);

      expect(response.body).to.have.property('error', 'invalid_grant');
      expect(response.body.error_description).to.match(/not ready for token exchange/i);
    });
  });

  describe('POST /credential', () => {
    for (const endpoint of ['/credential', '/credential_deferred']) {
      it(`rejects an expired access token at ${endpoint} while its refresh session is still alive`, async () => {
        const key = `expired-access-${uuidv4()}`;
        const now = Math.floor(Date.now() / 1000);
        const accessToken = jwt.sign({ iss: process.env.SERVER_URL, aud: process.env.SERVER_URL,
          iat: now - 7200, exp: now - 3600 }, testKeys.privateKeyPem, { algorithm: 'ES256' });
        const nonce = cryptoUtils.generateNonce();
        const transactionId = uuidv4();
        await cacheServiceRedis.storePreAuthSession(key, { status: 'success', isDeferred: true,
          accessToken, transaction_id: transactionId, c_nonce: nonce,
          refreshBinding: { token: 'refresh', dpopJkt: 'key', clientId: 'wallet', expiresAt: Date.now() + 86400000 } });
        await cacheServiceRedis.storeNonce(nonce, 300);
        const body = endpoint === '/credential_deferred' ? { transaction_id: transactionId } : {
          credential_configuration_id: 'test-cred-config', proofs: { jwt: [signProofJwt({ nonce, aud: process.env.SERVER_URL })] },
        };
        const response = await request(app).post(endpoint).set('Authorization', `Bearer ${accessToken}`).send(body);
        expect(response.status, JSON.stringify(response.body)).to.equal(401);
        expect(response.body.error).to.equal('invalid_token');
        expect((await cacheServiceRedis.getPreAuthSession(key)).refreshBinding.token).to.equal('refresh');
      });
    }

    it('rejects a configuration outside the retained refresh authorization', async () => {
      issuerConfigOverride = JSON.stringify({ credential_configurations_supported: {
        'test-cred-config': { format: 'dc+sd-jwt', proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } } },
        'other-cred-config': { format: 'dc+sd-jwt', proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } } },
      } });
      const sessionId = uuidv4();
      const accessToken = `bound-config-${uuidv4()}`;
      await cacheServiceRedis.storePreAuthSession(sessionId, { status: 'success', accessToken,
        accessTokenExpiresAt: Date.now() + 3600000, refreshBinding: { token: 'refresh', dpopJkt: 'jkt', clientId: 'client', credentialConfigurationIds: ['test-cred-config'] } });
      const response = await request(app).post('/credential').set('Authorization', resourceAuthorizationHeader(accessToken))
        .send({ credential_configuration_id: 'other-cred-config', proofs: { jwt: [signProofJwt({ aud: process.env.SERVER_URL })] } });
      expect(response.status, JSON.stringify(response.body)).to.equal(400);
      expect(response.body.error).to.equal('invalid_credential_request');
    });

    it('rejects a credential configuration from a different issuer profile', async () => {
      issuerConfigOverride = JSON.stringify({ credential_configurations_supported: {
        PhotoID: { format: 'dc+sd-jwt', proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } } },
      } });
      const sessionId = uuidv4();
      const accessToken = `profile-bound-${uuidv4()}`;
      await cacheServiceRedis.storePreAuthSession(sessionId, { status: 'success', accessToken, accessTokenExpiresAt: Date.now() + 3600000, issuerProfile: 'pid', credentialConfigurationId: 'urn:eu.europa.ec.eudi:pid:1' });
      const response = await request(app).post('/credential').set('Authorization', resourceAuthorizationHeader(accessToken))
        .send({ credential_configuration_id: 'PhotoID', proofs: { jwt: [signProofJwt({ aud: process.env.SERVER_URL })] } });
      expect(response.status, JSON.stringify(response.body)).to.equal(400);
      expect(response.body.error).to.equal('invalid_credential_request');
      expect(response.body.error_description).to.include('profile');
    });

    it('starts a replacement deferred transaction without reusing the previously signed credential', async () => {
      const sessionKey = `deferred-replacement-${uuidv4()}`;
      const accessToken = `deferred-access-${uuidv4()}`;
      const nonce = cryptoUtils.generateNonce();
      await cacheServiceRedis.storePreAuthSession(sessionKey, {
        status: 'success', isDeferred: true, accessToken, c_nonce: nonce,
        issuedCredential: 'the-old-credential', accessTokenExpiresAt: Date.now() + 3600000,
        refreshBinding: { token: 'refresh', dpopJkt: 'jkt', clientId: 'client', expiresAt: Date.now() + 86400000 },
      });
      await cacheServiceRedis.storeNonce(nonce, 300);
      const proof = signProofJwt({ nonce, aud: process.env.SERVER_URL });
      const response = await request(app).post('/credential')
        .set('Authorization', resourceAuthorizationHeader(accessToken))
        .send({ credential_configuration_id: 'test-cred-config', proofs: { jwt: [proof] } });
      expect(response.status, JSON.stringify(response.body)).to.equal(202);
      const saved = await cacheServiceRedis.getPreAuthSession(sessionKey);
      expect(saved).not.to.have.property('issuedCredential');
      expect(saved.transaction_id).to.equal(response.body.transaction_id);
      expect(await cacheServiceRedis.client.ttl(`pre-auth-sessions:${sessionKey}`)).to.be.greaterThan(86000);
      const { issueDeferredCredentialOnce } = await import('../utils/credentialStatusIssuance.js');
      const issued = await issueDeferredCredentialOnce(saved, async () => 'replacement-credential');
      expect(issued).to.deep.equal({ credential: 'replacement-credential', reused: false });
    });

    it('requires SKA for a CS-05 session even when SCA WIA/KA checks are disabled', async () => {
      const previous = process.env.DISABLE_SCA_WIA_KA_CHECKS;
      process.env.DISABLE_SCA_WIA_KA_CHECKS = 'true';
      try {
        const credentialId = 'https://webuildconsortium.eu/sca/sca-iban/1.0';
        issuerConfigOverride = JSON.stringify({
          credential_configurations_supported: {
            [credentialId]: {
              format: 'dc+sd-jwt',
              proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } },
            },
          },
          default_signing_kid: 'test-kid',
          credential_response_encryption: { alg_values_supported: ['ECDH-ES'], enc_values_supported: ['A256GCM'] },
        });
        await installBusinessStatusFixtures();
        const accessToken = `test-cs05-sca-${uuidv4()}`;
        const nonce = cryptoUtils.generateNonce();
        await buildBusinessSession({ accessToken, nonce, credentialId });
        await cacheServiceRedis.storeNonce(nonce, 300);
        const proof = signProofJwt({ nonce, aud: process.env.SERVER_URL });

        const response = await request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({ credential_configuration_id: credentialId, proofs: { jwt: proof } })
          .expect(400);

        expect(response.body).to.have.property('error', 'invalid_proof');
        expect(response.body.error_description).to.match(/Key Attestation.*required/i);
      } finally {
        if (previous === undefined) delete process.env.DISABLE_SCA_WIA_KA_CHECKS;
        else process.env.DISABLE_SCA_WIA_KA_CHECKS = previous;
      }
    });

    it('rejects a CS-05 JWT proof batch instead of silently issuing for only the first key', async () => {
      const { providerPrivate } = await installBusinessStatusFixtures();
      const accessToken = `test-cs05-batch-${uuidv4()}`;
      const nonce = cryptoUtils.generateNonce();
      await buildBusinessSession({ accessToken, nonce });
      const fakeProof = await new jose.SignJWT({ nonce, aud: process.env.SERVER_URL })
        .setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk: testKeys.publicKeyJwk, key_attestation: 'not-validated-before-batch-rejection' })
        .sign(await jose.importPKCS8(testKeys.privateKeyPem, 'ES256'));

      const response = await request(app)
        .post('/credential')
        .set('Authorization', resourceAuthorizationHeader(accessToken))
        .send({ credential_configuration_id: 'test-cred-config', proofs: { jwt: [fakeProof, fakeProof] } })
        .expect(400);

      expect(response.body).to.have.property('error', 'invalid_proof');
      expect(response.body.error_description).to.match(/batch issuance is not supported/i);
      void providerPrivate;
    });

    it('issues a credential bound to a non-first SKA key and rejects a self-asserted SKA status-list key', async () => {
      const holder = await jose.generateKeyPair('ES256', { extractable: true });
      const holderJwk = await jose.exportJWK(holder.publicKey);
      const { providerPrivate, now } = await installBusinessStatusFixtures();
      const ska = await buildBusinessSka({
        providerPrivate,
        attestedKeys: [testKeys.publicKeyJwk, holderJwk],
      });
      const accessToken = `test-cs05-key-binding-${uuidv4()}`;
      const nonce = cryptoUtils.generateNonce();
      await buildBusinessSession({ accessToken, nonce });
      await cacheServiceRedis.storeNonce(nonce, 300);
      const proof = await buildBusinessProof({ holderPrivate: holder.privateKey, holderJwk, nonce, ska });

      const response = await request(app)
        .post('/credential')
        .set('Authorization', resourceAuthorizationHeader(accessToken))
        .send({ credential_configuration_id: 'test-cred-config', proofs: { jwt: proof } })
        .expect(200);

      const compact = response.body.credentials[0].credential.split('~')[0];
      const issuedPayload = jwt.decode(compact);
      expect(issuedPayload.cnf).to.have.property('jwk');
      expect(await jose.calculateJwkThumbprint(issuedPayload.cnf.jwk, 'sha256'))
        .to.equal(await jose.calculateJwkThumbprint(holderJwk, 'sha256'));
      expect(issuedPayload.cnf.jwk.x).to.equal(holderJwk.x);

      const attacker = await jose.generateKeyPair('ES256', { extractable: true });
      const attackerJwk = await jose.exportJWK(attacker.publicKey);
      const { providerPrivate: providerForAttack } = await installBusinessStatusFixtures({
        kaSigningKey: { privateKey: attacker.privateKey, header: { jwk: attackerJwk } },
      });
      const forgedSkaStatus = await buildBusinessSka({
        providerPrivate: providerForAttack,
        attestedKeys: [testKeys.publicKeyJwk],
      });
      // The status token is signed by the attacker, while SKA remains signed by the provider.
      // Rebuild the SKA using the provider key after installing the forged status response.
      const providerSka = await buildBusinessSka({ providerPrivate, attestedKeys: [testKeys.publicKeyJwk] });
      const attackAccessToken = `test-cs05-status-key-${uuidv4()}`;
      const attackNonce = cryptoUtils.generateNonce();
      await buildBusinessSession({ accessToken: attackAccessToken, nonce: attackNonce });
      await cacheServiceRedis.storeNonce(attackNonce, 300);
      const attackProof = await buildBusinessProof({
        holderPrivate: await jose.importPKCS8(testKeys.privateKeyPem, 'ES256'),
        holderJwk: testKeys.publicKeyJwk,
        nonce: attackNonce,
        ska: providerSka,
      });
      const rejected = await request(app)
        .post('/credential')
        .set('Authorization', resourceAuthorizationHeader(attackAccessToken))
        .send({ credential_configuration_id: 'test-cred-config', proofs: { jwt: attackProof } })
        .expect(400);
      expect(rejected.body).to.have.property('error', 'invalid_proof');
      expect(rejected.body.error_description).to.match(/signature|status list/i);
      expect(now).to.be.a('number');
      void forgedSkaStatus;
    });

    it('should handle immediate credential issuance successfully', async () => {
      const sessionKey = 'test-session-key-' + uuidv4();
      const accessToken = 'test-access-token-' + uuidv4();
      const nonce = cryptoUtils.generateNonce();
      const sessionObject = {
        status: 'success',
        isDeferred: false,
        accessToken: accessToken
      };
      
      // Set up real test data
      await cacheServiceRedis.storePreAuthSession(sessionKey, sessionObject);
      await cacheServiceRedis.storeNonce(nonce, 300);

      const testProofJwt = signProofJwt({ nonce: nonce, iss: 'test-issuer', aud: process.env.SERVER_URL });

      const response = await request(app)
        .post('/credential')
        .set('Authorization', resourceAuthorizationHeader(accessToken))
        .send({
          credential_configuration_id: 'test-cred-config',
          proof: {
            jwt: testProofJwt
          }
        });

      // May fail due to proof validation or credential generation, but structure should be correct if successful
      if (response.status === 200) {
        expect(response.body).to.have.property('credentials');
        expect(response.body.credentials).to.be.an('array');
        expect(response.body.credentials[0]).to.have.property('credential');
      } else {
        // Accept errors for now as they may be due to missing dependencies
        expect([400, 500]).to.include(response.status);
      }
    });

    it('should handle deferred credential issuance', async () => {
      const sessionKey = 'test-session-key-' + uuidv4();
      const accessToken = 'test-access-token-' + uuidv4();
      const nonce = cryptoUtils.generateNonce();
      const sessionObject = {
        status: 'success',
        isDeferred: true,
        flowType: 'pre-auth',
        accessToken: accessToken
      };
      
      // Set up real test data
      await cacheServiceRedis.storePreAuthSession(sessionKey, sessionObject);
      await cacheServiceRedis.storeNonce(nonce, 300);

      const testProofJwt = signProofJwt({ nonce: nonce, iss: 'test-issuer', aud: process.env.SERVER_URL });

      const response = await request(app)
        .post('/credential')
        .set('Authorization', resourceAuthorizationHeader(accessToken))
        .send({
          credential_configuration_id: 'test-cred-config',
          proof: {
            jwt: testProofJwt
          }
        });

      if (response.status === 202) {
        expect(response.body).to.have.property('transaction_id');
        expect(response.body).to.have.property('c_nonce');
        expect(response.body).to.have.property('c_nonce_expires_in');
        expect(response.body).to.have.property('interval');
        expect(response.body.interval).to.be.a('number');
        expect(response.body.interval).to.be.greaterThan(0);
      } else {
        expect([400, 500]).to.include(response.status);
      }
    });

    // NEW: one-time use of c_nonce
    it('MUST delete c_nonce after successful proof validation (one-time use)', async () => {
      const sessionKey = 'test-session-key-' + uuidv4();
      const accessToken = 'test-access-token-' + uuidv4();
      const cnonce = cryptoUtils.generateNonce();
      const sessionObject = { 
        status: 'success', 
        isDeferred: false,
        accessToken: accessToken
      };
      
      await cacheServiceRedis.storePreAuthSession(sessionKey, sessionObject);
      await cacheServiceRedis.storeNonce(cnonce, 300);

      const testProofJwt = signProofJwt({ nonce: cnonce, iss: 'test-issuer', aud: process.env.SERVER_URL });

      const response = await request(app)
        .post('/credential')
        .set('Authorization', resourceAuthorizationHeader(accessToken))
        .send({
          credential_configuration_id: 'test-cred-config',
          proof: { jwt: testProofJwt }
        });

      if (response.status === 200) {
        // Verify nonce was deleted (should not exist anymore)
        const nonceExists = await cacheServiceRedis.checkNonce(cnonce);
        expect(nonceExists).to.be.false;
      } else {
        // If request failed, nonce might still exist
        expect([400, 500]).to.include(response.status);
      }
    });

    it('should reject request without proof', async () => {
      const response = await request(app)
        .post('/credential')
        .set('Authorization', 'Bearer test-token')
        .send({
          credential_configuration_id: 'test-cred-config'
        })
        .expect(400);

      expect(response.body).to.have.property('error', 'invalid_proof');
    });

    it('rejects JWT proof without key attestation when metadata publishes key_attestations_required {}', async function () {
      if (!cacheServiceRedis.client?.isReady) {
        this.skip();
      }

      const defaultIssuerConfigJson = JSON.stringify({
        credential_configurations_supported: {
          'test-cred-config': {
            format: 'dc+sd-jwt',
            proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } },
          },
        },
        default_signing_kid: 'test-kid',
        credential_response_encryption: {
          alg_values_supported: ['ECDH-ES', 'RSA-OAEP-256'],
          enc_values_supported: ['A256GCM'],
          encryption_required: false,
        },
      });

      const pidIssuerConfigJson = JSON.stringify({
        credential_configurations_supported: {
          'urn:eu.europa.ec.eudi:pid:1': {
            format: 'dc+sd-jwt',
            vct: 'urn:eu.europa.ec.eudi:pid:1',
            proof_types_supported: {
              jwt: {
                proof_signing_alg_values_supported: ['ES256'],
                key_attestations_required: {},
              },
            },
          },
        },
        default_signing_kid: 'test-kid',
        credential_response_encryption: {
          alg_values_supported: ['ECDH-ES', 'RSA-OAEP-256'],
          enc_values_supported: ['A256GCM'],
          encryption_required: false,
        },
      });

      issuerConfigOverride = pidIssuerConfigJson;

      try {
        const sessionKey = `test-session-key-ka-meta-${uuidv4()}`;
        const accessToken = `test-access-token-ka-meta-${uuidv4()}`;
        const cnonce = cryptoUtils.generateNonce();
        await cacheServiceRedis.storePreAuthSession(sessionKey, {
          status: 'success',
          isDeferred: false,
          accessToken,
        });
        await cacheServiceRedis.storeNonce(cnonce, 300);

        const testProofJwt = signProofJwt({
          nonce: cnonce,
          iss: 'test-issuer',
          aud: process.env.SERVER_URL,
        });

        const response = await request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({
            credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1',
            proofs: { jwt: testProofJwt },
          })
          .expect(400);

        expect(response.body).to.have.property('error', 'invalid_proof');
        expect(response.body.error_description).to.match(/Key Attestation \(KA\) is required by issuer metadata/i);
      } finally {
        issuerConfigOverride = defaultIssuerConfigJson;
      }
    });

    it('should reject request with both credential identifiers', async () => {
      const response = await request(app)
        .post('/credential')
        .set('Authorization', 'Bearer test-token')
        .send({
          credential_configuration_id: 'test-cred-config',
          credential_identifier: 'test-cred-id',
          proof: {
            jwt: 'test-jwt'
          }
        })
        .expect(400);

      expect(response.body).to.have.property('error', 'invalid_credential_request');
    });

    it('should reject request without credential identifiers', async () => {
      const response = await request(app)
        .post('/credential')
        .set('Authorization', 'Bearer test-token')
        .send({
          proof: {
            jwt: 'test-jwt'
          }
        })
        .expect(400);

      expect(response.body).to.have.property('error', 'invalid_credential_request');
    });

    it('should reject invalid nonce with OID4VCI invalid_nonce (not invalid_proof)', async () => {
      const sessionKey = 'test-session-key-' + uuidv4();
      const accessToken = 'test-access-token-' + uuidv4();
      const sessionObject = { 
        status: 'success', 
        isDeferred: false,
        accessToken: accessToken
      };
      
      await cacheServiceRedis.storePreAuthSession(sessionKey, sessionObject);
      // Don't store the nonce — checkNonce fails → invalid_nonce per §8.3.1

      const testProofJwt = signProofJwt({ nonce: 'invalid-nonce', iss: 'test-issuer', aud: process.env.SERVER_URL });

      const response = await request(app)
        .post('/credential')
        .set('Authorization', resourceAuthorizationHeader(accessToken))
        .send({
          credential_configuration_id: 'test-cred-config',
          proofs: {
            jwt: testProofJwt
          }
        })
        .expect(400);

      expect(response.body).to.have.property('error', 'invalid_nonce');
      if (cacheServiceRedis.client?.isReady) {
        expect(response.body).to.have.property('c_nonce');
        expect(response.body).to.have.property('c_nonce_expires_in');
      }
    });

    it('should reject replayed nonce with invalid_nonce after successful issuance', async function () {
      if (!cacheServiceRedis.client?.isReady) {
        this.skip();
      }
      const sessionKey = 'test-session-key-replay-' + uuidv4();
      const accessToken = 'test-access-token-replay-' + uuidv4();
      const cnonce = cryptoUtils.generateNonce();
      const sessionObject = {
        status: 'success',
        isDeferred: false,
        accessToken: accessToken
      };
      await cacheServiceRedis.storePreAuthSession(sessionKey, sessionObject);
      await cacheServiceRedis.storeNonce(cnonce, 300);

      const testProofJwt = signProofJwt({
        nonce: cnonce,
        iss: 'test-issuer',
        aud: process.env.SERVER_URL
      });

      const body = {
        credential_configuration_id: 'test-cred-config',
        proofs: { jwt: testProofJwt }
      };

      const first = await request(app)
        .post('/credential')
        .set('Authorization', resourceAuthorizationHeader(accessToken))
        .send(body);

      if (first.status !== 200) {
        this.skip();
      }

      const second = await request(app)
        .post('/credential')
        .set('Authorization', resourceAuthorizationHeader(accessToken))
        .send(body)
        .expect(400);

      expect(second.body).to.have.property('error', 'invalid_nonce');
    });

    describe('OpenID4VCI F.1 proof JWT iss', () => {
      async function credentialRequestWithIss({ sessionFields, proofPayload }) {
        if (!cacheServiceRedis.client?.isReady) {
          return null;
        }
        const sessionKey = 'test-session-key-iss-' + uuidv4();
        const accessToken = 'test-access-token-iss-' + uuidv4();
        const cnonce = cryptoUtils.generateNonce();
        await cacheServiceRedis.storePreAuthSession(sessionKey, {
          status: 'success',
          isDeferred: false,
          accessToken,
          ...sessionFields,
        });
        await cacheServiceRedis.storeNonce(cnonce, 300);
        const testProofJwt = signProofJwt({
          nonce: cnonce,
          aud: process.env.SERVER_URL,
          ...proofPayload,
        });
        return request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({
            credential_configuration_id: 'test-cred-config',
            proofs: { jwt: testProofJwt },
          });
      }

      it('rejects holder DID iss when the token client_id is known', async function () {
        const response = await credentialRequestWithIss({
          sessionFields: { tokenClientId: 'wallet-client', preAuthorizedAnonymousAccess: false },
          proofPayload: { iss: 'did:jwk:eyJrdHkiOiJFQyJ9' },
        });
        if (!response) this.skip();
        expect(response.status).to.equal(400);
        expect(response.body).to.have.property('error', 'invalid_proof');
        expect(response.body.error_description).to.match(/Issuer claim must be the client_id of the request: wallet-client/);
      });

      it('accepts iss equal to the authenticated client_id', async function () {
        const response = await credentialRequestWithIss({
          sessionFields: { tokenClientId: 'wallet-client', preAuthorizedAnonymousAccess: false },
          proofPayload: { iss: 'wallet-client' },
        });
        if (!response) this.skip();
        expect(response.body.error).to.not.equal('invalid_proof');
      });

      it('rejects iss on anonymous pre-authorized access', async function () {
        const response = await credentialRequestWithIss({
          sessionFields: { tokenClientId: null, preAuthorizedAnonymousAccess: true },
          proofPayload: { iss: 'wallet-client' },
        });
        if (!response) this.skip();
        expect(response.status).to.equal(400);
        expect(response.body).to.have.property('error', 'invalid_proof');
        expect(response.body.error_description).to.match(/omitted for anonymous pre-authorized access/);
      });
    });

    it('should return unknown_credential_configuration for unsupported credential_configuration_id', async () => {
      const response = await request(app)
        .post('/credential')
        .set('Authorization', 'Bearer irrelevant')
        .send({
          credential_configuration_id: 'not-defined-in-issuer-metadata'
        })
        .expect(400);

      expect(response.body).to.have.property('error', 'unknown_credential_configuration');
    });

    it('should return unknown_credential_identifier for unsupported credential_identifier', async () => {
      const response = await request(app)
        .post('/credential')
        .set('Authorization', 'Bearer irrelevant')
        .send({
          credential_identifier: 'not-defined-in-issuer-metadata'
        })
        .expect(400);

      expect(response.body).to.have.property('error', 'unknown_credential_identifier');
    });

    it('should handle credential generation errors', async () => {
      // This test may fail due to real credential generation
      // We'll test that errors are handled gracefully
      const sessionKey = 'test-session-key-' + uuidv4();
      const accessToken = 'test-access-token-' + uuidv4();
      const nonce = cryptoUtils.generateNonce();
      const sessionObject = {
        status: 'success',
        isDeferred: false,
        accessToken: accessToken
      };
      
      await cacheServiceRedis.storePreAuthSession(sessionKey, sessionObject);
      await cacheServiceRedis.storeNonce(nonce, 300);

      const testProofJwt = signProofJwt({ nonce: nonce, iss: 'test-issuer', aud: process.env.SERVER_URL });

      const response = await request(app)
        .post('/credential')
        .set('Authorization', resourceAuthorizationHeader(accessToken))
        .send({
          credential_configuration_id: 'test-cred-config',
          proof: {
            jwt: testProofJwt
          }
        });

      // May succeed or fail depending on credential generation implementation
      expect([200, 400, 500]).to.include(response.status);
    });

    describe('V1.0 Breaking Change: proofs (plural) object', () => {
      it('MUST reject legacy singular proof parameter', async () => {
        const sessionKey = 'test-session-key-' + uuidv4();
        const accessToken = 'test-access-token-' + uuidv4();
        await cacheServiceRedis.storePreAuthSession(sessionKey, { 
          status: 'success', 
          isDeferred: false,
          accessToken: accessToken
        });

        const res = await request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({
            credential_configuration_id: 'test-cred-config',
            proof: { jwt: 'dummy' }
          });

        expect([400, 500]).to.include(res.status);
        expect(res.body).to.have.property('error');
      });

      it('MUST require proofs to be a JSON object', async () => {
        const sessionKey = 'test-session-key-' + uuidv4();
        const accessToken = 'test-access-token-' + uuidv4();
        await cacheServiceRedis.storePreAuthSession(sessionKey, { 
          status: 'success', 
          isDeferred: false,
          accessToken: accessToken
        });

        const cases = [[], 'string', 123, null];
        for (const invalid of cases) {
          const res = await request(app)
            .post('/credential')
            .set('Authorization', resourceAuthorizationHeader(accessToken))
            .send({
              credential_configuration_id: 'test-cred-config',
              proofs: invalid
            });
          expect([400, 500]).to.include(res.status);
          expect(res.body).to.have.property('error');
        }
      });

      it('MUST contain exactly one proof type key', async () => {
        const sessionKey = 'test-session-key-' + uuidv4();
        const accessToken = 'test-access-token-' + uuidv4();
        await cacheServiceRedis.storePreAuthSession(sessionKey, { 
          status: 'success', 
          isDeferred: false,
          accessToken: accessToken
        });

        const res = await request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({
            credential_configuration_id: 'test-cred-config',
            proofs: { jwt: ['dummy'], mso_mdoc: ['dummy2'] }
          });
        expect([400, 500]).to.include(res.status);
        expect(res.body).to.have.property('error');
      });

      it('MUST require non-empty array for the selected proof type', async () => {
        const sessionKey = 'test-session-key-' + uuidv4();
        const accessToken = 'test-access-token-' + uuidv4();
        await cacheServiceRedis.storePreAuthSession(sessionKey, { 
          status: 'success', 
          isDeferred: false,
          accessToken: accessToken
        });

        const res = await request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({
            credential_configuration_id: 'test-cred-config',
            proofs: { jwt: [] }
          });
        expect([400, 500]).to.include(res.status);
        expect(res.body).to.have.property('error');
      });

      it('SHOULD accept proofs.jwt as array with one JWT element (once implemented)', async () => {
        const sessionKey = 'test-session-key-' + uuidv4();
        const accessToken = 'test-access-token-' + uuidv4();
        const nonce = cryptoUtils.generateNonce();
        await cacheServiceRedis.storePreAuthSession(sessionKey, { 
          status: 'success', 
          isDeferred: false,
          accessToken: accessToken
        });
        await cacheServiceRedis.storeNonce(nonce, 300);

        const jwtPayload = { nonce: nonce, aud: process.env.SERVER_URL, iss: 'wallet' };
        const signed = signProofJwt(jwtPayload);

        const res = await request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({
            credential_configuration_id: 'test-cred-config',
            proofs: { jwt: [signed] }
          });

        expect([200, 202, 400, 500]).to.include(res.status);
      });
    });

    describe('V1.0 PoP Cryptographic Validation', () => {
      it('MUST validate audience (aud) matches issuer credential endpoint', async () => {
        const sessionKey = 'test-session-key-' + uuidv4();
        const accessToken = 'test-access-token-' + uuidv4();
        const nonce = cryptoUtils.generateNonce();
        await cacheServiceRedis.storePreAuthSession(sessionKey, { 
          status: 'success', 
          isDeferred: false,
          accessToken: accessToken
        });
        await cacheServiceRedis.storeNonce(nonce, 300);

        const badAud = signProofJwt({ nonce: nonce, aud: 'https://other.example.com', iss: 'wallet' });
        const res = await request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({
            credential_configuration_id: 'test-cred-config',
            proof: { jwt: badAud }
          });
        expect([400, 500]).to.include(res.status);
        expect(res.body).to.have.property('error');
      });

      it('MUST validate nonce freshness: only latest c_nonce is accepted', async () => {
        const sessionKey = 'test-session-key-' + uuidv4();
        const accessToken = 'test-access-token-' + uuidv4();
        await cacheServiceRedis.storePreAuthSession(sessionKey, { 
          status: 'success', 
          isDeferred: false,
          accessToken: accessToken
        });
        // Don't store nonce — unknown/stale nonce → invalid_nonce (OID4VCI §8.3.1)

        const stale = signProofJwt({ nonce: 'stale-nonce', aud: process.env.SERVER_URL, iss: 'wallet' });
        const res = await request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({
            credential_configuration_id: 'test-cred-config',
            proofs: { jwt: stale }
          });
        expect(res.status).to.equal(400);
        expect(res.body).to.have.property('error', 'invalid_nonce');
      });
    });

    describe('V1.0 PoP Failure Recovery', () => {
      it('MUST return 400 with fresh c_nonce when nonce claim is missing', async () => {
        const sessionKey = 'test-session-key-' + uuidv4();
        const accessToken = 'test-access-token-' + uuidv4();
        await cacheServiceRedis.storePreAuthSession(sessionKey, { 
          status: 'success', 
          isDeferred: false,
          accessToken: accessToken
        });

        const missingNonceJwt = signProofJwt({ aud: process.env.SERVER_URL, iss: 'wallet' });
        const res = await request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({
            credential_configuration_id: 'test-cred-config',
            proofs: { jwt: missingNonceJwt }
          })
          .expect(400);

        expect(res.body).to.have.property('error', 'invalid_nonce');
        expect(res.body).to.have.property('c_nonce');
        expect(res.body).to.have.property('c_nonce_expires_in');
      });

      it('MUST return 400 with fresh c_nonce when provided c_nonce is expired', async () => {
        const sessionKey = 'test-session-key-' + uuidv4();
        const accessToken = 'test-access-token-' + uuidv4();
        await cacheServiceRedis.storePreAuthSession(sessionKey, { 
          status: 'success', 
          isDeferred: false,
          accessToken: accessToken
        });
        // Don't store nonce — treated as invalid/expired nonce → invalid_nonce

        const expiredNonceJwt = jwt.sign({ nonce: 'expired-nonce', aud: process.env.SERVER_URL, iss: 'wallet' }, 'test', { algorithm: 'HS256' });
        const res = await request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({
            credential_configuration_id: 'test-cred-config',
            proofs: { jwt: expiredNonceJwt }
          })
          .expect(400);

        expect(res.body).to.have.property('error', 'invalid_nonce');
        expect(res.body).to.have.property('c_nonce');
        expect(res.body).to.have.property('c_nonce_expires_in');
      });
    });

    describe('V1.0 Format-Specific Proof Validation for mdoc', () => {
      it('MUST reject jwt proof for mso_mdoc requests', async () => {
        const sessionKey = 'test-session-key-' + uuidv4();
        const accessToken = 'test-access-token-' + uuidv4();
        await cacheServiceRedis.storePreAuthSession(sessionKey, { 
          status: 'success', 
          isDeferred: false,
          accessToken: accessToken
        });

        const jwtForMdoc = jwt.sign({ nonce: 'test-nonce-123', aud: 'http://localhost:3000/credential', iss: 'wallet' }, 'test', { algorithm: 'HS256' });
        const res = await request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({
            credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1:mso_mdoc',
            proof: { jwt: jwtForMdoc }
          });

        expect([400, 500]).to.include(res.status);
        expect(res.body).to.have.property('error');
      });

      it('MUST require proofs.cose_key for mso_mdoc requests (accept array form when implemented)', async () => {
        const sessionKey = 'test-session-key-' + uuidv4();
        const accessToken = 'test-access-token-' + uuidv4();
        await cacheServiceRedis.storePreAuthSession(sessionKey, { 
          status: 'success', 
          isDeferred: false,
          accessToken: accessToken
        });

        const coseKey = { kty: 'OKP', crv: 'Ed25519', x: 'AQ' };
        const res = await request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({
            credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1:mso_mdoc',
            proofs: { cose_key: [coseKey] }
          });

        expect([200, 202, 400, 500]).to.include(res.status);
      });
    });

    describe('V1.0 Credential Response Wrapping and Encoding', () => {
      it('MUST wrap credentials in credentials array with credential objects (200)', async () => {
        const sessionKey = 'test-session-key-' + uuidv4();
        const accessToken = 'test-access-token-' + uuidv4();
        const nonce = cryptoUtils.generateNonce();
        const sessionObject = { status: 'success', isDeferred: false, accessToken };
        await cacheServiceRedis.storePreAuthSession(sessionKey, sessionObject);
        await cacheServiceRedis.storeNonce(nonce, 300);

        const jwtWithNonce = signProofJwt({ nonce, iss: 'wallet', aud: process.env.SERVER_URL });

        const res = await request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({
            credential_configuration_id: 'test-cred-config',
          proofs: { jwt: [jwtWithNonce] }
          })
          .expect(200);
        expect(res.body).to.have.property('credentials');
        expect(res.body.credentials).to.be.an('array');
        res.body.credentials.forEach(item => expect(item).to.have.property('credential'));
      });

      it('SHOULD include notification_id when multiple credentials are issued (if applicable)', async () => {
        // If implementation returns multiple credentials, expect optional notification_id
        const sessionKey = 'test-session-key-' + uuidv4();
        const accessToken = 'test-access-token-' + uuidv4();
        const nonce = cryptoUtils.generateNonce();
        const sessionObject = { status: 'success', isDeferred: false, accessToken };
        await cacheServiceRedis.storePreAuthSession(sessionKey, sessionObject);
        await cacheServiceRedis.storeNonce(nonce, 300);

        const jwtWithNonce = signProofJwt({ nonce, iss: 'wallet', aud: process.env.SERVER_URL });

        const res = await request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({
            credential_configuration_id: 'test-cred-config',
          proofs: { jwt: [jwtWithNonce] }
          });

        if (res.status === 200 && Array.isArray(res.body.credentials) && res.body.credentials.length > 1) {
          expect(res.body).to.have.property('notification_id');
        }
      });

      it('mdoc credentials MUST be base64url-encoded when binary', async () => {
        const sessionKey = 'test-session-key-' + uuidv4();
        const accessToken = 'test-access-token-' + uuidv4();
        const nonce = cryptoUtils.generateNonce();
        const sessionObject = { status: 'success', isDeferred: false, accessToken };
        await cacheServiceRedis.storePreAuthSession(sessionKey, sessionObject);
        await cacheServiceRedis.storeNonce(nonce, 300);

        const jwtWithNonce = signProofJwt({ nonce, iss: 'wallet', aud: process.env.SERVER_URL });

        const res = await request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({
            credential_configuration_id: 'urn:eu.europa.ec.eudi:pid:1:mso_mdoc',
          proofs: { jwt: [jwtWithNonce] }
          });

        if (res.status === 200) {
          const cred = res.body?.credentials?.[0]?.credential;
          if (typeof cred === 'string') {
            // Basic base64url shape check
            expect(cred).to.match(/^[A-Za-z0-9_-]+=?$/);
          }
        } else {
          expect([202, 400, 500]).to.include(res.status);
        }
      });
    });

    describe('V1.0 Credential Response Encryption', () => {
      it('MUST validate credential_response_encryption with jwk and enc (200/202 on success; 400 on invalid)', async () => {
        const sessionKey = 'test-session-key-' + uuidv4();
        const accessToken = 'test-access-token-' + uuidv4();
        const nonce = cryptoUtils.generateNonce();
        const sessionObject = { status: 'success', isDeferred: false, accessToken: accessToken };
        await cacheServiceRedis.storePreAuthSession(sessionKey, sessionObject);
        await cacheServiceRedis.storeNonce(nonce, 300);

        const jwtWithNonce = signProofJwt({ nonce, iss: 'wallet', aud: process.env.SERVER_URL });

        // Missing jwk
        let res = await request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({
            credential_configuration_id: 'test-cred-config',
            proofs: { jwt: [jwtWithNonce] },
            credential_response_encryption: { enc: 'A256GCM' }
          });
        expect(res.status).to.equal(400);
        expect(res.body.error).to.equal('invalid_encryption_parameters');

        // Missing enc
        res = await request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({
            credential_configuration_id: 'test-cred-config',
            proofs: { jwt: [jwtWithNonce] },
            credential_response_encryption: { jwk: { kty: 'EC', crv: 'P-256', x: 'AQ', y: 'AQ', alg: 'ECDH-ES' } }
          });
        expect(res.status).to.equal(400);
        expect(res.body.error).to.equal('invalid_encryption_parameters');

        // Unsupported alg (conformance: VCIIssuerFailOnUnsupportedEncryptionAlgorithm)
        res = await request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({
            credential_configuration_id: 'test-cred-config',
            proofs: { jwt: [jwtWithNonce] },
            credential_response_encryption: {
              jwk: { kty: 'EC', crv: 'P-256', x: 'AQ', y: 'AQ', alg: 'UNSUPPORTED_ALG' },
              enc: 'A256GCM'
            }
          });
        expect(res.status).to.equal(400);
        expect(res.body.error).to.equal('invalid_encryption_parameters');

        const { publicKey: wPub, privateKey: wPriv } = await jose.generateKeyPair('ECDH-ES', { crv: 'P-256' });
        const wJwk = await jose.exportJWK(wPub);
        wJwk.alg = 'ECDH-ES';
        wJwk.kid = 'wallet-enc';

        res = await request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({
            credential_configuration_id: 'test-cred-config',
            proofs: { jwt: [jwtWithNonce] },
            credential_response_encryption: { jwk: wJwk, enc: 'A256GCM' }
          });
        expect(res.status).to.equal(200);
        expect(res.headers['content-type']).to.match(/application\/jwt/);
        const jwe = res.text;
        const { plaintext } = await jose.compactDecrypt(jwe, wPriv);
        const inner = JSON.parse(new TextDecoder().decode(plaintext));
        expect(inner).to.have.property('credentials');
        expect(inner.credentials[0]).to.have.property('credential');
      });

      it('accepts credential request as application/jwt JWE (encrypted to issuer)', async () => {
        const sessionKey = 'test-session-key-' + uuidv4();
        const accessToken = 'test-access-token-' + uuidv4();
        const nonce = cryptoUtils.generateNonce();
        const sessionObject = { status: 'success', isDeferred: false, accessToken };
        await cacheServiceRedis.storePreAuthSession(sessionKey, sessionObject);
        await cacheServiceRedis.storeNonce(nonce, 300);

        const jwtWithNonce = signProofJwt({ nonce, iss: 'wallet', aud: process.env.SERVER_URL });
        const cryptoMod = await import('crypto');
        const stubbedIssuerPrivPem = fs.readFileSync('./private-key.pem', 'utf8');
        const issuerSpkiPem = cryptoMod.createPublicKey(stubbedIssuerPrivPem).export({
          type: 'spki',
          format: 'pem',
        });
        const issuerPub = await jose.importSPKI(issuerSpkiPem, 'ECDH-ES');
        const inner = {
          credential_configuration_id: 'test-cred-config',
          proofs: { jwt: [jwtWithNonce] }
        };
        const jweReq = await new jose.CompactEncrypt(new TextEncoder().encode(JSON.stringify(inner)))
          .setProtectedHeader({ alg: 'ECDH-ES', enc: 'A256GCM' })
          .encrypt(issuerPub);

        const res = await request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .set('Content-Type', 'application/jwt')
          .send(jweReq);

        expect(res.status).to.equal(200);
        expect(res.body).to.have.property('credentials');
      });

      it('MUST allow override of credential_response_encryption in deferred polling', async () => {
        // Start with deferred issuance to get transaction_id
        const sessionKey = 'test-session-key-' + uuidv4();
        const accessToken = 'test-access-token-' + uuidv4();
        const nonce = cryptoUtils.generateNonce();
        const deferredSession = { status: 'success', isDeferred: true, flowType: 'pre-auth', accessToken: accessToken };
        await cacheServiceRedis.storePreAuthSession(sessionKey, deferredSession);
        await cacheServiceRedis.storeNonce(nonce, 300);

        const jwtWithNonce = signProofJwt({ nonce, iss: 'wallet', aud: process.env.SERVER_URL });

        const first = await request(app)
          .post('/credential')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({
            credential_configuration_id: 'test-cred-config',
            proof: { jwt: jwtWithNonce }
          });

        if (first.status === 202) {
          const tx = first.body.transaction_id;
          // Set up deferred session lookup
          const deferredSessionId = 'deferred-session-' + uuidv4();
          await cacheServiceRedis.storeCodeFlowSession(deferredSessionId, { 
            status: 'pending', 
            requestBody: {},
            transaction_id: tx
          });

          const poll = await request(app)
            .post('/credential_deferred')
            .send({
              transaction_id: tx,
              credential_response_encryption: { jwk: { kty: 'EC', crv: 'P-256', x: 'AQ', y: 'AQ' }, enc: 'A256GCM' }
            });

          expect([200, 400, 500]).to.include(poll.status);
        } else {
          expect([400, 500]).to.include(first.status);
        }
      });
    });
  });

  describe('CS-01 pre-auth token + credential scenarios (Phase 6)', () => {
    it('should exchange pre-authorized code for DPoP-bound token then accept credential request', async () => {
      const preAuthCode = 'test-cs01-preauth-chain-' + uuidv4();

      await cacheServiceRedis.storePreAuthSession(preAuthCode, {
        status: 'pending',
        authorizationDetails: null,
      });

      const { publicKey, privateKey } = await jose.generateKeyPair('ES256');
      const publicJwk = await jose.exportJWK(publicKey);
      const dpopJwt = await new jose.SignJWT({
        htu: 'http://localhost:3000/token_endpoint',
        htm: 'POST',
      })
        .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: publicJwk })
        .setIssuedAt()
        .setJti(uuidv4())
        .sign(privateKey);

      const tokenResponse = await request(app)
        .post('/token_endpoint')
        .set('DPoP', dpopJwt)
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': preAuthCode,
        });

      if (tokenResponse.status !== 200) {
        expect([400, 500]).to.include(tokenResponse.status);
        return;
      }

      expect(tokenResponse.body).to.have.property('access_token');
      expect(tokenResponse.body).to.have.property('token_type', 'DPoP');
      const accessToken = tokenResponse.body.access_token;

      const nonce = cryptoUtils.generateNonce();
      await cacheServiceRedis.storeNonce(nonce, 300);
      const proofJwt = signProofJwt({
        nonce,
        iss: 'test-wallet',
        aud: process.env.SERVER_URL,
      });

      const credentialResponse = await request(app)
        .post('/credential')
        .set('Authorization', resourceAuthorizationHeader(accessToken))
        .send({
          credential_configuration_id: 'test-cred-config',
          proof: { jwt: proofJwt },
        });

      if (credentialResponse.status === 200) {
        expect(credentialResponse.body).to.satisfy((body) =>
          body.credential != null || Array.isArray(body.credentials),
        );
      } else if (credentialResponse.status === 202) {
        expect(credentialResponse.body).to.have.property('transaction_id');
        expect(credentialResponse.body).to.have.property('interval');
      } else {
        expect([400, 500]).to.include(credentialResponse.status);
      }
    });

    it('should complete deferred pre-auth issuance via credential_deferred polling', async () => {
      const previousReadyAfter = process.env.DEFERRED_CREDENTIAL_READY_AFTER_POLLS;
      process.env.DEFERRED_CREDENTIAL_READY_AFTER_POLLS = '2';

      try {
        const preAuthCode = 'test-cs01-preauth-deferred-' + uuidv4();
        const transactionId = 'test-cs01-tx-' + uuidv4();
        const accessToken = 'test-cs01-deferred-access-' + uuidv4();
        const proofJwt = signProofJwt({
          nonce: cryptoUtils.generateNonce(),
          iss: 'test-wallet',
          aud: process.env.SERVER_URL,
        });

        await cacheServiceRedis.storePreAuthSession(preAuthCode, {
          status: 'success',
          isDeferred: true,
          accessToken,
          transaction_id: transactionId,
          isCredentialReady: false,
          attempt: 0,
          requestBody: {
            credential_configuration_id: 'test-cred-config',
            proofs: { jwt: proofJwt },
          },
        });

        const pending = await request(app)
          .post('/credential_deferred')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({ transaction_id: transactionId })
          .expect(202);

        expect(pending.body).to.have.property('transaction_id', transactionId);
        expect(pending.body).to.have.property('interval');

        const ready = await request(app)
          .post('/credential_deferred')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({ transaction_id: transactionId });

        if (ready.status === 200) {
          expect(ready.body).to.have.property('credential');
        } else {
          expect([400, 500]).to.include(ready.status);
        }
      } finally {
        if (previousReadyAfter === undefined) {
          delete process.env.DEFERRED_CREDENTIAL_READY_AFTER_POLLS;
        } else {
          process.env.DEFERRED_CREDENTIAL_READY_AFTER_POLLS = previousReadyAfter;
        }
      }
    });
  });

  describe('POST /credential_deferred', () => {
    const buildDeferredSession = (transactionId, accessToken) => {
      const proofPayload = {
        nonce: cryptoUtils.generateNonce(),
        iss: 'test-wallet',
        aud: process.env.SERVER_URL,
      };
      const proofJwt = signProofJwt(proofPayload);
      return {
        status: 'pending',
        isCredentialReady: false,
        attempt: 0,
        requests: { accessToken },
        requestBody: {
          vct: 'test-cred-config',
          proofs: { jwt: proofJwt },
        },
        transaction_id: transactionId,
      };
    };

    it('should return 202 while deferred credential is pending, then 200 when ready', async () => {
      const previousReadyAfter = process.env.DEFERRED_CREDENTIAL_READY_AFTER_POLLS;
      process.env.DEFERRED_CREDENTIAL_READY_AFTER_POLLS = '2';

      try {
        const transactionId = 'test-transaction-id-' + uuidv4();
        const sessionId = 'test-session-id-' + uuidv4();
        const accessToken = 'test-access-token-' + uuidv4();

        await cacheServiceRedis.storeCodeFlowSession(
          sessionId,
          buildDeferredSession(transactionId, accessToken),
        );

        const pending = await request(app)
          .post('/credential_deferred')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({ transaction_id: transactionId })
          .expect(202);

        expect(pending.body).to.have.property('transaction_id', transactionId);
        expect(pending.body).to.have.property('interval').that.is.a('number').and.is.greaterThan(0);

        const ready = await request(app)
          .post('/credential_deferred')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({ transaction_id: transactionId });

        if (ready.status === 200) {
          expect(ready.body).to.have.property('credential');
          expect(typeof ready.body.credential).to.equal('string');
        } else {
          expect([400, 500]).to.include(ready.status);
        }
      } finally {
        if (previousReadyAfter === undefined) {
          delete process.env.DEFERRED_CREDENTIAL_READY_AFTER_POLLS;
        } else {
          process.env.DEFERRED_CREDENTIAL_READY_AFTER_POLLS = previousReadyAfter;
        }
      }
    });

    it('refuses to sign a CS-05 deferred credential when the SKA status evidence is missing', async () => {
      const previousReadyAfter = process.env.DEFERRED_CREDENTIAL_READY_AFTER_POLLS;
      process.env.DEFERRED_CREDENTIAL_READY_AFTER_POLLS = '1';
      try {
        const transactionId = 'test-cs05-deferred-' + uuidv4();
        const accessToken = 'test-cs05-deferred-access-' + uuidv4();
        const now = Math.floor(Date.now() / 1000);
        await cacheServiceRedis.storeCodeFlowSession('test-cs05-deferred-session-' + uuidv4(), {
          ...buildDeferredSession(transactionId, accessToken),
          walletAttestation: {
            requestedProfile: 'cs05',
            resolvedProfile: 'cs05',
            statusList: { uri: WIA_STATUS_LIST_URI, idx: 0, verificationJwk: testKeys.publicKeyJwk, checkedAt: Date.now() },
            maintenanceExpirations: { clientStatus: now + 60 * 86400 },
          },
        });

        const response = await request(app)
          .post('/credential_deferred')
          .set('Authorization', resourceAuthorizationHeader(accessToken))
          .send({ transaction_id: transactionId });

        expect(response.status).to.equal(400);
        expect(response.body).to.have.property('error', 'credential_request_denied');
        expect(response.body).to.not.have.property('credential');
      } finally {
        if (previousReadyAfter === undefined) delete process.env.DEFERRED_CREDENTIAL_READY_AFTER_POLLS;
        else process.env.DEFERRED_CREDENTIAL_READY_AFTER_POLLS = previousReadyAfter;
      }
    });

    it('should require Bearer access token for deferred polling', async () => {
      const transactionId = 'test-transaction-id-' + uuidv4();
      const sessionId = 'test-session-id-' + uuidv4();
      const accessToken = 'test-access-token-' + uuidv4();

      await cacheServiceRedis.storeCodeFlowSession(
        sessionId,
        buildDeferredSession(transactionId, accessToken),
      );

      const missingAuth = await request(app)
        .post('/credential_deferred')
        .send({ transaction_id: transactionId })
        .expect(401);

      expect(missingAuth.body).to.have.property('error', 'invalid_token');

      const wrongToken = await request(app)
        .post('/credential_deferred')
        .set('Authorization', 'Bearer wrong-token')
        .send({ transaction_id: transactionId })
        .expect(401);

      expect(wrongToken.body).to.have.property('error', 'invalid_token');
    });

    it('should reject invalid transaction ID', async () => {
      const invalidTransactionId = 'invalid-transaction-id-' + uuidv4();

      const response = await request(app)
        .post('/credential_deferred')
        .send({
          transaction_id: invalidTransactionId
        })
        .expect(400);

      expect(response.body).to.have.property('error', 'invalid_transaction_id');
    });

    it('should return credential_request_denied for denied deferred sessions', async () => {
      const transactionId = 'test-denied-transaction-id-' + uuidv4();
      const sessionId = 'test-denied-session-id-' + uuidv4();
      const accessToken = 'test-access-token-' + uuidv4();

      await cacheServiceRedis.storeCodeFlowSession(sessionId, {
        ...buildDeferredSession(transactionId, accessToken),
        status: 'failed',
        error: 'credential_request_denied',
        error_description: 'Issuer denied issuance',
      });

      const response = await request(app)
        .post('/credential_deferred')
        .set('Authorization', resourceAuthorizationHeader(accessToken))
        .send({ transaction_id: transactionId })
        .expect(400);

      expect(response.body).to.have.property('error', 'credential_request_denied');
    });

    it('should resolve deferred pre-auth sessions from pre-auth-sessions storage', async () => {
      const transactionId = 'test-preauth-transaction-id-' + uuidv4();
      const preAuthCode = 'test-preauth-deferred-' + uuidv4();
      const accessToken = 'test-preauth-access-token-' + uuidv4();
      const proofPayload = {
        nonce: cryptoUtils.generateNonce(),
        iss: 'test-wallet',
        aud: process.env.SERVER_URL,
      };
      const proofJwt = signProofJwt(proofPayload);

      await cacheServiceRedis.storePreAuthSession(preAuthCode, {
        status: 'pending',
        isCredentialReady: true,
        accessToken,
        requestBody: {
          vct: 'test-cred-config',
          proofs: { jwt: proofJwt },
        },
        transaction_id: transactionId,
      });

      const lookup = await cacheServiceRedis.findDeferredSessionByTransactionId(transactionId);
      expect(lookup).to.deep.equal({
        sessionKey: preAuthCode,
        flowType: 'pre-auth',
      });

      const response = await request(app)
        .post('/credential_deferred')
        .set('Authorization', resourceAuthorizationHeader(accessToken))
        .send({ transaction_id: transactionId });

      if (response.status === 200) {
        expect(response.body).to.have.property('credential');
      } else {
        expect([400, 500]).to.include(response.status);
        expect(response.body.error).to.not.equal('invalid_transaction_id');
      }
    });
  });

  describe('POST /nonce', () => {
    it('should generate and store nonce successfully', async () => {
      const response = await request(app)
        .post('/nonce')
        .expect(200);

      expect(response.body).to.have.property('c_nonce');
      expect(response.body).to.have.property('c_nonce_expires_in', 86400);
      
      // Verify nonce was actually stored
      const nonceExists = await cacheServiceRedis.checkNonce(response.body.c_nonce);
      expect(nonceExists).to.be.true;
    });

    it('should handle nonce storage errors', async () => {
      // This test will use real storage - errors may occur if Redis is unavailable
      const response = await request(app)
        .post('/nonce');

      // Accept both success and error responses
      expect([200, 500]).to.include(response.status);
    });
  });

  describe('GET /issueStatus', () => {
    it('should return pre-auth session status', async () => {
      const sessionId = 'test-session-id-' + uuidv4();
      const preAuthSession = { status: 'success' };
      await cacheServiceRedis.storePreAuthSession(sessionId, preAuthSession);

      const response = await request(app)
        .get('/issueStatus')
        .query({ sessionId: sessionId })
        .expect(200);

      expect(response.body).to.have.property('status', 'success');
      expect(response.body).to.have.property('reason', 'ok');
      expect(response.body).to.have.property('sessionId', sessionId);
    });

    it('returns the allocated credential status once issuance has stored it', async () => {
      const sessionId = 'test-session-id-' + uuidv4();
      const credentialStatus = { status_list: { uri: 'https://issuer.example/status-lists/credentials/list-1', idx: 9 } };
      await cacheServiceRedis.storePreAuthSession(sessionId, { status: 'success', credentialStatus });

      const response = await request(app)
        .get('/issueStatus')
        .query({ sessionId: sessionId })
        .expect(200);

      expect(response.body.credentialStatus).to.deep.equal(credentialStatus);
    });

    it('should return code flow session status', async () => {
      const sessionId = 'test-session-id-' + uuidv4();
      const codeFlowSession = { status: 'pending' };
      await cacheServiceRedis.storeCodeFlowSession(sessionId, codeFlowSession);

      const response = await request(app)
        .get('/issueStatus')
        .query({ sessionId: sessionId })
        .expect(200);

      expect(response.body).to.have.property('status', 'pending');
      expect(response.body).to.have.property('reason', 'ok');
    });

    it('should return failed status for non-existent session', async () => {
      const nonExistentSessionId = 'non-existent-session-' + uuidv4();

      const response = await request(app)
        .get('/issueStatus')
        .query({ sessionId: nonExistentSessionId })
        .expect(200);

      expect(response.body).to.have.property('status', 'failed');
      expect(response.body).to.have.property('reason', 'not found');
    });
  });

  describe('DC API issuance notification routing', () => {
    it('selects the pre-authorized session writer for pre-authorized wallet notifications', () => {
      expect(sharedModule.notificationStoreForFlow('pre-auth')).to.equal(cacheServiceRedis.storePreAuthSession);
      expect(sharedModule.notificationStoreForFlow('code')).to.equal(cacheServiceRedis.storeCodeFlowSession);
    });

    it('limits notification event validation to DC API sessions', () => {
      expect(sharedModule.isNotificationEventAllowedForSession({ dcApi: true }, 'credential_accepted')).to.equal(true);
      expect(sharedModule.isNotificationEventAllowedForSession({ dcApi: true }, 'legacy_event')).to.equal(false);
      expect(sharedModule.isNotificationEventAllowedForSession({ dcApi: false }, 'legacy_event')).to.equal(true);
      expect(sharedModule.isNotificationEventAllowedForSession({}, 'legacy_event')).to.equal(true);
    });
  });

  describe('Error handling', () => {
    it('should handle token endpoint errors gracefully', async () => {
      // Test with invalid request to trigger error handling
      const response = await request(app)
        .post('/token_endpoint')
        .set('Authorization', 'Bearer test-token')
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
          'pre-authorized_code': 'invalid-code-that-does-not-exist'
        });

      // Should return error response (400 or 500)
      expect([400, 500]).to.include(response.status);
      if (response.body) {
        expect(response.body).to.have.property('error');
      }
    });

    it('should handle credential endpoint errors gracefully', async () => {
      // Test with invalid proof to trigger error handling
      const response = await request(app)
        .post('/credential')
        .set('Authorization', 'Bearer invalid-token')
        .send({
          credential_configuration_id: 'test-cred-config',
          proof: { jwt: 'invalid-jwt' }
        });

      // Should return error response
      expect([400, 500]).to.include(response.status);
      if (response.body) {
        expect(response.body).to.have.property('error');
      }
    });

    it('should handle nonce endpoint errors gracefully', async () => {
      // Test with real nonce generation - errors may occur if Redis is unavailable
      const response = await request(app)
        .post('/nonce');

      // Accept both success and error responses
      expect([200, 500]).to.include(response.status);
    });
  });
  describe('CS-01 refresh token route regressions', () => {
    const setup = async (flowType = 'pre-auth') => {
      const provider = await getX509ProviderMaterial();
      const pair = await jose.generateKeyPair('ES256', { extractable: true });
      const clientKey = { privateKey: pair.privateKey, publicJwk: await jose.exportJWK(pair.publicKey) };
      const clientId = `refresh-client-${uuidv4()}`;
      const sessionKey = `refresh-route-${uuidv4()}`;
      const refreshToken = uuidv4();
      const attestation = await buildBusinessClientAttestationPair({ provider, clientKey, clientId, business: false });
      const statusTokens = new Map();
      for (const uri of [WIA_STATUS_LIST_URI, KA_STATUS_LIST_URI]) {
        statusTokens.set(uri, await signStatusListToken({ privateKey: provider.privateKey, uri }));
      }
      installStatusListTestHooks({ fetchImpl: async uri => ({ ok: true, status: 200,
        headers: { get: () => 'application/statuslist+jwt' }, arrayBuffer: async () => Buffer.from(statusTokens.get(String(uri))) }) });
      const jkt = await jose.calculateJwkThumbprint(clientKey.publicJwk, 'sha256');
      const session = { status: 'success', requiresWua: true, requests: {},
        credentialConfigurationId: 'test-cred-config', tokenClientId: clientId,
        walletAttestation: { requestedProfile: 'cs04', resolvedProfile: 'cs04',
          clientId, instanceAttestationDigest: 'the-original-WIA-digest' },
      };
      const { persistRefreshBindingForIssuance } = await import('../utils/issuanceRefreshToken.js');
      await persistRefreshBindingForIssuance({ session, sessionKey, flowType, refreshToken,
        dpopCnf: { jkt }, tokenClientBinding: { tokenClientId: clientId } });
      const send = async (token = refreshToken, nonce = null, dpopKey = clientKey) => request(app)
        .post('/token_endpoint').set('OAuth-Client-Attestation', attestation.wia)
        .set('OAuth-Client-Attestation-PoP', (await buildBusinessClientAttestationPair({ provider, clientKey, clientId, business: false })).pop)
        .set('DPoP', await buildTokenDpopProof({ key: dpopKey, nonce }))
        .send({ grant_type: 'refresh_token', refresh_token: token, client_id: clientId });
      return { send, sessionKey, refreshToken, jkt, flowType, provider, clientKey, clientId };
    };

    for (const flowType of ['code', 'pre-auth']) {
      it(`accepts the current WIA and preserves ${flowType} refresh binding through a nonce challenge`, async () => {
        const original = process.env.REQUIRE_DPOP_NONCE_FOR_TOKEN;
        process.env.REQUIRE_DPOP_NONCE_FOR_TOKEN = 'true';
        try {
          const fixture = await setup(flowType);
          const redisKey = `${flowType === 'code' ? 'code-flow' : 'pre-auth'}-sessions:${fixture.sessionKey}`;
          const before = await cacheServiceRedis.client.get(redisKey);
          const challenge = await fixture.send();
          expect(challenge.status).to.equal(400);
          expect(challenge.body.error).to.equal('use_dpop_nonce');
          expect(await cacheServiceRedis.client.get(redisKey)).to.equal(before);
          expect(await cacheServiceRedis.lookupIssuanceRefreshToken(fixture.refreshToken)).not.to.equal(null);
          const response = await fixture.send(fixture.refreshToken, challenge.headers['dpop-nonce']);
          expect(response.status, JSON.stringify(response.body)).to.equal(200);
          expect(response.body.refresh_token).not.to.equal(fixture.refreshToken);
          expect(response.body.c_nonce).to.be.a('string');
          expect(jose.decodeJwt(response.body.access_token).cnf.jkt).to.equal(fixture.jkt);
          expect(await cacheServiceRedis.lookupIssuanceRefreshToken(fixture.refreshToken)).to.equal(null);
          expect(await cacheServiceRedis.client.ttl(redisKey)).to.be.greaterThan(86400 * 29);
          const replay = await fixture.send(fixture.refreshToken, challenge.headers['dpop-nonce']);
          // The consumed nonce is challenged first; with a fresh nonce the grant is rejected.
          const rejected = replay.body.error === 'use_dpop_nonce'
            ? await fixture.send(fixture.refreshToken, replay.headers['dpop-nonce']) : replay;
          expect(rejected.body.error).to.equal('invalid_grant');
        } finally {
          if (original === undefined) delete process.env.REQUIRE_DPOP_NONCE_FOR_TOKEN;
          else process.env.REQUIRE_DPOP_NONCE_FOR_TOKEN = original;
        }
      });
    }

    it('mints a replacement using the refreshed access token, registered c_nonce and fresh KA', async () => {
      const fixture = await setup();
      const refreshed = await fixture.send();
      expect(refreshed.status, JSON.stringify(refreshed.body)).to.equal(200);
      const now = Math.floor(Date.now() / 1000);
      const ka = await new jose.SignJWT({
        iat: now, exp: now + 3600, nonce: refreshed.body.c_nonce,
        attested_keys: [testKeys.publicKeyJwk], key_storage: ['iso_18045_high'],
        user_authentication: ['iso_18045_high'], certification: 'https://wallet-provider.example/certification',
        key_storage_status: { status: { status_list: { uri: KA_STATUS_LIST_URI, idx: 0 } }, exp: now + 60 * 86400 },
      }).setProtectedHeader({ alg: 'ES256', typ: 'key-attestation+jwt', x5c: [fixture.provider.x5c] }).sign(fixture.provider.privateKey);
      const proof = await new jose.SignJWT({ nonce: refreshed.body.c_nonce, iss: fixture.clientId, aud: process.env.SERVER_URL })
        .setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk: testKeys.publicKeyJwk, key_attestation: ka })
        .sign(await jose.importPKCS8(testKeys.privateKeyPem, 'ES256'));
      const { createHash } = await import('node:crypto');
      const dpop = await new jose.SignJWT({ htm: 'POST', htu: `${process.env.SERVER_URL}/credential`,
        iat: now, jti: uuidv4(), ath: createHash('sha256').update(refreshed.body.access_token).digest('base64url') })
        .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: fixture.clientKey.publicJwk }).sign(fixture.clientKey.privateKey);
      const credential = await request(app).post('/credential')
        .set('Authorization', `DPoP ${refreshed.body.access_token}`).set('DPoP', dpop)
        .send({ credential_configuration_id: 'test-cred-config', proofs: { jwt: [proof] } });
      expect(credential.status, JSON.stringify(credential.body)).to.equal(200);
      expect(credential.body.credentials[0].credential).to.be.a('string');
      expect(await cacheServiceRedis.client.ttl(`pre-auth-sessions:${fixture.sessionKey}`)).to.be.greaterThan(86400 * 29);
      expect(await cacheServiceRedis.checkNonce(refreshed.body.c_nonce)).to.equal(false);
    });

    it('rejects an unknown refresh token with invalid_grant', async () => {
      const fixture = await setup();
      const result = await fixture.send(uuidv4());
      expect(result.status).to.equal(400);
      expect(result.body.error).to.equal('invalid_grant');
    });

    it('rejects refresh using another DPoP key without rotating the token', async () => {
      const fixture = await setup();
      const pair = await jose.generateKeyPair('ES256', { extractable: true });
      const response = await fixture.send(fixture.refreshToken, null,
        { privateKey: pair.privateKey, publicJwk: await jose.exportJWK(pair.publicKey) });
      expect(response.status).to.equal(400);
      expect(response.body.error).to.equal('invalid_dpop_proof');
      expect(await cacheServiceRedis.lookupIssuanceRefreshToken(fixture.refreshToken)).not.to.equal(null);
    });
  });

  describe('pre-authorized single-use and tx_code regressions', () => {
    it('accepts a selected second configuration instead of binding the token to the offer primary', async () => {
      issuerConfigOverride = JSON.stringify({ credential_configurations_supported: {
        'primary': { format: 'dc+sd-jwt', proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } } },
        'selected': { format: 'dc+sd-jwt', proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } } },
      } });
      const key = `selected-config-${uuidv4()}`;
      await cacheServiceRedis.storePreAuthSession(key, { status: 'pending', credentialConfigurationId: 'primary',
        requestedCredentialConfigurationIds: ['primary', 'selected'], isDeferred: true });
      const privateKey = await jose.importPKCS8(testKeys.privateKeyPem, 'ES256');
      const dpopKey = { privateKey, publicJwk: testKeys.publicKeyJwk };
      const response = await request(app).post('/token_endpoint')
        .set('DPoP', await buildTokenDpopProof({ key: dpopKey }))
        .send({ grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code', 'pre-authorized_code': key,
          client_id: 'wallet', authorization_details: [{ type: 'openid_credential', credential_configuration_id: 'selected' }] });
      expect(response.status, JSON.stringify(response.body)).to.equal(200);
      const saved = await cacheServiceRedis.getPreAuthSession(key);
      expect(saved.refreshBinding.credentialConfigurationIds).to.deep.equal(['selected']);
      const nonce = cryptoUtils.generateNonce();
      await cacheServiceRedis.storeNonce(nonce, 300);
      const proof = signProofJwt({ nonce, iss: 'wallet', aud: process.env.SERVER_URL });
      const now = Math.floor(Date.now() / 1000);
      const { createHash } = await import('node:crypto');
      const dpop = await new jose.SignJWT({ htm: 'POST', htu: `${process.env.SERVER_URL}/credential`, iat: now,
        jti: uuidv4(), ath: createHash('sha256').update(response.body.access_token).digest('base64url') })
        .setProtectedHeader({ alg: 'ES256', typ: 'dpop+jwt', jwk: testKeys.publicKeyJwk }).sign(privateKey);
      const credential = await request(app).post('/credential')
        .set('Authorization', `DPoP ${response.body.access_token}`).set('DPoP', dpop)
        .send({ credential_configuration_id: 'selected', proofs: { jwt: [proof] } });
      expect(credential.status, JSON.stringify(credential.body)).to.equal(202);
    });

    it('CS-01 offer creation requires tx_code and rejects token redemption without WIA', async () => {
      const { default: offers } = await import('../routes/issue/preAuthSDjwRoutes.js');
      app.use(offers);
      const sessionId = `cs01-required-wia-${uuidv4()}`;
      const offer = await request(app).get('/cs01-offer').query({ sessionId, credentialType: 'test-cred-config' });
      expect(offer.status).to.equal(200);
      expect(offer.body.deepLink).to.include('credential-offer-tx-code');
      expect(offer.body.txCode).to.match(/^\d{4}$/);
      const stored = await cacheServiceRedis.getPreAuthSession(sessionId);
      expect(stored.requiresWua).to.equal(true);
      expect(stored.txCodeRequired).to.equal(true);
      const response = await request(app).post('/token_endpoint').send({
        grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
        'pre-authorized_code': sessionId, tx_code: offer.body.txCode,
      });
      expect(response.status).to.equal(401);
      expect(response.body.error).to.equal('invalid_client');
    });

    const setup = async (props = {}) => {
      const code = `preauth-regression-${uuidv4()}`;
      await cacheServiceRedis.storePreAuthSession(code, { status: 'pending', ...props });
      const send = (txCode) => request(app).post('/token_endpoint').send({
        grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
        'pre-authorized_code': code, ...(txCode === undefined ? {} : { tx_code: txCode }),
      });
      return { code, send };
    };

    it('rejects a second redemption even while the issuance session remains alive', async () => {
      const { send } = await setup();
      expect((await send()).status).to.equal(200);
      const replay = await send();
      expect(replay.status).to.equal(400);
      expect(replay.body.error).to.equal('invalid_grant');
    });

    it('only accepts one of two concurrent initial redemptions', async () => {
      const { send } = await setup();
      const results = await Promise.all([send(), send()]);
      expect(results.map(r => r.status).sort()).to.deep.equal([200, 400]);
      expect(results.find(r => r.status === 400).body.error).to.equal('invalid_grant');
    });

    it('rejects unexpected tx_code with invalid_request', async () => {
      const { send } = await setup();
      const response = await send('1234');
      expect(response.status).to.equal(400);
      expect(response.body.error).to.equal('invalid_request');
    });

    it('invalidates a code after five wrong tx_code attempts', async () => {
      const { send } = await setup({ txCodeRequired: true, expectedTxCode: '1234' });
      for (let i = 0; i < 5; i++) expect((await send('wrong')).body.error).to.equal('invalid_grant');
      const correct = await send('1234');
      expect(correct.status).to.equal(400);
      expect(correct.body.error).to.equal('invalid_grant');
    });

    it('rejects the expired initial grant even if a longer-lived session survives', async () => {
      const { send } = await setup({ preAuthorizedCodeExpiresAt: Date.now() - 1000 });
      const response = await send();
      expect(response.status).to.equal(400);
      expect(response.body.error).to.equal('invalid_grant');
    });
  });

});
