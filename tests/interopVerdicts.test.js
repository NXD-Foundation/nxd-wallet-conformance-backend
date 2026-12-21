import assert from "node:assert/strict";
import * as runner from "../scripts/preShipItbCases.js";

describe("ITB evidence", () => {
  const cases = [{id:"base"}, {id:"fault"}, {id:"extra",optional:true}];
  const passed = [{id:"base",result:"pass"},{id:"fault",result:"pass"}];
  it("missing, skipped or inconclusive mandatory evidence cannot turn green", () => {
    assert.equal(runner.runPassed(cases, passed), true);
    for (const result of ["inconclusive","skipped","error","fail","counterpart-stop"]) {
      assert.equal(runner.runPassed(cases, [passed[0],{id:"fault",result}]), false);
    }
    assert.equal(runner.runPassed(cases, [passed[0]]), false);
    assert.equal(runner.runPassed([], []), false);
    assert.equal(runner.runPassed(cases, [...passed,{id:"extra",result:"fail"}]), false);
    const historical = [{id:"current",classification:"required"},{id:"old",classification:"historical"}];
    assert.equal(runner.runPassed(historical, [{id:"current",result:"pass"},{id:"old",result:"fail"}]), true);
    assert.equal(runner.runPassed([{id:"old",classification:"historical"}], [{id:"old",result:"pass"}]), false);
    const conditional = [{id:"preauth",capability:"pre-authorized"}];
    assert.equal(runner.runPassed(conditional, [{id:"preauth",result:"not-applicable"}], {"pre-authorized":false}), true);
    assert.equal(runner.runPassed(conditional, [{id:"preauth",result:"fail"}], {"pre-authorized":false}), false);
    assert.equal(runner.runPassed(conditional, [{id:"preauth",result:"not-applicable"}]), false);
  });

  const expected = {run:"r",id:"wrong-code",session:"s",attempt:1,actor:"issuer",stage:"token",rule:"tx",error:"invalid_grant"};
  const rejection = {...expected,outcome:"rejected"};
  const judge = (events, control = "pass") => runner.judgeRejection(expected,control,events);
  it("requires a fresh matched control, exact reason and correlated rejection", () => {
    assert.equal(judge([rejection]), "pass");
    assert.equal(judge([rejection],"error"), "error");
    assert.equal(runner.judgeRejection({...expected, fixture:"expired"}, "pass", [rejection]), "error");
    assert.equal(runner.judgeRejection({...expected, fixture:"malformed"}, "pass", [rejection]), "error");
    assert.equal(judge([]),"inconclusive");
    for (const key of ["session","run","attempt","actor","stage","id","rule","outcome"]) {
      assert.equal(judge([{...rejection,[key]:"other"}]),"inconclusive");
    }
    assert.equal(judge([{...rejection,error:"invalid_request"}]),"fail");
    assert.equal(judge([rejection,{...rejection,rule:null,outcome:"accepted"}]),"fail");
    assert.equal(judge([rejection,{...rejection,session:"old",outcome:"accepted"}]),"pass");
  });
});

it("selects only the requested minimum flow and preserves the full control", () => {
  const cases = runner.minimumCases;
  assert.equal(cases.length, 5);
  assert.deepEqual(cases.filter(c => c.id.startsWith("OPT-")).map(c => c.profile), ["single-as", "multiple-as"]);
  const pin = cases.find(c => c.id === "MIN-VCI-002");
  assert.equal(pin.pin,true);
  const query = runner.caseRequest(pin,"s",{trustFramework:false});
  assert.equal(query.get("issuer_profile"),"minimum-preauth");
  assert.equal(query.get("flow"),"pre_authorized_code");
  assert.equal(query.get("tx_code_required"),"true");
  assert.equal(runner.caseRequest(runner.CASES[0],"s").has("issuer_profile"),false);
});

it("requires the intended PID and profile on minimum issuer completion", () => {
  const entry = runner.minimumCases[0];
  const context = {configurationId:runner.PID,credentialIssuer:"https://ci/issuer/minimum",authorizationServer:"https://ci/issuer/minimum",grant:"authorization_code",advertisedGrants:["authorization_code"]};
  const judge = extra => runner.judgeMinimumIssuance(entry, "https://ci", {credentials:[{credential:"issued"}],issuanceContext:{...context,...extra}});
  assert.equal(judge({}),"pass");
  assert.equal(judge({authorizationServer:"https://ci"}),"fail");
  assert.equal(judge({configurationId:"other"}),"fail");
  assert.equal(judge({advertisedGrants:["authorization_code","urn:ietf:params:oauth:grant-type:pre-authorized_code"]}),"fail");
  assert.equal(runner.judgeMinimumIssuance(entry,"https://ci",{}),"inconclusive");
  const paired = runner.minimumCases.find(c => c.id === "MIN-VCI-003");
  const pre = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
  const pairedContext = {configurationId:runner.PID,credentialIssuer:"https://ci/issuer/minimum-preauth",authorizationServer:"https://ci/issuer/minimum-preauth",grant:"authorization_code",advertisedGrants:["authorization_code",pre]};
  assert.equal(runner.judgeMinimumIssuance(paired,"https://ci",{credentials:[{credential:"issued"}],issuanceContext:pairedContext}),"pass");
  assert.equal(runner.judgeMinimumIssuance(paired,"https://ci",{credentials:[{credential:"issued"}],issuanceContext:{...pairedContext,advertisedGrants:["authorization_code"]}}),"fail");
  const selected = runner.minimumCases.find(c => c.id === "OPT-VCI-002");
  const selectedContext = {configurationId:runner.PID,credentialIssuer:"https://ci/issuer/multiple-as",authorizationServer:"https://ci/issuer/multiple-as-second",grant:"authorization_code",advertisedGrants:["authorization_code",pre]};
  assert.equal(runner.judgeMinimumIssuance(selected,"https://ci",{credentials:[{credential:"issued"}],issuanceContext:selectedContext}),"pass");
  assert.equal(runner.judgeMinimumIssuance(selected,"https://ci",{credentials:[{credential:"issued"}],issuanceContext:{...selectedContext,authorizationServer:"https://ci/issuer/multiple-as"}}),"fail");
});

it("fault probes cannot be enabled implicitly or mutate a valid request", async () => {
  const { tokenProbe, tokenObservation } = await import("../wallet-client/src/lib/preAuthorizedToken.js");
  const valid = Object.freeze({tx_code:"1234",client_id:"wallet"});
  assert.throws(() => tokenProbe(valid,"missing-tx-code",false));
  assert.throws(() => tokenProbe(valid,["wrong-tx-code"],true));
  assert.throws(() => tokenProbe({}, "wrong-tx-code",true));
  assert.deepEqual(tokenProbe(valid,"missing-tx-code",true),{client_id:"wallet"});
  assert.deepEqual(tokenProbe(valid,"wrong-tx-code",true),{tx_code:"2234",client_id:"wallet"});
  assert.equal(tokenObservation(400,'{"error":"invalid_grant"}').outcome,"rejected");
  assert.equal(tokenObservation(500,'{"error":"invalid_grant"}').outcome,"error");
  assert.equal(tokenObservation(200,'{"access_token":"secret"}').outcome,"accepted");
  assert.equal(tokenObservation(400,'{"access_token":"secret","error":"invalid_grant"}').outcome,"accepted");
});

it("scores only correlated VP rejection events, never a generic wallet error", () => {
  const entry = runner.presentationCases.find(c => c.id === "NEG-VP-003");
  const observation = {actor:"wallet",stage:"request",session:"s",rule:"missing-verifier-info",outcome:"rejected"};
  const judge = (body,control="pass") => runner.judgeWalletRejection(entry,body,"s","r",control);
  assert.equal(judge({status:"ok"}),"fail");
  assert.equal(judge({error:"server_error"}),"inconclusive");
  assert.equal(judge({state:{status:"failed",observation}}),"pass");
  assert.equal(judge({state:{status:"failed",observation}},"fail"),"error");
  assert.equal(judge({state:{status:"failed",observation:{...observation,session:"stale"}}}),"inconclusive");
  assert.equal(runner.caseRequest(entry,"s").get("fault"),"missing-verifier-info");
});

it("selects the bypass-PAR probe only with its authorization-code control when faults are enabled", () => {
  const bypass = runner.tokenCases.find(c => c.id === "NEG-ISS-004");
  assert.equal(bypass.fault, "bypass-par");
  assert.equal(bypass.stage, "authorization");
  assert.equal(bypass.error, "invalid_request");
  assert.deepEqual(runner.selectCases(["NEG-ISS-004"], { trust: false, faults: true }).map(c => c.id), ["VCI-001", "NEG-ISS-004"]);
  assert.throws(() => runner.selectCases(["NEG-ISS-004"], { trust: false, faults: false }));
  const expected = { run: "r", id: "NEG-ISS-004", session: "s", attempt: 1, actor: "issuer", stage: "authorization", rule: "bypass-par", error: "invalid_request" };
  const rejection = { ...expected, outcome: "rejected" };
  assert.equal(runner.judgeRejection(expected, "pass", [rejection]), "pass");
  assert.equal(runner.judgeRejection(expected, "pass", [{ ...rejection, outcome: "accepted" }]), "fail");
  assert.equal(runner.judgeRejection(expected, "fail", [rejection]), "error");
});

it("scores a minimum presentation only when the response keeps requested disclosures", () => {
  const entry = runner.presentationCases.find(c => c.id === "MIN-VER-001");
  assert.equal(entry.walletProfile, "minimum");
  assert.equal(entry.kind, "present");
  assert.equal(runner.issuerCases.some(c => c.id === "MIN-VER-001"), false);
  assert.deepEqual(runner.selectCases(["MIN-VER-001"], { trust: true, faults: false }).map(c => c.id), ["VCI-001", "VP-002", "MIN-VER-001"]);
  assert.throws(() => runner.selectCases(["MIN-VER-001"], { trust: false, faults: true }));
  const context = { minimum: true, requested: 1, presented: 1, withheld: 2, unrequested: 0 };
  assert.equal(runner.judgeMinimumPresentation({ presentationContext: context }), "pass");
  assert.equal(runner.judgeMinimumPresentation({ presentationContext: { ...context, requested: 0, presented: 0 } }), "pass");
  assert.equal(runner.judgeMinimumPresentation({ presentationContext: { ...context, unrequested: 1 } }), "fail");
  assert.equal(runner.judgeMinimumPresentation({ presentationContext: { ...context, minimum: false } }), "fail");
  assert.equal(runner.judgeMinimumPresentation({ presentationContext: { ...context, withheld: 1.5 } }), "fail");
  assert.equal(runner.judgeMinimumPresentation({}), "error");
});

it("selects a verifier proof fault only in a trust run after the signed presentation control", () => {
  const nonce = runner.verifierCases.find(c => c.id === "NEG-VER-001");
  const signature = runner.verifierCases.find(c => c.id === "NEG-VER-002");
  assert.equal(nonce.fault, "wrong-proof-nonce");
  assert.equal(nonce.actor, "verifier");
  assert.equal(nonce.stage, "response");
  assert.equal(nonce.error, "invalid_nonce");
  assert.equal(signature.error, "invalid_key_binding_jwt");
  assert.deepEqual(runner.selectCases(["NEG-VER-001"], { trust: true, faults: true }).map(c => c.id), ["VCI-001", "VP-002", "NEG-VER-001"]);
  assert.throws(() => runner.selectCases(["NEG-VER-001"], { trust: true, faults: false }));
  assert.throws(() => runner.selectCases(["NEG-VER-001"], { trust: false, faults: true }));
});

it("selecting a negative presentation includes fresh PID and signed control first", () => {
  const ids = runner.selectCases(["NEG-VP-002"],{trust:true,faults:true}).map(c => c.id);
  assert.deepEqual(ids,["VCI-001","VP-002","NEG-VP-002"]);
  assert.throws(() => runner.selectCases(["NEG-VP-002"],{trust:true,faults:false}));
  assert.throws(() => runner.selectCases(["MIN-VP-001"],{trust:false,faults:true}));
});

it("validates producer offer faults without treating wallet rejection as evidence", () => {
  const issuer = "https://example.test/issuer/multiple-as";
  const servers = ["https://example.test/issuer/multiple-as-first", "https://example.test/issuer/multiple-as-second"];
  const metadata = { credential_issuer: issuer, authorization_servers: servers };
  const offer = {credential_issuer: issuer, credential_configuration_ids:[runner.PID], grants:{authorization_code:{issuer_state:"s",authorization_server:servers[1]}}};
  assert.equal(runner.judgeProducerOffer("grant-as-missing", metadata, {...offer,grants:{authorization_code:{issuer_state:"s"}}}), "pass");
  assert.equal(runner.judgeProducerOffer("grant-as-outside-list", metadata, {...offer,grants:{authorization_code:{issuer_state:"s",authorization_server:"https://unlisted.invalid"}}}), "pass");
  assert.equal(runner.judgeProducerOffer("grant-as-missing", metadata, offer), "fail");
  assert.equal(runner.judgeProducerOffer("grant-authorization-server", {...metadata,authorization_servers:[servers[0]]}, {...offer,grants:{authorization_code:{issuer_state:"s",authorization_server:servers[0]}}}), "pass");
  assert.equal(runner.judgeProducerOffer("grant-authorization-server", {...metadata,authorization_servers:[issuer]}, {...offer,grants:{authorization_code:{issuer_state:"s",authorization_server:issuer}}}), "fail");
  assert.equal(runner.judgeProducerOffer("grant-as-outside-list", {...metadata,authorization_servers:[issuer,servers[1]]}, offer), "fail");
  assert.equal(runner.judgeProducerOffer("grant-as-missing", null, offer), "inconclusive");
});

it("rejects malformed producer evidence that only happens to contain the named fault", () => {
  const issuer = "https://example.test/issuer/multiple-as";
  const metadata = {credential_issuer:issuer, authorization_servers:["https://example.test/issuer/multiple-as-first","https://example.test/issuer/multiple-as-second"]};
  const offer = {credential_issuer:issuer, credential_configuration_ids:[runner.PID], grants:{authorization_code:{issuer_state:"s"}}};
  assert.equal(runner.judgeProducerOffer("grant-as-missing", metadata, {...offer, grants:{authorization_code:{}}}),"fail");
  assert.equal(runner.judgeProducerOffer("grant-as-missing", metadata, {...offer, credential_configuration_ids:[runner.PID,"extra"]}),"fail");
  assert.equal(runner.judgeProducerOffer("grant-as-missing", {...metadata,authorization_servers:[issuer,issuer]}, offer),"fail");
});
