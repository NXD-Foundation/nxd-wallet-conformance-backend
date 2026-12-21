import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { CASES, minimumCases, producerCases, issuerCases, tokenCases, presentationCases, verifierCases } from "../scripts/preShipItbCases.js";

describe("Conformance inventory", () => {
  it("maps full and reduced cases, preserving historical classification", async () => {
    const { inventory, validateInventory, coverage } = await import("../scripts/interopInventory.js");
    const plan = readFileSync("docs/itb-minimum-profile-and-negative-tests-plan.md","utf8");
    const ids = [...plan.matchAll(/^\| ((?:MIN|NEG|OPT)-[A-Z]+-\d+) /gm)].map(m => m[1]);
    const records = [...CASES,...minimumCases,...producerCases,...issuerCases,...tokenCases,...presentationCases,...verifierCases];
    validateInventory(inventory, records);
    assert.deepEqual(tokenCases.map(c => c.error),["invalid_grant","invalid_request","invalid_client","invalid_request"]);
    const wrong = structuredClone(inventory);
    wrong.cases.find(c => c.fault).error = "Issuer returns invalid_grant";
    assert.throws(() => validateInventory(wrong, records));
    for (const id of ids) assert.ok(inventory.cases.some(c => c.id === id),id);
    assert.equal(coverage(inventory).local, records.length);
    assert.equal(inventory.cases.find(c => c.id === "VCI-006").classification,"historical");
    for (const patch of [{id:"VCI-007"}, {control:"absent"}, {requirement:"unknown"}, {role:""}]) {
      const bad = structuredClone(inventory);
      Object.assign(bad.cases[0],patch);
      assert.throws(() => validateInventory(bad,records));
    }
    assert.throws(() => validateInventory(inventory,[...records,{id:"new-case"}]));
  });
});

it("reports configured coverage without implying a test execution", async () => {
  const { coverage } = await import("../scripts/interopInventory.js");
  const { execFileSync } = await import("node:child_process");
  const report = JSON.parse(execFileSync(process.execPath, ["scripts/conformanceCoverage.js"], {encoding:"utf8"}));
  assert.equal(report.execution, "not-run");
  const { inventory } = await import("../scripts/interopInventory.js");
  assert.deepEqual(report.coverage, coverage(inventory));
  const neither = inventory.cases.filter(c => !c.local && !c.catalog).map(c => c.id);
  assert.deepEqual(report.coverage.pending, neither);
  assert.deepEqual(report.coverage.missingCatalog, inventory.cases.filter(c => !c.catalog).map(c => c.id));
  assert.deepEqual(report.coverage.missingLocal, inventory.cases.filter(c => !c.local).map(c => c.id));
  assert.deepEqual(report.coverage.pending, []);
  for (const id of report.coverage.pending) {
    assert.ok(report.coverage.missingCatalog.includes(id));
    assert.ok(report.coverage.missingLocal.includes(id));
  }
  assert.ok(report.coverage.missingLocal.some(id => !report.coverage.pending.includes(id)));
  assert.equal(report.coverage.missingLocal.includes("NEG-VER-001"), false);
  assert.equal(report.coverage.missingLocal.includes("NEG-ISS-004"), false);
  assert.equal(report.coverage.missingCatalog.includes("OPT-VCI-001"), false);
});
