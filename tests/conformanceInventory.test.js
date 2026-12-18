import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { CASES, minimumCases, producerCases, issuerCases, tokenCases, presentationCases } from "../scripts/preShipItbCases.js";

describe("Conformance inventory", () => {
  it("maps full and reduced cases, preserving historical classification", async () => {
    const { inventory, validateInventory, coverage } = await import("../scripts/interopInventory.js");
    const plan = readFileSync("docs/itb-minimum-profile-and-negative-tests-plan.md","utf8");
    const ids = [...plan.matchAll(/^\| ((?:MIN|NEG|OPT)-[A-Z]+-\d+) /gm)].map(m => m[1]);
    const records = [...CASES,...minimumCases,...producerCases,...issuerCases,...tokenCases,...presentationCases];
    validateInventory(inventory, records);
    assert.deepEqual(tokenCases.map(c => c.error),["invalid_grant","invalid_request","invalid_client"]);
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
  assert.deepEqual(report.coverage, coverage((await import("../scripts/interopInventory.js")).inventory));
});
