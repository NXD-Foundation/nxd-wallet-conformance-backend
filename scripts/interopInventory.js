import inventory from "../docs/conformance/inventory.json" with { type: "json" };
export { inventory };

export function validateInventory(data, records) {
  const cases = new Map(data.cases.map(c => [c.id, c]));
  if (!data.revision || cases.size !== data.cases.length) throw new Error("Missing revision or duplicate ID");
  const local = new Set(records.map(c => c.id));
  const faults = new Set();
  for (const c of data.cases) {
    const rule = data.requirements[c.requirement];
    if (!c.id || !c.suite || !["issuer","wallet","verifier"].includes(c.role) ||
        !rule?.section || !data.versions[rule.spec] || !c.evidence || !c.classification ||
        !["MUST","MUST NOT","SHOULD","MAY","historical"].includes(rule.level) ||
        !rule.role || !rule.wire || !rule.decision ||
        !["success","reject","invalid-offer"].includes(c.expected)) {
      throw new Error("Incomplete conformance entry " + c.id);
    }
    if (c.local !== local.delete(c.id)) throw new Error("Runner mismatch " + c.id);
    if (c.control && (cases.get(c.control)?.expected !== "success" || c.control === c.id)) {
      throw new Error("Invalid control " + c.id);
    }
    if (c.local && c.expected === "reject") {
      const name = c.requestFault || c.fault || c.vendorFault;
      if (!c.control || !name || faults.has(name)) throw new Error("Invalid fault " + c.id);
      if (c.fault && !/^invalid_(request|grant|client)$/.test(c.error)) throw new Error("Invalid token error " + c.id);
      if (c.vendorFault && !c.error) throw new Error("Invalid verifier error " + c.id);
      faults.add(name);
    }
  }
  if (local.size) throw new Error("Unmapped cases: " + [...local].join(", "));
}

export function coverage(data) {
  const count = key => data.cases.filter(c => c[key]).length;
  const ids = (predicate) => data.cases.filter(predicate).map(c => c.id);
  return { revision: data.revision, total: data.cases.length, local: count("local"),
    catalog: count("catalog"), pending: ids(c => !c.local && !c.catalog),
    missingCatalog: ids(c => !c.catalog), missingLocal: ids(c => !c.local),
    roles: Object.fromEntries(["issuer", "wallet", "verifier"].map(role => [role,
      data.cases.filter(c => c.role === role).map(({ id, local, catalog, producerFixture, classification }) =>
        ({ id, local: !!local, catalog: !!catalog, producerFixture: !!producerFixture, classification }))])) };
}
