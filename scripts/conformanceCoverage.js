import { inventory, coverage } from "./interopInventory.js";
import { CASES, minimumCases, producerCases, issuerCases, tokenCases, presentationCases } from "./preShipItbCases.js";
import { validateInventory } from "./interopInventory.js";

validateInventory(inventory, [...CASES, ...minimumCases, ...producerCases, ...issuerCases, ...tokenCases, ...presentationCases]);
process.stdout.write(JSON.stringify({ execution: "not-run", versions: inventory.versions, coverage: coverage(inventory) }, null, 2) + "\n");
