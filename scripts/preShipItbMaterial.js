import { loadWrpacSigningMaterial } from "../utils/cryptoUtils.js";

// Check local signing material before spawning the issuer. The child inherits
// the same WRPAC configuration directly, without copying private keys.
export function preparePreShipMetadataSigningMaterial() {
  loadWrpacSigningMaterial();
}
