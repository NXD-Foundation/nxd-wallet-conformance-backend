import { expect } from "chai";
import { preparePreShipMetadataSigningMaterial } from "../scripts/preShipItbMaterial.js";

describe("pre-ship metadata signing", () => {
  it("fails on an unavailable WRPAC key instead of building a legacy bundle", () => {
    const old = process.env.TRUST_WRPAC_KEY_PATH;
    try {
      process.env.TRUST_WRPAC_KEY_PATH = "certs/missing-wrpac.key";
      expect(() => preparePreShipMetadataSigningMaterial()).to.throw("WRPAC certificate is unavailable");
    } finally {
      if (old === undefined) delete process.env.TRUST_WRPAC_KEY_PATH;
      else process.env.TRUST_WRPAC_KEY_PATH = old;
    }
  });
});
