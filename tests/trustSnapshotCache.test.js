import { expect } from "chai";
import sinon from "sinon";
import { createAuthenticatedSnapshotCache } from "../trust/snapshotCache.js";

const HOUR_MS = 60 * 60 * 1000;

function snapshot(value, nextUpdate) {
  return { value, lotl: { scheme: { nextUpdate: new Date(nextUpdate).toISOString() } }, lists: {} };
}

describe("authenticated trust snapshot cache", () => {
  let clock;
  let cache;

  beforeEach(() => {
    clock = sinon.useFakeTimers({ toFake: ["Date", "setTimeout", "clearTimeout"] });
  });

  afterEach(() => {
    cache.clear();
    clock.restore();
  });

  it("refreshes after one hour without a request and serves the warm cache while loading", async () => {
    const first = snapshot("first", 12 * HOUR_MS);
    const updated = snapshot("updated", 12 * HOUR_MS);
    let finishRefresh;
    const load = sinon.stub();
    load.onFirstCall().resolves(first);
    load.onSecondCall().returns(new Promise((resolve) => { finishRefresh = resolve; }));
    cache = createAuthenticatedSnapshotCache();

    const results = await Promise.all([cache.get("key", load), cache.get("key", load)]);
    expect(results).to.deep.equal([first, first]);
    expect(load.callCount).to.equal(1);

    await clock.tickAsync(HOUR_MS - 1);
    expect(load.callCount).to.equal(1);
    await clock.tickAsync(1);
    expect(load.callCount).to.equal(2);
    expect(await cache.get("key", load)).to.equal(first);

    finishRefresh(updated);
    await clock.tickAsync(0);
    expect(await cache.get("key", load)).to.equal(updated);
    expect(load.callCount).to.equal(2);
  });

  it("retries a failed early refresh and rejects expired evidence", async () => {
    const valid = snapshot("last-good", 120_000);
    const load = sinon.stub().rejects(new Error("offline"));
    load.onFirstCall().resolves(valid);
    cache = createAuthenticatedSnapshotCache({ refreshLeadMs: 90_000 });

    await cache.get("key", load);
    await clock.tickAsync(30_000);
    expect(load.callCount).to.equal(2);
    expect(await cache.get("key", load)).to.equal(valid);

    await clock.tickAsync(60_000);
    expect(load.callCount).to.equal(3);
    await clock.tickAsync(30_000);
    let caught;
    try {
      await cache.get("key", load);
    } catch (error) {
      caught = error;
    }
    expect(caught?.message).to.equal("offline");
  });
});
