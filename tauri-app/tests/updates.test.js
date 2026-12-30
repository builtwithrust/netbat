import test from "node:test";
import assert from "node:assert";
import { view } from "../ui/updates.js";

const status = { check: "weekly", install: "manual", checkedAt: 0, found: null, busy: null, message: null, failed: false };

test("nothing found: no offer, and says it never checked", () => {
  const v = view(status, "NetBat");
  assert.equal(v.offer, "");
  assert.equal(v.checked, "Not checked yet");
  assert.equal(v.idle, true);
});

test("a new version is offered by name, and marked on the button that leads here", () => {
  const v = view({ ...status, found: "0.1.4", checkedAt: 1798104395 }, "NetBat");
  assert.equal(v.offer, "NetBat 0.1.4 is available.");
  assert.match(v.checked, /^Last checked .*2026/);
});

test("while busy nothing else can be started and the offer steps aside", () => {
  const v = view({ ...status, found: "0.1.4", busy: "Downloading the update…" }, "NetBat");
  assert.equal(v.idle, false);
  assert.equal(v.offer, "");
  assert.equal(v.message, "Downloading the update…");
});

test("how to install only matters when it checks", () => {
  assert.equal(view({ ...status, check: "never" }, "NetBat").showInstall, false);
  assert.equal(view({ ...status, install: "auto" }, "NetBat").showNote, true);
  assert.equal(view({ ...status, check: "never", install: "auto" }, "NetBat").showNote, false);
});
