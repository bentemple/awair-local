/* Dependency-free behavior check for settings readback and edited-field protection. */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const control = (name, tagName, value, options = []) => ({
  dataset: { settingField: name }, tagName, value, options
});
const mode = control("mode", "SELECT", "manual", [
  { value: "manual" }, { value: "auto" }, { value: "sleep" }
]);
const brightness = control("brightness", "INPUT", "50");
const listeners = {};
const form = {
  dataset: { settingsRoute: "led" },
  addEventListener: (name, callback) => { listeners[name] = callback; },
  querySelectorAll: () => [mode, brightness]
};
const summary = { textContent: "", classList: { add() {}, remove() {} } };
const version = { textContent: "1.4.1" };
const hash = { textContent: "not reported" };
let finishFetch;
const context = {
  document: {
    getElementById: (id) => ({
      "device-refresh-status": null,
      "device-settings-current": summary,
      "reported-firmware-version": version,
      "reported-firmware-hash": hash
    })[id] || null,
    querySelector: () => ({ dataset: { settingsDevice: "424242" } }),
    querySelectorAll: () => [form],
    addEventListener() {}
  },
  fetch: () => new Promise((resolve) => { finishFetch = resolve; }),
  window: { setTimeout() {} },
  URLSearchParams,
  FormData,
  HTMLFormElement: class HTMLFormElement {},
  DOMParser: class DOMParser {}
};
vm.runInNewContext(fs.readFileSync("server/admin.js", "utf8"), context);

async function checkDashboardRefresh() {
  let refresh;
  const status = { textContent: "", };
  const row = {
    dataset: { device: "424242" },
    cells: Array.from({ length: 8 }, (_, index) => ({ innerHTML: `old-${index}` }))
  };
  const updated = {
    cells: Array.from({ length: 8 }, (_, index) => ({ innerHTML: `new-${index}` }))
  };
  const page = { getElementById: () => status, querySelector: () => updated };
  const dashboardContext = {
    document: {
      getElementById: (id) => id === "device-refresh-status" ? status : null,
      querySelectorAll: () => [row],
      addEventListener() {}
    },
    fetch: async () => ({ ok: true, text: async () => "dashboard" }),
    DOMParser: class { parseFromString() { return page; } },
    window: { setTimeout: (callback, delay) => { refresh = callback; assert.equal(delay, 30000); } }
  };
  vm.runInNewContext(fs.readFileSync("server/admin.js", "utf8"), dashboardContext);
  await refresh();
  assert.deepEqual(row.cells.map((cell) => cell.innerHTML), [
    "old-0", "old-1", "new-2", "new-3", "new-4", "new-5", "new-6", "old-7"
  ]);
  assert.equal(status.textContent, "Device status refreshes every 30 seconds.");
}

async function run() {
  await checkDashboardRefresh();
  brightness.value = "83";
  listeners.input({ target: brightness });
  finishFetch({ ok: true, json: async () => ({
    settings: { led: { mode: "auto", brightness: 47 } },
    firmware_version: "1.6.1+local.abcdef12", firmware_hash: "abcdef12"
  }) });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(mode.value, "auto");
  assert.equal(brightness.value, "83");
  assert.equal(version.textContent, "1.6.1+local.abcdef12");
  assert.equal(hash.textContent, "abcdef12");

  const refresh = context.window.refreshDeviceSettings;
  const next = refresh();
  finishFetch({ ok: true, json: async () => ({
    settings: { led: { mode: "sleep", brightness: 20 } }, firmware_version: "1.4.1",
    notes: ["Send the selected time zone to save the correction."]
  }) });
  await next;
  assert.equal(mode.value, "sleep");
  assert.equal(brightness.value, "83");
  assert.equal(hash.textContent, "not reported");
  assert.match(summary.textContent, /Send the selected time zone to save the correction\./);
}

run().catch((error) => { console.error(error); process.exitCode = 1; });
