/* Refresh dashboard readings without replacing editable device names. */
const refreshStatus = document.getElementById("device-refresh-status");
if (refreshStatus) {
  async function refreshDevices() {
    try {
      const response = await fetch("/", { credentials: "same-origin", cache: "no-store" });
      if (!response.ok) throw new Error("Refresh failed");
      const page = new DOMParser().parseFromString(await response.text(), "text/html");
      if (!page.getElementById("device-refresh-status")) throw new Error("Dashboard unavailable");
      for (const row of document.querySelectorAll("tr[data-device]")) {
        const updated = page.querySelector(`tr[data-device='${row.dataset.device}']`);
        if (!updated) continue;
        for (const column of [2, 3, 4, 5, 6]) {
          row.cells[column].innerHTML = updated.cells[column].innerHTML;
        }
      }
      refreshStatus.textContent = "Device status refreshes every 30 seconds.";
    } catch (_) {
      refreshStatus.textContent = "Could not refresh device status. Retrying in 30 seconds.";
    } finally {
      window.setTimeout(refreshDevices, 30000);
    }
  }
  window.setTimeout(refreshDevices, 30000);
}

/* Read validated settings from the same-origin endpoint without clobbering user edits. */
const settingsSummary = document.getElementById("device-settings-current");
if (settingsSummary) {
  const deviceId = document.querySelector("[data-settings-device]")?.dataset.settingsDevice;
  const edited = new WeakSet();
  const forms = [...document.querySelectorAll("form[data-settings-route]")];
  for (const form of forms) {
    form.addEventListener("input", (event) => edited.add(event.target));
    form.addEventListener("change", (event) => edited.add(event.target));
  }

  async function loadDeviceSettings() {
    try {
      const response = await fetch(`/device/${encodeURIComponent(deviceId)}/settings`, {
        credentials: "same-origin", cache: "no-store", headers: { Accept: "application/json" }
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Settings unavailable.");
      const settings = data.settings && typeof data.settings === "object" ? data.settings : {};
      const labels = [];
      for (const form of forms) {
        const routeSettings = settings[form.dataset.settingsRoute];
        if (!routeSettings || typeof routeSettings !== "object") continue;
        for (const control of form.querySelectorAll("[data-setting-field]")) {
          const field = control.dataset.settingField;
          const value = routeSettings[field];
          if (value === undefined || value === null || edited.has(control)) continue;
          const normalized = String(value);
          if ([...(control.options || [])].some((option) => option.value === normalized) || control.tagName !== "SELECT") {
            control.value = normalized;
          }
          if (control.value === normalized) labels.push(`${form.dataset.settingsRoute} ${field}: ${normalized}`);
        }
      }
      const version = document.getElementById("reported-firmware-version");
      if (version && data.firmware_version) version.textContent = data.firmware_version;
      const hash = document.getElementById("reported-firmware-hash");
      const localHash = data.firmware_version && data.firmware_version.match(/\+local\.([0-9a-fA-F]{8})(?:\b|$)/);
      if (hash && data.firmware_version) hash.textContent = data.firmware_hash || (localHash ? localHash[1] : "not reported");
      else if (hash && data.firmware_hash) hash.textContent = data.firmware_hash;
      settingsSummary.classList.remove("err");
      settingsSummary.classList.add("muted");
      settingsSummary.textContent = data.error
        ? `Could not load current settings: ${data.error}`
        : (labels.length ? `Current settings: ${labels.join("; ")}` : "No validated current settings were reported.");
      if (!data.error && Array.isArray(data.notes)) {
        const notes = data.notes.filter((note) => typeof note === "string").join(" ");
        if (notes) settingsSummary.textContent += ` ${notes}`;
      }
    } catch (_) {
      settingsSummary.classList.remove("err");
      settingsSummary.classList.add("muted");
      settingsSummary.textContent = "Current settings could not be loaded. You can still send settings below.";
    }
  }

  loadDeviceSettings();
  window.refreshDeviceSettings = loadDeviceSettings;
}

/* Keep device settings submissions on the current page when JavaScript is available. */
document.addEventListener("submit", async (event) => {
  const form = event.target;
  if (!(form instanceof HTMLFormElement) || !form.matches("form[data-async='settings']")) return;

  event.preventDefault();
  const status = form.querySelector(".form-status");
  const button = event.submitter || form.querySelector("button[type='submit'], button:not([type])");
  const fields = new FormData(form);
  if (event.submitter && event.submitter.name) fields.append(event.submitter.name, event.submitter.value);
  const body = new URLSearchParams(fields);

  if (button) button.disabled = true;
  if (status) {
    status.classList.remove("err");
    status.classList.add("muted");
    status.textContent = "Sending…";
  }

  try {
    const response = await fetch(form.action, {
      method: form.method || "POST",
      credentials: "same-origin",
      headers: { Accept: "application/json", "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8" },
      body
    });
    let result;
    try {
      result = await response.json();
    } catch (_) {
      throw new Error(`Request failed (${response.status}).`);
    }
    if (!response.ok) throw new Error(result.error || `Request failed (${response.status}).`);
    if (status) {
      status.classList.remove("err");
      status.classList.add("muted");
      status.textContent = `${result.message || "Command sent."} ${result.delivery_note || ""}`.trim();
    }
    if (window.refreshDeviceSettings) window.refreshDeviceSettings();
  } catch (error) {
    if (status) {
      status.classList.remove("muted");
      status.classList.add("err");
      status.textContent = error.message || "Could not send command. Check the connection and try again.";
    }
  } finally {
    if (button) button.disabled = false;
  }
});
