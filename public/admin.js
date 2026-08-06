const state = {
  csrfToken: "",
  overview: null,
};

const loginView = document.querySelector("#login-view");
const adminShell = document.querySelector("#admin-shell");
const adminMessage = document.querySelector("#admin-message");

function showMessage(text = "", type = "error") {
  adminMessage.textContent = text;
  adminMessage.className = `admin-message ${type === "success" ? "success" : ""}`;
  if (text) setTimeout(() => {
    if (adminMessage.textContent === text) adminMessage.textContent = "";
  }, 6000);
}

function loginMessage(text = "", type = "error") {
  const node = document.querySelector("#login-message");
  node.textContent = text;
  node.className = `form-message ${type === "success" ? "success" : ""}`;
}

async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  headers.set("Accept", "application/json");
  if (state.csrfToken && options.method && options.method !== "GET") headers.set("x-csrf-token", state.csrfToken);
  const response = await fetch(path, { ...options, headers });
  const data = response.status === 204 ? null : await response.json().catch(() => ({}));
  if (response.status === 401) {
    showLogin();
    throw new Error(data?.error || "Admin session expired.");
  }
  if (!response.ok && response.status !== 207) throw new Error(data?.error || "Request failed.");
  return { data, status: response.status };
}

function showLogin() {
  state.csrfToken = "";
  adminShell.hidden = true;
  loginView.hidden = false;
}

function showConsole(username) {
  document.querySelector("#admin-name").textContent = username;
  loginView.hidden = true;
  adminShell.hidden = false;
}

function formatDate(value) {
  if (!value) return "-";
  return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(new Date(value));
}

function timeUntil(value) {
  if (!value) return "-";
  const diff = value - Date.now();
  if (diff <= 0) return "Elapsed";
  const minutes = Math.ceil(diff / 60_000);
  if (minutes < 60) return `${minutes}m`;
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  return rest ? `${hours}h ${rest}m` : `${hours}h`;
}

function setFormValues(form, settings) {
  for (const element of form.elements) {
    if (!element.name || !(element.name in settings)) continue;
    if (element.type === "checkbox") element.checked = settings[element.name] === "true";
    else element.value = settings[element.name];
  }
}

function updatePreview(settings) {
  document.documentElement.style.setProperty("--accent", settings.primary_color);
  document.querySelector("#preview-server-name").textContent = settings.server_name;
  document.querySelector("#preview-headline").textContent = settings.headline;
  document.querySelector("#preview-copy").textContent = settings.body;
  const previewLogo = document.querySelector("#preview-logo");
  const oldImage = previewLogo.querySelector("img");
  const mark = previewLogo.querySelector(".brand-mark");
  if (settings.logo_url) {
    const image = oldImage || document.createElement("img");
    image.src = settings.logo_url;
    image.alt = "";
    if (mark) mark.replaceWith(image);
    else if (!oldImage) previewLogo.prepend(image);
  } else if (oldImage) {
    const fallback = document.createElement("span");
    fallback.className = "brand-mark";
    fallback.innerHTML = "<span></span>";
    oldImage.replaceWith(fallback);
  }
}

function renderRows(records) {
  const body = document.querySelector("#whitelist-rows");
  const empty = document.querySelector("#whitelist-empty");
  document.querySelector("#record-count").textContent = `${records.length} RECORD${records.length === 1 ? "" : "S"}`;
  body.replaceChildren();
  empty.hidden = records.length > 0;
  for (const record of records) {
    const row = document.createElement("tr");
    const values = [
      record.nickname,
      record.ip,
      formatDate(record.createdAt),
      record.status === "active" ? timeUntil(record.expiresAt) : formatDate(record.expiresAt),
    ];
    values.forEach((value, index) => {
      const cell = document.createElement("td");
      cell.textContent = value;
      if (index === 1) cell.className = "ip-cell";
      row.append(cell);
    });
    const statusCell = document.createElement("td");
    const status = document.createElement("span");
    status.className = `status-pill status-${record.status}`;
    status.textContent = record.status.replaceAll("_", " ");
    statusCell.append(status);
    row.append(statusCell);
    const actionCell = document.createElement("td");
    if (record.status === "active") {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "table-action";
      button.dataset.revokeId = record.id;
      button.textContent = "Revoke";
      actionCell.append(button);
    }
    row.append(actionCell);
    body.append(row);
  }
}

function renderAudit(records) {
  const list = document.querySelector("#audit-list");
  list.replaceChildren();
  if (!records.length) {
    const empty = document.createElement("p");
    empty.className = "field-help";
    empty.textContent = "No audit events yet.";
    list.append(empty);
    return;
  }
  for (const record of records) {
    const row = document.createElement("div");
    row.className = "audit-row";
    const dot = document.createElement("i");
    const copy = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = record.event.replaceAll("_", " ");
    const detail = document.createElement("small");
    detail.textContent = `${record.actor} · ${record.ip}`;
    copy.append(title, detail);
    const time = document.createElement("time");
    time.dateTime = new Date(record.createdAt).toISOString();
    time.textContent = formatDate(record.createdAt);
    row.append(dot, copy, time);
    list.append(row);
  }
}

function renderOverview(data) {
  state.overview = data;
  document.querySelector("#stat-active").textContent = data.stats.active;
  document.querySelector("#stat-today").textContent = data.stats.addedToday;
  document.querySelector("#stat-expiring").textContent = data.stats.expiringSoon;
  document.querySelector("#stat-mode").textContent = data.stats.firewallMode;
  document.querySelector("#firewall-mode").textContent = data.stats.firewallMode.toUpperCase();
  document.querySelector("#mode-description").textContent = data.stats.firewallMode === "live" ? "Windows rules enabled" : "rules are simulated";
  setFormValues(document.querySelector("#content-form"), data.settings);
  setFormValues(document.querySelector("#network-form"), data.settings);
  updatePreview(data.settings);
  renderRows(data.whitelists);
  renderAudit(data.audit);
}

async function loadOverview() {
  const { data } = await api("/api/admin/overview");
  renderOverview(data);
}

async function restoreSession() {
  try {
    const { data } = await api("/api/admin/session");
    state.csrfToken = data.csrfToken;
    showConsole(data.username);
    await loadOverview();
  } catch {
    showLogin();
  }
}

document.querySelector("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = form.querySelector("button");
  button.disabled = true;
  loginMessage();
  try {
    const values = Object.fromEntries(new FormData(form));
    const { data } = await api("/api/admin/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(values),
    });
    state.csrfToken = data.csrfToken;
    showConsole(data.username);
    form.reset();
    await loadOverview();
  } catch (error) {
    loginMessage(error.message);
  } finally {
    button.disabled = false;
  }
});

document.querySelector("#logout-button").addEventListener("click", async () => {
  try {
    await api("/api/admin/logout", { method: "POST" });
  } finally {
    showLogin();
  }
});

document.querySelector("#refresh-overview").addEventListener("click", async () => {
  try {
    await loadOverview();
    showMessage("Dashboard refreshed.", "success");
  } catch (error) {
    showMessage(error.message);
  }
});

document.querySelector("#content-form").addEventListener("input", (event) => {
  if (!state.overview) return;
  const values = Object.fromEntries(new FormData(event.currentTarget));
  updatePreview({ ...state.overview.settings, ...values });
});

document.querySelector("#content-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const body = Object.fromEntries(new FormData(event.currentTarget));
    const { data } = await api("/api/admin/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    state.overview.settings = data.settings;
    updatePreview(data.settings);
    showMessage("Landing page saved.", "success");
  } catch (error) {
    showMessage(error.message);
  }
});

document.querySelector("#upload-logo").addEventListener("click", async () => {
  const input = document.querySelector("#logo-input");
  if (!input.files.length) return showMessage("Choose a logo image first.");
  const body = new FormData();
  body.append("logo", input.files[0]);
  try {
    const { data } = await api("/api/admin/logo", { method: "POST", body });
    state.overview.settings.logo_url = data.logoUrl;
    updatePreview(state.overview.settings);
    input.value = "";
    showMessage("Logo uploaded.", "success");
  } catch (error) {
    showMessage(error.message);
  }
});

document.querySelector("#network-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const values = Object.fromEntries(new FormData(form));
  values.whitelisting_enabled = form.elements.whitelisting_enabled.checked;
  values.whitelist_duration_minutes = Number(values.whitelist_duration_minutes);
  values.max_active_whitelists = Number(values.max_active_whitelists);
  try {
    const { data } = await api("/api/admin/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(values),
    });
    state.overview.settings = data.settings;
    showMessage("Network rules saved.", "success");
  } catch (error) {
    showMessage(error.message);
  }
});

document.querySelector("#whitelist-rows").addEventListener("click", async (event) => {
  const button = event.target.closest("[data-revoke-id]");
  if (!button) return;
  button.disabled = true;
  try {
    await api(`/api/admin/whitelists/${button.dataset.revokeId}/revoke`, { method: "POST" });
    await loadOverview();
    showMessage("Whitelist revoked and firewall rule removed.", "success");
  } catch (error) {
    showMessage(error.message);
    button.disabled = false;
  }
});

document.querySelector("#clear-all-button").addEventListener("click", () => {
  document.querySelector("#clear-confirm").hidden = false;
  document.querySelector("#clear-confirmation").focus();
});

document.querySelector("#cancel-clear").addEventListener("click", () => {
  document.querySelector("#clear-confirm").hidden = true;
  document.querySelector("#clear-confirmation").value = "";
});

document.querySelector("#confirm-clear").addEventListener("click", async () => {
  const confirmation = document.querySelector("#clear-confirmation").value;
  try {
    const { data, status } = await api("/api/admin/whitelists/clear", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ confirmation }),
    });
    document.querySelector("#clear-confirm").hidden = true;
    document.querySelector("#clear-confirmation").value = "";
    await loadOverview();
    if (status === 207) showMessage(`${data.removed} routes removed. ${data.failures.length} firewall rules need attention.`);
    else showMessage(`${data.removed} active whitelist${data.removed === 1 ? "" : "s"} cleared.`, "success");
  } catch (error) {
    showMessage(error.message);
  }
});

document.querySelector("#password-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  try {
    const values = Object.fromEntries(new FormData(form));
    await api("/api/admin/password", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(values),
    });
    form.reset();
    showMessage("Admin password changed.", "success");
  } catch (error) {
    showMessage(error.message);
  }
});

document.querySelectorAll(".admin-nav a").forEach((link) => {
  link.addEventListener("click", () => {
    document.querySelectorAll(".admin-nav a").forEach((item) => item.classList.remove("active"));
    link.classList.add("active");
  });
});

restoreSession();
