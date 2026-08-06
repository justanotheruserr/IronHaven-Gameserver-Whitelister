const state = {
  captchaId: null,
  expiresAt: null,
  countdownTimer: null,
};

const form = document.querySelector("#whitelist-form");
const message = document.querySelector("#form-message");
const captchaFrame = document.querySelector("#captcha-frame");
const captchaInput = document.querySelector("#captcha-answer");
const submitButton = document.querySelector("#submit-button");
const receipt = document.querySelector("#access-receipt");

function setMessage(text = "", type = "error") {
  message.textContent = text;
  message.className = `form-message ${type === "success" ? "success" : ""}`;
}

function formatDuration(minutes) {
  if (minutes < 60) return `${minutes} minute${minutes === 1 ? "" : "s"}`;
  if (minutes % 60 === 0) {
    const hours = minutes / 60;
    return `${hours} hour${hours === 1 ? "" : "s"}`;
  }
  return `${Math.floor(minutes / 60)}h ${minutes % 60}m`;
}

function applySettings(settings) {
  document.title = `${settings.serverName} | Server whitelist`;
  document.documentElement.style.setProperty("--accent", settings.primaryColor);
  document.querySelectorAll("[data-setting='serverName']").forEach((node) => { node.textContent = settings.serverName; });
  document.querySelectorAll("[data-setting='statusLabel']").forEach((node) => { node.textContent = settings.statusLabel; });
  document.querySelectorAll("[data-setting='headline']").forEach((node) => { node.textContent = settings.headline; });
  document.querySelectorAll("[data-setting='body']").forEach((node) => { node.textContent = settings.body; });
  document.querySelectorAll("[data-setting='footer']").forEach((node) => { node.textContent = settings.footer; });
  document.querySelector("#duration-label").textContent = formatDuration(settings.durationMinutes);

  const existingLogo = document.querySelector(".brand > img");
  if (settings.logoUrl) {
    const image = existingLogo || document.createElement("img");
    image.src = settings.logoUrl;
    image.alt = "";
    image.className = "brand-logo";
    const mark = document.querySelector(".brand > .brand-mark");
    if (mark) mark.replaceWith(image);
  } else if (existingLogo) {
    existingLogo.remove();
  }

  submitButton.disabled = !settings.enabled;
  submitButton.querySelector("span").textContent = settings.enabled ? "Whitelist this IP" : "Requests paused";
}

function startCountdown(expiresAt) {
  clearInterval(state.countdownTimer);
  state.expiresAt = expiresAt;
  const output = document.querySelector("#receipt-countdown");
  const update = () => {
    const remaining = Math.max(0, state.expiresAt - Date.now());
    const hours = Math.floor(remaining / 3_600_000);
    const minutes = Math.floor((remaining % 3_600_000) / 60_000);
    const seconds = Math.floor((remaining % 60_000) / 1000);
    output.textContent = [hours, minutes, seconds].map((part) => String(part).padStart(2, "0")).join(":");
    if (!remaining) clearInterval(state.countdownTimer);
  };
  update();
  state.countdownTimer = setInterval(update, 1000);
}

function showReceipt(active, ip) {
  document.querySelector("#receipt-ip").textContent = ip;
  receipt.hidden = false;
  startCountdown(active.expires_at || active.expiresAt);
}

async function loadPublicState() {
  try {
    const response = await fetch("/api/public", { headers: { Accept: "application/json" } });
    if (!response.ok) throw new Error("Gateway state is unavailable.");
    const data = await response.json();
    applySettings(data.settings);
    document.querySelector("#detected-ip").textContent = data.visitor.ip;
    if (data.visitor.blocked) {
      submitButton.disabled = true;
      submitButton.querySelector("span").textContent = "IP address blocked";
      captchaFrame.textContent = "Access unavailable";
      setMessage("This IP address is blocked from requesting server access.");
    } else if (data.visitor.active) {
      showReceipt(data.visitor.active, data.visitor.ip);
    }
    return data;
  } catch (error) {
    document.querySelector("#detected-ip").textContent = "Unavailable";
    setMessage(error.message);
  }
}

async function loadCaptcha() {
  state.captchaId = null;
  captchaInput.value = "";
  captchaFrame.innerHTML = '<div class="captcha-loading"><span></span><span></span><span></span></div>';
  try {
    const response = await fetch("/api/captcha", { method: "POST", headers: { Accept: "application/json" } });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Could not create a security sequence.");
    state.captchaId = data.id;
    const image = new Image();
    image.src = data.image;
    image.alt = "Five digit security sequence";
    captchaFrame.replaceChildren(image);
  } catch (error) {
    captchaFrame.textContent = "Sequence unavailable";
    setMessage(error.message);
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  setMessage();
  if (!form.reportValidity()) return;
  if (!state.captchaId) return setMessage("Load a security sequence first.");

  const values = new FormData(form);
  submitButton.disabled = true;
  submitButton.querySelector("span").textContent = "Opening route…";
  try {
    const response = await fetch("/api/whitelist", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        nickname: values.get("nickname"),
        captchaId: state.captchaId,
        captchaAnswer: values.get("captchaAnswer"),
        website: values.get("website"),
      }),
    });
    const data = await response.json();
    if (!response.ok) {
      if (response.status === 409 && data.active) {
        showReceipt(data.active, document.querySelector("#detected-ip").textContent);
        return;
      }
      throw new Error(data.error || "The route could not be opened.");
    }
    setMessage(data.message, "success");
    showReceipt(data.whitelist, data.whitelist.ip);
  } catch (error) {
    setMessage(error.message);
    await loadCaptcha();
  } finally {
    submitButton.disabled = false;
    submitButton.querySelector("span").textContent = "Whitelist this IP";
  }
});

document.querySelector("#refresh-captcha").addEventListener("click", () => {
  setMessage();
  loadCaptcha();
});

document.querySelector("#receipt-reset").addEventListener("click", () => {
  receipt.hidden = true;
});

async function initialize() {
  const data = await loadPublicState();
  if (!data?.visitor.blocked) await loadCaptcha();
}

initialize();
