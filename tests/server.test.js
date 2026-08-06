import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import test from "node:test";

function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = http.createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

async function waitForServer(baseUrl, process) {
  for (let attempt = 0; attempt < 60; attempt += 1) {
    if (process.exitCode !== null) throw new Error(`Server exited with code ${process.exitCode}`);
    try {
      const response = await fetch(`${baseUrl}/health`);
      if (response.ok) return;
    } catch {}
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error("Server did not become ready");
}

async function json(baseUrl, route, options = {}) {
  const response = await fetch(`${baseUrl}${route}`, options);
  const body = response.status === 204 ? null : await response.json();
  return { response, body };
}

test("public whitelist and admin lifecycle", async (t) => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "gatekeeper-test-"));
  const firewallLogPath = path.join(dataDir, "pfirewall.log");
  fs.writeFileSync(firewallLogPath, [
    "#Version: 1.5",
    "#Fields: date time action protocol src-ip dst-ip src-port dst-port size application path",
    "2026-08-07 12:00:00 DROP TCP 203.0.113.10 10.0.0.5 51514 25565 60 C:\\Games\\java.exe RECEIVE",
    "2026-08-07 12:01:00 ALLOW UDP 198.51.100.8 10.0.0.5 53000 27015 72 C:\\Games\\server.exe RECEIVE",
    "",
  ].join("\n"));
  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const child = spawn(process.execPath, [path.resolve("server.js")], {
    cwd: path.resolve("."),
    env: {
      ...process.env,
      PORT: String(port),
      DATA_DIR: dataDir,
      NODE_ENV: "test",
      CAPTCHA_TEST_ANSWER: "12345",
      CAPTCHA_SECRET: "test-captcha-secret-with-enough-entropy",
      ADMIN_USERNAME: "admin",
      ADMIN_PASSWORD: "this-is-a-test-password",
      FIREWALL_MODE: "dry-run",
      FIREWALL_LOG_SOURCE: "file",
      FIREWALL_LOG_PATH: firewallLogPath,
    },
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  });
  let stderr = "";
  child.stderr.on("data", (chunk) => { stderr += chunk; });
  t.after(async () => {
    if (child.exitCode === null) {
      const exited = new Promise((resolve) => child.once("exit", resolve));
      child.kill();
      await exited;
    }
    fs.rmSync(dataDir, { recursive: true, force: true });
  });

  await waitForServer(baseUrl, child);

  const health = await json(baseUrl, "/health");
  assert.equal(health.response.status, 200);
  assert.equal(health.body.firewallMode, "dry-run");
  assert.ok(fs.existsSync(path.join(dataDir, "whitelister.db")));

  const publicState = await json(baseUrl, "/api/public");
  assert.equal(publicState.body.settings.serverName, "Ironhaven");
  assert.equal(publicState.body.visitor.active, null);

  const captcha = await json(baseUrl, "/api/captcha", { method: "POST" });
  assert.equal(captcha.response.status, 200);
  assert.match(captcha.body.image, /^data:image\/png;base64,/);

  const whitelist = await json(baseUrl, "/api/whitelist", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ nickname: "TestPlayer", captchaId: captcha.body.id, captchaAnswer: "12345" }),
  });
  assert.equal(whitelist.response.status, 201, JSON.stringify(whitelist.body));
  assert.equal(whitelist.body.whitelist.ip, "127.0.0.1");

  const reusedCaptcha = await json(baseUrl, "/api/whitelist", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ nickname: "TestPlayer", captchaId: captcha.body.id, captchaAnswer: "12345" }),
  });
  assert.equal(reusedCaptcha.response.status, 400);

  const login = await json(baseUrl, "/api/admin/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: "admin", password: "this-is-a-test-password" }),
  });
  assert.equal(login.response.status, 200, stderr);
  const cookie = login.response.headers.get("set-cookie").split(";")[0];
  const adminHeaders = {
    Cookie: cookie,
    "x-csrf-token": login.body.csrfToken,
    "Content-Type": "application/json",
  };

  const overview = await json(baseUrl, "/api/admin/overview", { headers: { Cookie: cookie } });
  assert.equal(overview.body.stats.active, 1);
  assert.equal(overview.body.whitelists[0].nickname, "TestPlayer");
  assert.equal(overview.body.stats.whitelisterEnabled, true);
  assert.equal(overview.body.stats.blacklisted, 0);

  const logSearch = await json(baseUrl, "/api/admin/firewall-logs?port=25565&ip=203.0.113.10&application=java", {
    headers: { Cookie: cookie },
  });
  assert.equal(logSearch.response.status, 200);
  assert.equal(logSearch.body.meta.available, true);
  assert.equal(logSearch.body.stats.matched, 1);
  assert.equal(logSearch.body.entries[0].application, "java.exe");
  assert.match(logSearch.body.entries[0].summary, /Blocked TCP traffic/);

  const blacklist = await json(baseUrl, "/api/admin/blacklist", {
    method: "POST",
    headers: adminHeaders,
    body: JSON.stringify({ ip: "127.0.0.1", note: "Integration test" }),
  });
  assert.equal(blacklist.response.status, 201);
  assert.equal(blacklist.body.revoked, 1);

  const blockedState = await json(baseUrl, "/api/public");
  assert.equal(blockedState.body.visitor.blocked, true);
  const blockedCaptcha = await json(baseUrl, "/api/captcha", { method: "POST" });
  assert.equal(blockedCaptcha.response.status, 403);

  const removeBlacklist = await json(baseUrl, `/api/admin/blacklist/${blacklist.body.entry.id}`, {
    method: "DELETE",
    headers: adminHeaders,
  });
  assert.equal(removeBlacklist.response.status, 204);

  const ipv6Blacklist = await json(baseUrl, "/api/admin/blacklist", {
    method: "POST",
    headers: adminHeaders,
    body: JSON.stringify({ ip: "2001:0db8:0000:0000:0000:0000:0000:0001", note: "IPv6 normalization" }),
  });
  assert.equal(ipv6Blacklist.body.entry.ip, "2001:db8::1");
  await json(baseUrl, `/api/admin/blacklist/${ipv6Blacklist.body.entry.id}`, {
    method: "DELETE",
    headers: adminHeaders,
  });

  const settings = await json(baseUrl, "/api/admin/settings", {
    method: "PUT",
    headers: adminHeaders,
    body: JSON.stringify({ headline: "A new gate opens", whitelist_duration_minutes: 90, whitelisting_enabled: false }),
  });
  assert.equal(settings.response.status, 200);
  assert.equal(settings.body.settings.headline, "A new gate opens");
  assert.equal(settings.body.settings.whitelisting_enabled, "false");

  const pausedCaptcha = await json(baseUrl, "/api/captcha", { method: "POST" });
  assert.equal(pausedCaptcha.response.status, 200);
  const pausedRequest = await json(baseUrl, "/api/whitelist", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ nickname: "PausedPlayer", captchaId: pausedCaptcha.body.id, captchaAnswer: "12345" }),
  });
  assert.equal(pausedRequest.response.status, 503);

  const enable = await json(baseUrl, "/api/admin/settings", {
    method: "PUT",
    headers: adminHeaders,
    body: JSON.stringify({ whitelisting_enabled: true }),
  });
  assert.equal(enable.body.settings.whitelisting_enabled, "true");

  const secondWhitelist = await json(baseUrl, "/api/whitelist", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ nickname: "SecondPlayer", captchaId: pausedCaptcha.body.id, captchaAnswer: "12345" }),
  });
  assert.equal(secondWhitelist.response.status, 201, JSON.stringify(secondWhitelist.body));

  const clear = await json(baseUrl, "/api/admin/whitelists/clear", {
    method: "POST",
    headers: adminHeaders,
    body: JSON.stringify({ confirmation: "CLEAR ALL" }),
  });
  assert.equal(clear.response.status, 200);
  assert.equal(clear.body.removed, 1);

  const finalOverview = await json(baseUrl, "/api/admin/overview", { headers: { Cookie: cookie } });
  assert.equal(finalOverview.body.stats.active, 0);
  assert.equal(finalOverview.body.stats.blacklisted, 0);
});
