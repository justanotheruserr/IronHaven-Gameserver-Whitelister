import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";
import express from "express";
import multer from "multer";
import sharp from "sharp";

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(ROOT, "data"));
const UPLOAD_DIR = path.join(DATA_DIR, "uploads");
const DB_PATH = path.resolve(process.env.DB_PATH || path.join(DATA_DIR, "whitelister.db"));
const PORT = Number.parseInt(process.env.PORT || "8787", 10);
const FIREWALL_MODE = process.env.FIREWALL_MODE === "live" ? "live" : "dry-run";
const CAPTCHA_SECRET = process.env.CAPTCHA_SECRET || crypto.randomBytes(32).toString("hex");
const SESSION_COOKIE = "gatekeeper_session";
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;

fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
  CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS admin_accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    password_salt TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS admin_sessions (
    id TEXT PRIMARY KEY,
    admin_id INTEGER NOT NULL REFERENCES admin_accounts(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS captcha_challenges (
    id TEXT PRIMARY KEY,
    answer_hash TEXT NOT NULL,
    ip_hash TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    used INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS whitelists (
    id TEXT PRIMARY KEY,
    ip TEXT NOT NULL,
    nickname TEXT NOT NULL,
    rule_name TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('active', 'expired', 'revoked', 'firewall_error')),
    revoked_at INTEGER,
    revoked_reason TEXT
  );

  CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event TEXT NOT NULL,
    actor TEXT NOT NULL,
    ip TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );

  CREATE UNIQUE INDEX IF NOT EXISTS idx_whitelists_ip_active
  ON whitelists(ip) WHERE status = 'active';

  CREATE INDEX IF NOT EXISTS idx_whitelists_status_expires
  ON whitelists(status, expires_at);

  CREATE INDEX IF NOT EXISTS idx_audit_created
  ON audit_log(created_at DESC);
`);
db.pragma("optimize");

const defaultSettings = {
  server_name: "Ironhaven",
  status_label: "Whitelist gateway online",
  headline: "Your route into the realm",
  body: "Confirm you are human and we will open a temporary path through the server firewall for your current IP address.",
  footer: "Access is bound to this IP. Reconnect here if your address changes.",
  logo_url: "",
  primary_color: "#c9ff63",
  whitelist_duration_minutes: "120",
  game_ports: "25565",
  protocols: "TCP,UDP",
  whitelisting_enabled: "true",
  max_active_whitelists: "500",
};

const insertSetting = db.prepare("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)");
const seedSettings = db.transaction(() => {
  for (const [key, value] of Object.entries(defaultSettings)) insertSetting.run(key, value);
});
seedSettings();

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  return {
    salt,
    hash: crypto.scryptSync(password, salt, 64).toString("hex"),
  };
}

function safeEqualHex(left, right) {
  try {
    const a = Buffer.from(left, "hex");
    const b = Buffer.from(right, "hex");
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

function ensureAdmin() {
  if (db.prepare("SELECT id FROM admin_accounts LIMIT 1").get()) return;

  const username = (process.env.ADMIN_USERNAME || "admin").trim().slice(0, 64) || "admin";
  const suppliedPassword = process.env.ADMIN_PASSWORD?.trim();
  const password = suppliedPassword || crypto.randomBytes(15).toString("base64url");
  const { salt, hash } = hashPassword(password);
  const now = Date.now();
  db.prepare(`
    INSERT INTO admin_accounts (username, password_hash, password_salt, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?)
  `).run(username, hash, salt, now, now);

  if (!suppliedPassword) {
    const credentialPath = path.join(DATA_DIR, "initial-admin.txt");
    const message = [
      "Gatekeeper initial administrator credentials",
      `Username: ${username}`,
      `Password: ${password}`,
      "Change this password after your first login then delete this file.",
      "",
    ].join("\n");
    fs.writeFileSync(credentialPath, message, { encoding: "utf8", mode: 0o600 });
    console.log(`Initial admin credentials were written to ${credentialPath}`);
  }
}
ensureAdmin();

function getSettings() {
  return Object.fromEntries(db.prepare("SELECT key, value FROM settings").all().map((row) => [row.key, row.value]));
}

function audit(event, actor, ip, detail = {}) {
  db.prepare(`
    INSERT INTO audit_log (event, actor, ip, detail, created_at)
    VALUES (?, ?, ?, ?, ?)
  `).run(event, actor, ip, JSON.stringify(detail), Date.now());
}

function parseCookies(header = "") {
  const cookies = {};
  for (const chunk of header.split(";")) {
    const index = chunk.indexOf("=");
    if (index < 1) continue;
    cookies[chunk.slice(0, index).trim()] = decodeURIComponent(chunk.slice(index + 1).trim());
  }
  return cookies;
}

function normalizeIp(raw) {
  let value = String(raw || "").trim();
  if (value.startsWith("::ffff:")) value = value.slice(7);
  const zoneIndex = value.indexOf("%");
  if (zoneIndex !== -1) value = value.slice(0, zoneIndex);
  return net.isIP(value) ? value : null;
}

function requestIp(req) {
  return normalizeIp(req.ip || req.socket.remoteAddress) || "0.0.0.0";
}

function ipFingerprint(ip) {
  return crypto.createHash("sha256").update(`${CAPTCHA_SECRET}:${ip}`).digest("hex");
}

function validatePorts(value) {
  const parts = String(value).split(",").map((part) => part.trim()).filter(Boolean);
  if (!parts.length || parts.length > 32) return null;
  const normalized = [];
  for (const part of parts) {
    const match = part.match(/^(\d{1,5})(?:-(\d{1,5}))?$/);
    if (!match) return null;
    const start = Number(match[1]);
    const end = match[2] ? Number(match[2]) : start;
    if (start < 1 || end > 65535 || start > end) return null;
    normalized.push(start === end ? String(start) : `${start}-${end}`);
  }
  return normalized.join(",");
}

function validateProtocols(value) {
  const values = String(value).toUpperCase().split(",").map((item) => item.trim()).filter(Boolean);
  const unique = [...new Set(values)];
  return unique.length > 0 && unique.every((item) => item === "TCP" || item === "UDP")
    ? unique.join(",")
    : null;
}

function runFirewall(action, record) {
  if (FIREWALL_MODE !== "live") return { mode: "dry-run" };
  if (process.platform !== "win32") throw new Error("Live firewall mode requires Windows");

  const settings = getSettings();
  const result = spawnSync("powershell.exe", [
    "-NoProfile",
    "-NonInteractive",
    "-ExecutionPolicy",
    "Bypass",
    "-File",
    path.join(ROOT, "scripts", "firewall.ps1"),
    "-Action",
    action,
    "-RuleName",
    record.rule_name,
    "-RemoteAddress",
    record.ip,
    "-Ports",
    settings.game_ports,
    "-Protocols",
    settings.protocols,
  ], {
    encoding: "utf8",
    windowsHide: true,
    timeout: 15_000,
  });

  if (result.status !== 0) {
    const message = (result.stderr || result.stdout || "Firewall command failed").trim();
    throw new Error(message.slice(0, 500));
  }
  return { mode: "live" };
}

function revokeWhitelist(record, reason, actor, actorIp) {
  try {
    runFirewall("Remove", record);
    const status = reason === "duration_elapsed" ? "expired" : "revoked";
    db.prepare(`
      UPDATE whitelists
      SET status = ?, revoked_at = ?, revoked_reason = ?
      WHERE id = ? AND status = 'active'
    `).run(status, Date.now(), reason, record.id);
    audit("whitelist_removed", actor, actorIp, { id: record.id, targetIp: record.ip, reason });
    return { ok: true };
  } catch (error) {
    audit("firewall_remove_failed", actor, actorIp, {
      id: record.id,
      targetIp: record.ip,
      error: error.message,
    });
    return { ok: false, error: error.message };
  }
}

function cleanupExpired() {
  const expired = db.prepare(`
    SELECT * FROM whitelists WHERE status = 'active' AND expires_at <= ?
  `).all(Date.now());
  for (const record of expired) revokeWhitelist(record, "duration_elapsed", "system", "127.0.0.1");
  db.prepare("DELETE FROM captcha_challenges WHERE expires_at < ? OR used = 1").run(Date.now() - 60_000);
  db.prepare("DELETE FROM admin_sessions WHERE expires_at < ?").run(Date.now());
}

cleanupExpired();
const cleanupTimer = setInterval(cleanupExpired, 30_000);
cleanupTimer.unref();

const digitSegments = {
  0: ["a", "b", "c", "d", "e", "f"],
  1: ["b", "c"],
  2: ["a", "b", "g", "e", "d"],
  3: ["a", "b", "g", "c", "d"],
  4: ["f", "g", "b", "c"],
  5: ["a", "f", "g", "c", "d"],
  6: ["a", "f", "g", "e", "c", "d"],
  7: ["a", "b", "c"],
  8: ["a", "b", "c", "d", "e", "f", "g"],
  9: ["a", "b", "c", "d", "f", "g"],
};

const segmentGeometry = {
  a: [8, 3, 24, 5],
  b: [29, 8, 5, 22],
  c: [29, 35, 5, 22],
  d: [8, 57, 24, 5],
  e: [3, 35, 5, 22],
  f: [3, 8, 5, 22],
  g: [8, 30, 24, 5],
};

function renderCaptcha(answer) {
  const colors = ["#c9ff63", "#75e6ff", "#ffbd59", "#ffffff"];
  const glyphs = [...answer].map((digit, index) => {
    const x = 20 + index * 51;
    const y = crypto.randomInt(10, 23);
    const rotation = crypto.randomInt(-7, 8);
    const color = colors[crypto.randomInt(0, colors.length)];
    const segments = digitSegments[digit].map((name) => {
      const [sx, sy, width, height] = segmentGeometry[name];
      return `<rect x="${sx}" y="${sy}" width="${width}" height="${height}" rx="2.5"/>`;
    }).join("");
    return `<g transform="translate(${x} ${y}) rotate(${rotation} 19 32)" fill="${color}">${segments}</g>`;
  }).join("");
  const lines = Array.from({ length: 5 }, () => {
    const x1 = crypto.randomInt(0, 310);
    const y1 = crypto.randomInt(5, 100);
    const x2 = crypto.randomInt(0, 310);
    const y2 = crypto.randomInt(5, 100);
    return `<path d="M${x1} ${y1} Q155 ${crypto.randomInt(0, 105)} ${x2} ${y2}" fill="none" stroke="#708090" stroke-width="1.2" opacity=".55"/>`;
  }).join("");
  const dots = Array.from({ length: 28 }, () =>
    `<circle cx="${crypto.randomInt(3, 307)}" cy="${crypto.randomInt(3, 102)}" r="${crypto.randomInt(1, 3)}" fill="#607086" opacity=".55"/>`
  ).join("");
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 310 105"><rect width="310" height="105" rx="14" fill="#0c121c"/><g>${dots}${lines}${glyphs}</g></svg>`;
}

const rateBuckets = new Map();
function rateLimit(name, limit, windowMs) {
  return (req, res, next) => {
    const key = `${name}:${requestIp(req)}`;
    const now = Date.now();
    const bucket = rateBuckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
      return next();
    }
    bucket.count += 1;
    if (bucket.count > limit) {
      res.set("Retry-After", String(Math.ceil((bucket.resetAt - now) / 1000)));
      return res.status(429).json({ error: "Too many attempts. Please wait a moment." });
    }
    next();
  };
}

function requireAdmin(req, res, next) {
  const sessionId = parseCookies(req.headers.cookie)[SESSION_COOKIE];
  if (!sessionId) return res.status(401).json({ error: "Admin sign-in required." });
  const session = db.prepare(`
    SELECT s.*, a.username
    FROM admin_sessions s
    JOIN admin_accounts a ON a.id = s.admin_id
    WHERE s.id = ? AND s.expires_at > ?
  `).get(sessionId, Date.now());
  if (!session) return res.status(401).json({ error: "Admin session expired." });
  req.admin = session;
  next();
}

function requireCsrf(req, res, next) {
  const supplied = req.get("x-csrf-token") || "";
  const expected = req.admin?.csrf_token || "";
  const a = Buffer.from(supplied);
  const b = Buffer.from(expected);
  if (!a.length || a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(403).json({ error: "Security token mismatch. Refresh the admin page." });
  }
  next();
}

const upload = multer({
  storage: multer.diskStorage({
    destination: UPLOAD_DIR,
    filename: (_req, file, callback) => {
      const extensions = {
        "image/png": ".png",
        "image/jpeg": ".jpg",
        "image/webp": ".webp",
        "image/gif": ".gif",
      };
      callback(null, `logo-${crypto.randomUUID()}${extensions[file.mimetype]}`);
    },
  }),
  fileFilter: (_req, file, callback) => {
    callback(null, ["image/png", "image/jpeg", "image/webp", "image/gif"].includes(file.mimetype));
  },
  limits: { fileSize: 2 * 1024 * 1024, files: 1 },
});

const app = express();
if (process.env.TRUST_PROXY === "true") app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use((req, res, next) => {
  res.set({
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  });
  if (req.path.startsWith("/api/") || req.path === "/admin") res.set("Cache-Control", "no-store");
  next();
});
app.use(express.json({ limit: "32kb" }));
app.use("/uploads", express.static(UPLOAD_DIR, { immutable: true, maxAge: "1y" }));
app.use(express.static(path.join(ROOT, "public"), { extensions: ["html"] }));

app.get("/api/public", (req, res) => {
  cleanupExpired();
  const settings = getSettings();
  const ip = requestIp(req);
  const active = db.prepare(`
    SELECT id, created_at, expires_at FROM whitelists
    WHERE ip = ? AND status = 'active' AND expires_at > ?
  `).get(ip, Date.now());
  res.json({
    settings: {
      serverName: settings.server_name,
      statusLabel: settings.status_label,
      headline: settings.headline,
      body: settings.body,
      footer: settings.footer,
      logoUrl: settings.logo_url,
      primaryColor: settings.primary_color,
      durationMinutes: Number(settings.whitelist_duration_minutes),
      enabled: settings.whitelisting_enabled === "true",
    },
    visitor: { ip, active: active || null },
  });
});

app.post("/api/captcha", rateLimit("captcha", 12, 5 * 60_000), async (req, res) => {
  const answer = process.env.NODE_ENV === "test" && /^\d{5}$/.test(process.env.CAPTCHA_TEST_ANSWER || "")
    ? process.env.CAPTCHA_TEST_ANSWER
    : Array.from({ length: 5 }, () => crypto.randomInt(0, 10)).join("");
  const id = crypto.randomUUID();
  const now = Date.now();
  const answerHash = crypto.createHash("sha256").update(`${CAPTCHA_SECRET}:${id}:${answer}`).digest("hex");
  db.prepare(`
    INSERT INTO captcha_challenges (id, answer_hash, ip_hash, created_at, expires_at)
    VALUES (?, ?, ?, ?, ?)
  `).run(id, answerHash, ipFingerprint(requestIp(req)), now, now + 120_000);
  const png = await sharp(Buffer.from(renderCaptcha(answer))).png({ compressionLevel: 9 }).toBuffer();
  res.json({ id, image: `data:image/png;base64,${png.toString("base64")}`, expiresInSeconds: 120 });
});

app.post("/api/whitelist", rateLimit("whitelist", 8, 10 * 60_000), (req, res) => {
  cleanupExpired();
  const settings = getSettings();
  if (settings.whitelisting_enabled !== "true") {
    return res.status(503).json({ error: "Whitelisting is temporarily paused by the server administrator." });
  }
  if (req.body?.website) return res.status(400).json({ error: "Request rejected." });

  const ip = requestIp(req);
  const captchaId = String(req.body?.captchaId || "");
  const captchaAnswer = String(req.body?.captchaAnswer || "").trim();
  const nickname = String(req.body?.nickname || "Player").trim();
  if (!/^[\p{L}\p{N}_. -]{2,24}$/u.test(nickname)) {
    return res.status(400).json({ error: "Use a player name between 2 and 24 characters." });
  }

  const challenge = db.prepare("SELECT * FROM captcha_challenges WHERE id = ?").get(captchaId);
  const expectedHash = crypto.createHash("sha256").update(`${CAPTCHA_SECRET}:${captchaId}:${captchaAnswer}`).digest("hex");
  const validCaptcha = challenge
    && challenge.used === 0
    && challenge.attempts < 3
    && challenge.expires_at > Date.now()
    && challenge.ip_hash === ipFingerprint(ip)
    && safeEqualHex(challenge.answer_hash, expectedHash);
  if (!validCaptcha) {
    if (challenge) {
      db.prepare(`
        UPDATE captcha_challenges
        SET attempts = attempts + 1, used = CASE WHEN attempts >= 2 THEN 1 ELSE used END
        WHERE id = ?
      `).run(captchaId);
    }
    return res.status(400).json({ error: "That security sequence is incorrect or expired. Try a new one." });
  }
  db.prepare("UPDATE captcha_challenges SET used = 1 WHERE id = ?").run(captchaId);

  const existing = db.prepare(`
    SELECT id, created_at, expires_at FROM whitelists
    WHERE ip = ? AND status = 'active' AND expires_at > ?
  `).get(ip, Date.now());
  if (existing) return res.status(409).json({ error: "This IP is already whitelisted.", active: existing });

  const activeCount = db.prepare("SELECT COUNT(*) AS count FROM whitelists WHERE status = 'active'").get().count;
  if (activeCount >= Number(settings.max_active_whitelists)) {
    return res.status(503).json({ error: "The whitelist is currently at capacity. Please try again later." });
  }

  const duration = Math.max(1, Math.min(43_200, Number(settings.whitelist_duration_minutes)));
  const createdAt = Date.now();
  const id = crypto.randomUUID();
  const record = {
    id,
    ip,
    nickname,
    rule_name: `Gatekeeper-${id.slice(0, 12)}`,
    created_at: createdAt,
    expires_at: createdAt + duration * 60_000,
  };

  try {
    runFirewall("Add", record);
    db.prepare(`
      INSERT INTO whitelists (id, ip, nickname, rule_name, created_at, expires_at, status)
      VALUES (@id, @ip, @nickname, @rule_name, @created_at, @expires_at, 'active')
    `).run(record);
    audit("whitelist_created", nickname, ip, { id, expiresAt: record.expires_at });
    res.status(201).json({
      message: "Your IP is now whitelisted.",
      whitelist: { id, ip, createdAt, expiresAt: record.expires_at },
    });
  } catch (error) {
    db.prepare(`
      INSERT INTO whitelists (id, ip, nickname, rule_name, created_at, expires_at, status, revoked_reason)
      VALUES (@id, @ip, @nickname, @rule_name, @created_at, @expires_at, 'firewall_error', @error)
    `).run({ ...record, error: error.message.slice(0, 500) });
    audit("firewall_add_failed", nickname, ip, { id, error: error.message });
    res.status(500).json({ error: "The firewall could not be updated. An administrator has been notified." });
  }
});

app.post("/api/admin/login", rateLimit("admin-login", 6, 15 * 60_000), (req, res) => {
  const username = String(req.body?.username || "").trim();
  const password = String(req.body?.password || "");
  const account = db.prepare("SELECT * FROM admin_accounts WHERE username = ?").get(username);
  const candidateHash = account ? hashPassword(password, account.password_salt).hash : crypto.randomBytes(64).toString("hex");
  if (!account || !safeEqualHex(account.password_hash, candidateHash)) {
    audit("admin_login_failed", username || "unknown", requestIp(req));
    return res.status(401).json({ error: "Invalid username or password." });
  }

  const id = crypto.randomBytes(32).toString("hex");
  const csrfToken = crypto.randomBytes(24).toString("hex");
  const now = Date.now();
  db.prepare(`
    INSERT INTO admin_sessions (id, admin_id, csrf_token, created_at, expires_at)
    VALUES (?, ?, ?, ?, ?)
  `).run(id, account.id, csrfToken, now, now + SESSION_TTL_MS);
  const secure = req.secure || req.get("x-forwarded-proto") === "https";
  res.cookie(SESSION_COOKIE, id, {
    httpOnly: true,
    sameSite: "strict",
    secure,
    maxAge: SESSION_TTL_MS,
    path: "/",
  });
  audit("admin_login", account.username, requestIp(req));
  res.json({ username: account.username, csrfToken });
});

app.get("/api/admin/session", requireAdmin, (req, res) => {
  res.json({ username: req.admin.username, csrfToken: req.admin.csrf_token });
});

app.post("/api/admin/logout", requireAdmin, requireCsrf, (req, res) => {
  db.prepare("DELETE FROM admin_sessions WHERE id = ?").run(req.admin.id);
  res.clearCookie(SESSION_COOKIE, { path: "/" });
  res.status(204).end();
});

app.get("/api/admin/overview", requireAdmin, (req, res) => {
  cleanupExpired();
  const now = Date.now();
  const dayStart = new Date().setHours(0, 0, 0, 0);
  const stats = {
    active: db.prepare("SELECT COUNT(*) AS count FROM whitelists WHERE status = 'active'").get().count,
    addedToday: db.prepare("SELECT COUNT(*) AS count FROM whitelists WHERE created_at >= ?").get(dayStart).count,
    expiringSoon: db.prepare(`
      SELECT COUNT(*) AS count FROM whitelists
      WHERE status = 'active' AND expires_at BETWEEN ? AND ?
    `).get(now, now + 30 * 60_000).count,
    firewallMode: FIREWALL_MODE,
  };
  const whitelists = db.prepare(`
    SELECT id, ip, nickname, created_at AS createdAt, expires_at AS expiresAt, status,
           revoked_at AS revokedAt, revoked_reason AS revokedReason
    FROM whitelists ORDER BY created_at DESC LIMIT 100
  `).all();
  const auditRows = db.prepare(`
    SELECT id, event, actor, ip, detail, created_at AS createdAt
    FROM audit_log ORDER BY created_at DESC LIMIT 40
  `).all().map((row) => ({ ...row, detail: JSON.parse(row.detail) }));
  res.json({ settings: getSettings(), stats, whitelists, audit: auditRows });
});

const textLimits = {
  server_name: 60,
  status_label: 50,
  headline: 100,
  body: 1200,
  footer: 180,
};

app.put("/api/admin/settings", requireAdmin, requireCsrf, (req, res) => {
  const updates = {};
  for (const [key, maxLength] of Object.entries(textLimits)) {
    if (key in req.body) {
      const value = String(req.body[key]).trim();
      if (!value || value.length > maxLength) return res.status(400).json({ error: `Invalid value for ${key}.` });
      updates[key] = value;
    }
  }
  if ("primary_color" in req.body) {
    const color = String(req.body.primary_color).toLowerCase();
    if (!/^#[0-9a-f]{6}$/.test(color)) return res.status(400).json({ error: "Choose a valid accent color." });
    updates.primary_color = color;
  }
  if ("whitelist_duration_minutes" in req.body) {
    const value = Number(req.body.whitelist_duration_minutes);
    if (!Number.isInteger(value) || value < 1 || value > 43_200) {
      return res.status(400).json({ error: "Duration must be between 1 and 43,200 minutes." });
    }
    updates.whitelist_duration_minutes = String(value);
  }
  if ("max_active_whitelists" in req.body) {
    const value = Number(req.body.max_active_whitelists);
    if (!Number.isInteger(value) || value < 1 || value > 100_000) {
      return res.status(400).json({ error: "Capacity must be between 1 and 100,000." });
    }
    updates.max_active_whitelists = String(value);
  }
  if ("game_ports" in req.body) {
    const ports = validatePorts(req.body.game_ports);
    if (!ports) return res.status(400).json({ error: "Enter valid ports such as 25565 or 27015-27020." });
    updates.game_ports = ports;
  }
  if ("protocols" in req.body) {
    const protocols = validateProtocols(req.body.protocols);
    if (!protocols) return res.status(400).json({ error: "Protocols must be TCP, UDP or both." });
    updates.protocols = protocols;
  }
  if ("whitelisting_enabled" in req.body) {
    updates.whitelisting_enabled = req.body.whitelisting_enabled ? "true" : "false";
  }

  const applyUpdates = db.transaction(() => {
    const statement = db.prepare("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value");
    for (const [key, value] of Object.entries(updates)) statement.run(key, value);
  });
  applyUpdates();
  audit("settings_updated", req.admin.username, requestIp(req), { keys: Object.keys(updates) });
  res.json({ settings: getSettings() });
});

app.post("/api/admin/logo", requireAdmin, requireCsrf, upload.single("logo"), (req, res) => {
  if (!req.file) return res.status(400).json({ error: "Choose a PNG, JPEG, WebP or GIF image under 2 MB." });
  const logoUrl = `/uploads/${req.file.filename}`;
  db.prepare("INSERT INTO settings (key, value) VALUES ('logo_url', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(logoUrl);
  audit("logo_updated", req.admin.username, requestIp(req), { logoUrl });
  res.json({ logoUrl });
});

app.post("/api/admin/whitelists/:id/revoke", requireAdmin, requireCsrf, (req, res) => {
  const record = db.prepare("SELECT * FROM whitelists WHERE id = ? AND status = 'active'").get(req.params.id);
  if (!record) return res.status(404).json({ error: "Active whitelist not found." });
  const result = revokeWhitelist(record, "admin_revoked", req.admin.username, requestIp(req));
  if (!result.ok) return res.status(500).json({ error: "The firewall rule could not be removed.", detail: result.error });
  res.json({ message: "Whitelist revoked." });
});

app.post("/api/admin/whitelists/clear", requireAdmin, requireCsrf, (req, res) => {
  if (req.body?.confirmation !== "CLEAR ALL") {
    return res.status(400).json({ error: "Type CLEAR ALL to confirm." });
  }
  const active = db.prepare("SELECT * FROM whitelists WHERE status = 'active'").all();
  let removed = 0;
  const failures = [];
  for (const record of active) {
    const result = revokeWhitelist(record, "admin_clear_all", req.admin.username, requestIp(req));
    if (result.ok) removed += 1;
    else failures.push({ id: record.id, ip: record.ip, error: result.error });
  }
  audit("whitelists_cleared", req.admin.username, requestIp(req), { removed, failures: failures.length });
  res.status(failures.length ? 207 : 200).json({ removed, failures });
});

app.put("/api/admin/password", requireAdmin, requireCsrf, (req, res) => {
  const currentPassword = String(req.body?.currentPassword || "");
  const newPassword = String(req.body?.newPassword || "");
  if (newPassword.length < 12 || newPassword.length > 128) {
    return res.status(400).json({ error: "New password must be between 12 and 128 characters." });
  }
  const account = db.prepare("SELECT * FROM admin_accounts WHERE id = ?").get(req.admin.admin_id);
  const currentHash = hashPassword(currentPassword, account.password_salt).hash;
  if (!safeEqualHex(account.password_hash, currentHash)) {
    return res.status(400).json({ error: "Current password is incorrect." });
  }
  const { salt, hash } = hashPassword(newPassword);
  const transaction = db.transaction(() => {
    db.prepare("UPDATE admin_accounts SET password_hash = ?, password_salt = ?, updated_at = ? WHERE id = ?")
      .run(hash, salt, Date.now(), account.id);
    db.prepare("DELETE FROM admin_sessions WHERE admin_id = ? AND id != ?").run(account.id, req.admin.id);
  });
  transaction();
  audit("admin_password_changed", req.admin.username, requestIp(req));
  res.json({ message: "Password changed." });
});

app.get("/health", (_req, res) => res.json({ ok: true, database: path.basename(DB_PATH), firewallMode: FIREWALL_MODE }));
app.get("/admin", (_req, res) => res.sendFile(path.join(ROOT, "public", "admin.html")));
app.get(/^(?!\/api\/).*/, (_req, res) => res.sendFile(path.join(ROOT, "public", "index.html")));

app.use((error, req, res, _next) => {
  console.error(error);
  if (error instanceof multer.MulterError) {
    return res.status(400).json({ error: error.code === "LIMIT_FILE_SIZE" ? "Logo must be under 2 MB." : "Logo upload failed." });
  }
  if (req.path.startsWith("/api/")) return res.status(500).json({ error: "Unexpected server error." });
  res.status(500).send("Unexpected server error");
});

let server;
function start() {
  if (server) return server;
  server = app.listen(PORT, () => {
    console.log(`Gatekeeper listening on http://localhost:${PORT}`);
    console.log(`Database: ${DB_PATH}`);
    console.log(`Firewall mode: ${FIREWALL_MODE}`);
  });
  return server;
}

function stop() {
  clearInterval(cleanupTimer);
  if (server) server.close();
  db.close();
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) start();

export { app, db, start, stop };
