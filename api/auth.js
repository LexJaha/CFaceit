const { Pool } = require("pg");
const {
  randomBytes,
  createHash,
  scrypt: scryptCallback,
  timingSafeEqual,
} = require("node:crypto");
const { promisify } = require("node:util");

const scrypt = promisify(scryptCallback);
const SESSION_COOKIE = "__Host-cf_session";
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 30;
let pool;

function db() {
  if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is not configured");
  if (!pool) {
    pool = new Pool({
      connectionString: process.env.DATABASE_URL,
      max: 3,
      idleTimeoutMillis: 10000,
      connectionTimeoutMillis: 8000,
      ssl: process.env.DATABASE_SSL === "disable" ? false : { rejectUnauthorized: true },
    });
  }
  return pool;
}

function send(res, status, payload) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.end(JSON.stringify(payload));
}

function parseCookies(header = "") {
  return Object.fromEntries(header.split(";").map((part) => {
    const i = part.indexOf("=");
    if (i < 0) return ["", ""];
    return [part.slice(0, i).trim(), decodeURIComponent(part.slice(i + 1).trim())];
  }).filter(([key]) => key));
}

function hash(value) {
  return createHash("sha256").update(value).digest("hex");
}

function cookie(token, maxAge) {
  return `${SESSION_COOKIE}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
}

async function makePasswordHash(password) {
  const salt = randomBytes(16);
  const derived = await scrypt(password, salt, 64, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  return `scrypt$16384$8$1$${salt.toString("hex")}$${Buffer.from(derived).toString("hex")}`;
}

async function verifyPassword(password, stored) {
  try {
    const [scheme, n, r, p, saltHex, keyHex] = stored.split("$");
    if (scheme !== "scrypt" || Number(n) !== 16384 || Number(r) !== 8 || Number(p) !== 1) return false;
    const expected = Buffer.from(keyHex, "hex");
    const actual = Buffer.from(await scrypt(password, Buffer.from(saltHex, "hex"), expected.length, {
      N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024,
    }));
    return expected.length === actual.length && timingSafeEqual(expected, actual);
  } catch {
    return false;
  }
}

async function rateLimit(client, req, email) {
  const forwarded = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim();
  const ip = forwarded || "unknown";
  const bucket = hash(`${ip.toLowerCase()}:${email.toLowerCase()}`);
  const result = await client.query(
    `INSERT INTO cf_auth_limits (bucket_key, window_started_at, attempts)
     VALUES ($1, NOW(), 1)
     ON CONFLICT (bucket_key) DO UPDATE SET
       attempts = CASE WHEN cf_auth_limits.window_started_at < NOW() - INTERVAL '15 minutes'
                       THEN 1 ELSE cf_auth_limits.attempts + 1 END,
       window_started_at = CASE WHEN cf_auth_limits.window_started_at < NOW() - INTERVAL '15 minutes'
                                 THEN NOW() ELSE cf_auth_limits.window_started_at END
     RETURNING attempts`,
    [bucket]
  );
  return Number(result.rows[0].attempts) <= 8;
}

async function createSession(client, res, userId) {
  const token = randomBytes(32).toString("base64url");
  await client.query(
    "INSERT INTO cf_sessions (token_hash, user_id, expires_at) VALUES ($1, $2, NOW() + INTERVAL '30 days')",
    [hash(token), userId]
  );
  res.setHeader("Set-Cookie", cookie(token, SESSION_TTL_SECONDS));
}

function safeUser(row) {
  return { id: row.id, email: row.email, playerName: row.player_name, emailVerified: row.email_verified, createdAt: row.created_at };
}

module.exports = async function handler(req, res) {
  if (!["GET", "POST"].includes(req.method)) {
    res.setHeader("Allow", "GET, POST");
    return send(res, 405, { error: "Method not allowed." });
  }

  const origin = req.headers.origin;
  if (req.method === "POST" && origin) {
    const host = req.headers.host;
    const expectedOrigin = `${req.headers["x-forwarded-proto"] || "https"}://${host}`;
    if (origin !== expectedOrigin) return send(res, 403, { error: "Request origin rejected." });
  }

  const url = new URL(req.url, "https://cfaceit.invalid");
  let body = req.body || {};
  if (req.method === "POST" && typeof body === "string") {
    try { body = JSON.parse(body || "{}"); } catch { return send(res, 400, { error: "Geçersiz JSON isteği." }); }
  }
  const action = req.method === "GET" ? (url.searchParams.get("action") || "me") : (body.action || "");
  let client;

  try {
    client = await db().connect();

    if (req.method === "GET" && action === "me") {
      const token = parseCookies(req.headers.cookie)[SESSION_COOKIE];
      if (!token) return send(res, 200, { authenticated: false });
      const result = await client.query(
        `SELECT u.id, u.email, u.player_name, u.email_verified, u.created_at
         FROM cf_sessions s JOIN cf_users u ON u.id = s.user_id
         WHERE s.token_hash = $1 AND s.expires_at > NOW() LIMIT 1`,
        [hash(token)]
      );
      if (!result.rowCount) {
        res.setHeader("Set-Cookie", cookie("", 0));
        return send(res, 200, { authenticated: false });
      }
      return send(res, 200, { authenticated: true, user: safeUser(result.rows[0]) });
    }

    if (req.method !== "POST") return send(res, 400, { error: "Unsupported action." });
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");
    if (!["register", "login", "logout"].includes(action)) return send(res, 400, { error: "Unknown action." });

    if (action === "logout") {
      const token = parseCookies(req.headers.cookie)[SESSION_COOKIE];
      if (token) await client.query("DELETE FROM cf_sessions WHERE token_hash = $1", [hash(token)]);
      res.setHeader("Set-Cookie", cookie("", 0));
      return send(res, 200, { success: true });
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
      return send(res, 400, { error: "Geçerli bir e-posta adresi gir." });
    }
    if (password.length < 10 || password.length > 128) {
      return send(res, 400, { error: "Şifre en az 10, en fazla 128 karakter olmalı." });
    }
    if (!(await rateLimit(client, req, email))) {
      return send(res, 429, { error: "Çok fazla deneme yapıldı. 15 dakika sonra tekrar dene." });
    }

    if (action === "register") {
      const playerName = String(body.playerName || "").trim();
      if (!/^[a-zA-Z0-9_-]{3,20}$/.test(playerName)) {
        return send(res, 400, { error: "Oyuncu adı 3-20 karakter olmalı; harf, rakam, _ ve - kullanabilirsin." });
      }
      const passwordHash = await makePasswordHash(password);
      const inserted = await client.query(
        "INSERT INTO cf_users (email, player_name, password_hash) VALUES ($1, $2, $3) RETURNING id, email, player_name, email_verified, created_at",
        [email, playerName, passwordHash]
      );
      await createSession(client, res, inserted.rows[0].id);
      return send(res, 201, { success: true, authenticated: true, user: safeUser(inserted.rows[0]) });
    }

    const found = await client.query(
      "SELECT id, email, player_name, password_hash, email_verified, created_at FROM cf_users WHERE email = $1 LIMIT 1",
      [email]
    );
    if (!found.rowCount || !(await verifyPassword(password, found.rows[0].password_hash))) {
      return send(res, 401, { error: "E-posta veya şifre hatalı." });
    }
    await createSession(client, res, found.rows[0].id);
    return send(res, 200, { success: true, authenticated: true, user: safeUser(found.rows[0]) });
  } catch (error) {
    if (error && error.code === "23505") {
      return send(res, 409, { error: "Bu e-posta veya oyuncu adı zaten kullanılıyor." });
    }
    console.error("CFaceit auth error:", error?.message || "unknown");
    return send(res, 500, { error: "Sunucu şu anda isteği tamamlayamadı. Yapılandırmayı kontrol edin." });
  } finally {
    if (client) client.release();
  }
};
