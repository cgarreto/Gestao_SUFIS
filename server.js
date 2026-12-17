"use strict";

const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || "0.0.0.0";

const ROOT_DIR       = __dirname;
const PUBLIC_HTML    = path.join(ROOT_DIR, "public", "index.html");
const DATA_FILE      = path.join(ROOT_DIR, "data", "dashboard_data.json");
const DIARIAS_FILE   = path.join(ROOT_DIR, "data", "diarias_log.json");
const SENSITIVE_ENC  = path.join(ROOT_DIR, "data", "sensitive_people.enc.json");
const AUTH_FILE      = path.join(ROOT_DIR, "config", "auth.json");

const SESSION_COOKIE = "creama_sufis_sid";
const SESSION_TTL_MS = 1000 * 60 * 60 * 12; // 12 horas
const MAX_BODY_BYTES = 5 * 1024 * 1024;     // 5 MB

// Sessões em memória: token -> { username, expiresAt, sensitiveData }
const sessions = new Map();
// Controle simples contra força bruta por IP
const loginAttempts = new Map();

function loadAuthConfig() {
  if (!fs.existsSync(AUTH_FILE)) {
    throw new Error("Arquivo config/auth.json não encontrado. Execute: node setup_user.js");
  }
  return JSON.parse(fs.readFileSync(AUTH_FILE, "utf8"));
}

function verifyPassword(password, userEntry) {
  const salt = Buffer.from(userEntry.salt, "hex");
  const expected = Buffer.from(userEntry.hash, "hex");
  const actual = crypto.scryptSync(password, salt, expected.length);
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

function decryptSensitivePeople(password) {
  if (!fs.existsSync(SENSITIVE_ENC)) return {};
  const box = JSON.parse(fs.readFileSync(SENSITIVE_ENC, "utf8"));
  const salt = Buffer.from(box.salt, "hex");
  const iv = Buffer.from(box.iv, "hex");
  const tag = Buffer.from(box.tag, "hex");
  const ciphertext = Buffer.from(box.ciphertext, "base64");
  const key = crypto.scryptSync(password, salt, 32);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
  return JSON.parse(plain);
}

function atomicWriteJson(filePath, obj) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = filePath + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + "\n", "utf8");
  fs.renameSync(tmp, filePath);
}

function readJsonSafe(filePath, fallback) {
  try {
    if (!fs.existsSync(filePath)) return fallback;
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch (err) {
    return fallback;
  }
}

function parseCookies(req) {
  const out = {};
  const hdr = req.headers.cookie || "";
  for (const part of hdr.split(";")) {
    const idx = part.indexOf("=");
    if (idx < 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

function getSession(req) {
  const cookies = parseCookies(req);
  const sid = cookies[SESSION_COOKIE];
  if (!sid) return null;
  const sess = sessions.get(sid);
  if (!sess) return null;
  if (Date.now() > sess.expiresAt) {
    sessions.delete(sid);
    return null;
  }
  sess.expiresAt = Date.now() + SESSION_TTL_MS;
  return { sid, ...sess };
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", chunk => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error("Payload muito grande"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        resolve(raw ? JSON.parse(raw) : {});
      } catch (e) {
        reject(new Error("JSON inválido"));
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...extraHeaders
  });
  res.end(body);
}

function requireAuthSession(req, res) {
  const sess = getSession(req);
  if (!sess) {
    sendJson(res, 401, { error: "Autenticação obrigatória para esta ação." });
    return null;
  }
  return sess;
}

const server = http.createServer(async (req, res) => {
  const urlObj = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  const pathname = urlObj.pathname;
  const method = req.method.toUpperCase();

  try {
    // 1. Página principal (visualização pública aberta a todos)
    if (method === "GET" && (pathname === "/" || pathname === "/index.html")) {
      const html = fs.readFileSync(PUBLIC_HTML, "utf8");
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-cache",
        "X-Content-Type-Options": "nosniff"
      });
      res.end(html);
      return;
    }

    // 2. Status da autenticação
    if (method === "GET" && pathname === "/api/auth/me") {
      const sess = getSession(req);
      sendJson(res, 200, {
        authenticated: Boolean(sess),
        username: sess ? sess.username : null,
        serverMode: true
      });
      return;
    }

    // 3. Login (verifica usuário e senha com scrypt + descriptografa PII em memória)
    if (method === "POST" && pathname === "/api/login") {
      const ip = req.socket.remoteAddress || "local";
      const rec = loginAttempts.get(ip) || { count: 0, lockedUntil: 0 };
      if (Date.now() < rec.lockedUntil) {
        const waitSec = Math.ceil((rec.lockedUntil - Date.now()) / 1000);
        sendJson(res, 429, { error: `Muitas tentativas inválidas. Aguarde ${waitSec}s.` });
        return;
      }

      const body = await readJsonBody(req);
      const username = String(body.username || "").trim();
      const password = String(body.password || "");
      const authCfg = loadAuthConfig();
      const userEntry = (authCfg.users || []).find(
        u => u.username.toLowerCase() === username.toLowerCase()
      );

      if (!userEntry || !verifyPassword(password, userEntry)) {
        rec.count += 1;
        if (rec.count >= 5) {
          rec.lockedUntil = Date.now() + 60 * 1000;
          rec.count = 0;
        }
        loginAttempts.set(ip, rec);
        sendJson(res, 401, { error: "Usuário ou senha incorretos." });
        return;
      }

      loginAttempts.delete(ip);
      let sensitiveData = {};
      try {
        sensitiveData = decryptSensitivePeople(password);
      } catch (err) {
        sensitiveData = {};
      }

      const sid = crypto.randomBytes(32).toString("hex");
      sessions.set(sid, {
        username: userEntry.username,
        expiresAt: Date.now() + SESSION_TTL_MS,
        sensitiveData
      });

      sendJson(
        res,
        200,
        { ok: true, authenticated: true, username: userEntry.username },
        { "Set-Cookie": `${SESSION_COOKIE}=${sid}; HttpOnly; SameSite=Lax; Path=/` }
      );
      return;
    }

    // 4. Logout
    if (method === "POST" && pathname === "/api/logout") {
      const sess = getSession(req);
      if (sess) sessions.delete(sess.sid);
      sendJson(
        res,
        200,
        { ok: true, authenticated: false },
        { "Set-Cookie": `${SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0` }
      );
      return;
    }

    // 5. Leitura pública dos dados operacionais (Ações, Itinerâncias, Férias — SEM CPF/PIX)
    if (method === "GET" && pathname === "/api/data") {
      const data = readJsonSafe(DATA_FILE, { acoes: [], itinerancias: [], ferias: [] });
      sendJson(res, 200, {
        version: data.version || 8,
        updatedAt: data.updatedAt || null,
        acoes: Array.isArray(data.acoes) ? data.acoes : [],
        itinerancias: Array.isArray(data.itinerancias) ? data.itinerancias : [],
        ferias: Array.isArray(data.ferias) ? data.ferias : []
      });
      return;
    }

    // 6. Gravação autenticada dos dados operacionais no disco
    if (method === "PUT" && pathname === "/api/data") {
      const sess = requireAuthSession(req, res);
      if (!sess) return;
      const body = await readJsonBody(req);
      if (!Array.isArray(body.acoes) || !Array.isArray(body.itinerancias) || !Array.isArray(body.ferias)) {
        sendJson(res, 400, { error: "Estrutura de dados inválida." });
        return;
      }
      const payload = {
        version: 8,
        updatedAt: new Date().toISOString(),
        updatedBy: sess.username,
        acoes: body.acoes,
        itinerancias: body.itinerancias,
        ferias: body.ferias
      };
      atomicWriteJson(DATA_FILE, payload);
      sendJson(res, 200, { ok: true, updatedAt: payload.updatedAt });
      return;
    }

    // 7. Dados sensíveis LGPD (CPF, PIX, telefone, e-mail, matrícula) — SOMENTE AUTENTICADO
    if (method === "GET" && pathname === "/api/sensitive-data") {
      const sess = requireAuthSession(req, res);
      if (!sess) return;
      sendJson(res, 200, { people: sess.sensitiveData || {} });
      return;
    }

    // 8. Histórico de diárias emitidas — SOMENTE AUTENTICADO
    if (method === "GET" && pathname === "/api/diarias") {
      const sess = requireAuthSession(req, res);
      if (!sess) return;
      const list = readJsonSafe(DIARIAS_FILE, []);
      sendJson(res, 200, { diariasLog: Array.isArray(list) ? list : [] });
      return;
    }

    if (method === "PUT" && pathname === "/api/diarias") {
      const sess = requireAuthSession(req, res);
      if (!sess) return;
      const body = await readJsonBody(req);
      if (!Array.isArray(body.diariasLog)) {
        sendJson(res, 400, { error: "Lista de diárias inválida." });
        return;
      }
      atomicWriteJson(DIARIAS_FILE, body.diariasLog);
      sendJson(res, 200, { ok: true, count: body.diariasLog.length });
      return;
    }

    sendJson(res, 404, { error: "Rota não encontrada." });
  } catch (err) {
    console.error("[ERRO]", err.message);
    sendJson(res, 500, { error: err.message || "Erro interno do servidor." });
  }
});

// Valida se auth.json existe antes de subir
try {
  loadAuthConfig();
} catch (err) {
  console.error("⚠️ ", err.message);
  process.exit(1);
}

server.listen(PORT, HOST, () => {
  console.log("=================================================================");
  console.log(" CREA-MA | SUFIS — Dashboard Gerencial 2027 (Servidor Local)");
  console.log("=================================================================");
  console.log(` Acesso local:  http://localhost:${PORT}`);
  console.log(` Dados salvos:  ${DATA_FILE}`);
  console.log(" Visualização:  Aberta para todos");
  console.log(" Edição/Diárias: Protegida por usuário e senha (LGPD ativo)");
  console.log("=================================================================");
});
