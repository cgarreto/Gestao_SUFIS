"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const readline = require("readline");

const ROOT_DIR      = __dirname;
const AUTH_FILE     = path.join(ROOT_DIR, "config", "auth.json");
const SENSITIVE_ENC = path.join(ROOT_DIR, "data", "sensitive_people.enc.json");

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64);
  return { salt: salt.toString("hex"), hash: hash.toString("hex") };
}

function encryptSensitiveJson(plainObj, password) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(password, salt, 32);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const plain = Buffer.from(JSON.stringify(plainObj), "utf8");
  const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    alg: "aes-256-gcm",
    kdf: "scrypt",
    salt: salt.toString("hex"),
    iv: iv.toString("hex"),
    tag: tag.toString("hex"),
    ciphertext: ciphertext.toString("base64")
  };
}

function decryptSensitiveFile(password) {
  if (!fs.existsSync(SENSITIVE_ENC)) return null;
  const box = JSON.parse(fs.readFileSync(SENSITIVE_ENC, "utf8"));
  const key = crypto.scryptSync(password, Buffer.from(box.salt, "hex"), 32);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(box.iv, "hex"));
  decipher.setAuthTag(Buffer.from(box.tag, "hex"));
  const plain = Buffer.concat([
    decipher.update(Buffer.from(box.ciphertext, "base64")),
    decipher.final()
  ]).toString("utf8");
  return JSON.parse(plain);
}

function saveUserAndReencrypt(username, password, rawSensitivePath, oldPassword) {
  fs.mkdirSync(path.dirname(AUTH_FILE), { recursive: true });
  fs.mkdirSync(path.dirname(SENSITIVE_ENC), { recursive: true });

  const { salt, hash } = hashPassword(password);
  const authCfg = {
    updatedAt: new Date().toISOString(),
    users: [{ username, salt, hash }]
  };
  fs.writeFileSync(AUTH_FILE, JSON.stringify(authCfg, null, 2) + "\n", "utf8");

  if (rawSensitivePath && fs.existsSync(rawSensitivePath)) {
    const plainObj = JSON.parse(fs.readFileSync(rawSensitivePath, "utf8"));
    const enc = encryptSensitiveJson(plainObj, password);
    fs.writeFileSync(SENSITIVE_ENC, JSON.stringify(enc, null, 2) + "\n", "utf8");
    console.log("Dados sensíveis (PIX/CPF) criptografados com AES-256-GCM em data/sensitive_people.enc.json.");
  } else if (oldPassword && fs.existsSync(SENSITIVE_ENC)) {
    const plainObj = decryptSensitiveFile(oldPassword);
    const enc = encryptSensitiveJson(plainObj, password);
    fs.writeFileSync(SENSITIVE_ENC, JSON.stringify(enc, null, 2) + "\n", "utf8");
    console.log("Dados sensíveis recriptografados com a nova senha.");
  }
  console.log(`Usuário "${username}" configurado com sucesso em config/auth.json.`);
}

// Modo CLI: node setup_user.js <usuario> <senha> [--encrypt-from=<arquivo>] [--old-password=<senhaAntiga>]
const args = process.argv.slice(2);
if (args.length >= 2 && !args[0].startsWith("--")) {
  const username = args[0];
  const password = args[1];
  const encFlag = args.find(a => a.startsWith("--encrypt-from="));
  const oldFlag = args.find(a => a.startsWith("--old-password="));
  saveUserAndReencrypt(
    username,
    password,
    encFlag ? encFlag.slice("--encrypt-from=".length) : null,
    oldFlag ? oldFlag.slice("--old-password=".length) : null
  );
  process.exit(0);
}

// Modo interativo
const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
const ask = q => new Promise(r => rl.question(q, r));
(async () => {
  console.log("=== Configuração de Acesso — Dashboard Gerencial CREA-MA ===");
  const username = (await ask("Usuário (ex.: SUFIS): ")).trim() || "SUFIS";
  const password = (await ask("Nova senha: ")).trim();
  if (!password) { console.error("Senha não pode ser vazia."); rl.close(); process.exit(1); }
  let oldPass = "";
  if (fs.existsSync(SENSITIVE_ENC)) {
    oldPass = (await ask("Senha anterior (para recriptografar PIX/CPF; Enter para pular): ")).trim();
  }
  saveUserAndReencrypt(username, password, null, oldPass || null);
  rl.close();
})();
