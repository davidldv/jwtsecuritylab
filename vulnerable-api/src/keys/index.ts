import { generateKeyPairSync } from "node:crypto";
import { readFileSync, existsSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";

// Weak, guessable HMAC secret — enables brute-force vuln.
export const HS_SECRET = "secret123";

export const ISSUER = "jwtseclab-vuln";
export const AUDIENCE = "jwtseclab-clients";

// Persist an RSA keypair on disk so the pub key is stable across restarts
// (so attackers can fetch it once from /jwks and reuse it).
const KEY_DIR = join(__dirname, "pki");
const PRIV_PATH = join(KEY_DIR, "private.pem");
const PUB_PATH = join(KEY_DIR, "public.pem");

function loadOrCreateKeypair() {
  if (existsSync(PRIV_PATH) && existsSync(PUB_PATH)) {
    return {
      privateKey: readFileSync(PRIV_PATH, "utf8"),
      publicKey: readFileSync(PUB_PATH, "utf8"),
    };
  }
  mkdirSync(KEY_DIR, { recursive: true });
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  writeFileSync(PRIV_PATH, privateKey);
  writeFileSync(PUB_PATH, publicKey);
  return { privateKey, publicKey };
}

export const { privateKey: RSA_PRIVATE_KEY, publicKey: RSA_PUBLIC_KEY } = loadOrCreateKeypair();

// Naive key store used for `kid` header lookup — intentionally unsafe
// (path traversal, no allowlist).
export const KEY_STORE_DIR = join(__dirname, "store");

function ensureStore() {
  mkdirSync(KEY_STORE_DIR, { recursive: true });
  const def = join(KEY_STORE_DIR, "default");
  if (!existsSync(def)) writeFileSync(def, HS_SECRET);
  const pub = join(KEY_STORE_DIR, "rsa-pub");
  if (!existsSync(pub)) writeFileSync(pub, RSA_PUBLIC_KEY);
}
ensureStore();

// VULN: resolves `kid` directly against the store dir with no sanitization.
// Attacker-controlled `kid` like "../../../../../dev/null" escapes the dir
// and returns attacker-influenced contents (empty, known, etc.).
export function loadKeyByKid(kid: string): Buffer {
  const path = join(KEY_STORE_DIR, kid);
  return readFileSync(path);
}
