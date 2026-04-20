import { generateKeyPairSync } from "node:crypto";
import { readFileSync, existsSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";

export const ISSUER = "jwtseclab-secure";
export const AUDIENCE = "jwtseclab-clients";

// One asymmetric signing algorithm, one active key, one backup for rotation.
// No HMAC path at all — eliminates HS/RS confusion by construction.
interface Keypair {
  kid: string;
  privateKey: string;
  publicKey: string;
}

const KEY_DIR = join(__dirname, "pki");

function loadOrCreate(kid: string): Keypair {
  mkdirSync(KEY_DIR, { recursive: true });
  const priv = join(KEY_DIR, `${kid}.priv.pem`);
  const pub = join(KEY_DIR, `${kid}.pub.pem`);
  if (existsSync(priv) && existsSync(pub)) {
    return { kid, privateKey: readFileSync(priv, "utf8"), publicKey: readFileSync(pub, "utf8") };
  }
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  writeFileSync(priv, privateKey);
  writeFileSync(pub, publicKey);
  return { kid, privateKey, publicKey };
}

// Fixed registry — `kid` is only ever looked up from this map. Unknown kids
// are rejected outright, closing the kid-injection vector.
const REGISTRY: Record<string, Keypair> = {
  "2026-active": loadOrCreate("2026-active"),
  "2025-retired": loadOrCreate("2025-retired"),
};

export const ACTIVE_KID = "2026-active";

export function getSigningKey(): Keypair {
  return REGISTRY[ACTIVE_KID];
}

export function getVerifyingKey(kid: string): string | null {
  const k = REGISTRY[kid];
  return k ? k.publicKey : null;
}

export function listPublicKeys(): Array<{ kid: string; alg: string; pem: string }> {
  return Object.values(REGISTRY).map((k) => ({ kid: k.kid, alg: "RS256", pem: k.publicKey }));
}
