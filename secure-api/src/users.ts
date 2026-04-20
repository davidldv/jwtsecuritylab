import { createHash, timingSafeEqual, scryptSync } from "node:crypto";

// Even for a lab, passwords are scrypt-hashed with per-user salts.
export interface User {
  username: string;
  salt: Buffer;
  hash: Buffer;
  role: "user" | "admin";
}

function hash(password: string, salt: Buffer): Buffer {
  return scryptSync(password, salt, 32);
}

function seed(username: string, password: string, role: User["role"]): User {
  // Deterministic salt per seed so tokens are reproducible across restarts
  // in lab mode — a real service uses randomBytes(16).
  const salt = createHash("sha256").update(`seed:${username}`).digest().subarray(0, 16);
  return { username, salt, hash: hash(password, salt), role };
}

const users: User[] = [
  seed("alice", "password123", "user"),
  seed("admin", "hunter2", "admin"),
];

export function findUser(username: string, password: string): User | undefined {
  const u = users.find((x) => x.username === username);
  if (!u) return undefined;
  const candidate = hash(password, u.salt);
  if (candidate.length !== u.hash.length) return undefined;
  return timingSafeEqual(candidate, u.hash) ? u : undefined;
}
