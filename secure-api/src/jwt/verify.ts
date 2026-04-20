import { createVerify } from "node:crypto";
import { b64urlDecode } from "./base64";
import { getVerifyingKey, ISSUER, AUDIENCE } from "../keys";
import type { JwtPayload } from "./sign";

// Hardened verify. Every check the vulnerable-api skips is enforced here.
//
// Controls applied:
//   - Algorithm allowlist (RS256 only). `none`, `HS*` and anything else are
//     rejected before any key material is touched.
//   - `kid` is looked up in a fixed registry; unknown kids are rejected.
//     No filesystem access, no user-controlled paths.
//   - Signature is verified with asymmetric crypto only — there is no HMAC
//     code path, so HS/RS confusion is impossible by construction.
//   - Full claim validation: `iss`, `aud`, `exp`, `nbf`, and presence of
//     `sub` / `jti`.
//
// Tokens are rejected with a generic error message to avoid leaking which
// check failed to an attacker.
const ALLOWED_ALGS = new Set(["RS256"]);
const CLOCK_SKEW_SECONDS = 30;

export class JwtError extends Error {
  constructor() {
    super("invalid token");
  }
}

export function verifySecure(token: string): JwtPayload {
  const parts = token.split(".");
  if (parts.length !== 3) throw new JwtError();
  const [h, p, s] = parts;

  let header: { alg?: unknown; typ?: unknown; kid?: unknown };
  let payload: JwtPayload;
  try {
    header = JSON.parse(b64urlDecode(h).toString("utf8"));
    payload = JSON.parse(b64urlDecode(p).toString("utf8")) as JwtPayload;
  } catch {
    throw new JwtError();
  }

  if (typeof header.alg !== "string" || !ALLOWED_ALGS.has(header.alg)) throw new JwtError();
  if (header.typ !== "JWT") throw new JwtError();
  if (typeof header.kid !== "string") throw new JwtError();

  const pub = getVerifyingKey(header.kid);
  if (!pub) throw new JwtError();

  const verifier = createVerify("RSA-SHA256");
  verifier.update(`${h}.${p}`);
  let sigBytes: Buffer;
  try {
    sigBytes = b64urlDecode(s);
  } catch {
    throw new JwtError();
  }
  if (!verifier.verify(pub, sigBytes)) throw new JwtError();

  const now = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== "number" || payload.exp <= now - CLOCK_SKEW_SECONDS) throw new JwtError();
  if (typeof payload.nbf !== "number" || payload.nbf > now + CLOCK_SKEW_SECONDS) throw new JwtError();
  if (typeof payload.iat !== "number" || payload.iat > now + CLOCK_SKEW_SECONDS) throw new JwtError();
  if (payload.iss !== ISSUER) throw new JwtError();
  if (payload.aud !== AUDIENCE) throw new JwtError();
  if (typeof payload.sub !== "string" || payload.sub.length === 0) throw new JwtError();
  if (typeof payload.jti !== "string" || payload.jti.length === 0) throw new JwtError();
  if (typeof payload.role !== "string") throw new JwtError();

  return payload;
}
