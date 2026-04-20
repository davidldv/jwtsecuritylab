import { createHmac, createVerify, timingSafeEqual } from "node:crypto";
import { b64urlDecode } from "./base64";
import { HS_SECRET, RSA_PUBLIC_KEY, loadKeyByKid } from "../keys";
import type { JwtPayload } from "./sign";

// VULNERABILITIES ON PURPOSE — this file centralizes every JWT flaw the lab
// demonstrates. The secure-api fixes each of them.
//
//   1. alg=none accepted (CVE-2015-9235-style bypass).
//   2. Algorithm is chosen by the token header with no server-side allowlist.
//   3. `kid` header is used to load an arbitrary file from disk (path
//      traversal / key-injection).
//   4. HS/RS key confusion: when `kid=rsa-pub`, the RSA public key is used as
//      an HMAC secret, so an attacker who fetched it from /jwks can forge
//      HS256 tokens.
//   5. No exp / iss / aud validation.
//   6. Weak HMAC secret makes offline brute-force trivial.
export function verifyVulnerable(token: string): JwtPayload {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("malformed token");
  const [h, p, s] = parts;

  const header = JSON.parse(b64urlDecode(h).toString("utf8"));
  const payload = JSON.parse(b64urlDecode(p).toString("utf8")) as JwtPayload;
  const alg = String(header.alg || "").toLowerCase();

  // VULN #1: alg=none with empty signature is accepted.
  if (alg === "none") {
    if (s === "") return payload;
    throw new Error("alg=none with signature");
  }

  // Choose the verifying key. If the token advertises a `kid`, the server
  // blindly resolves it against the key store (VULN #3, #4).
  let key: Buffer;
  if (typeof header.kid === "string" && header.kid.length > 0) {
    key = loadKeyByKid(header.kid);
  } else if (alg === "rs256") {
    key = Buffer.from(RSA_PUBLIC_KEY);
  } else {
    key = Buffer.from(HS_SECRET);
  }

  if (alg === "hs256") {
    // VULN #4: `key` may actually be the RSA public key PEM, and we'll happily
    // HMAC with it.
    const expected = createHmac("sha256", key).update(`${h}.${p}`).digest();
    const given = b64urlDecode(s);
    if (expected.length !== given.length || !timingSafeEqual(expected, given)) {
      throw new Error("bad signature");
    }
    // VULN #5: no exp / iss / aud check.
    return payload;
  }

  if (alg === "rs256") {
    const verifier = createVerify("RSA-SHA256");
    verifier.update(`${h}.${p}`);
    const ok = verifier.verify(key.toString("utf8"), b64urlDecode(s));
    if (!ok) throw new Error("bad signature");
    return payload;
  }

  // VULN #2: any other alg reaches here, but we still executed header-driven
  // branching above — so an attacker already got a free pick between HS/RS.
  throw new Error(`unsupported alg: ${alg}`);
}
