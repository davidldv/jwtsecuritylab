import { createHmac, timingSafeEqual } from "node:crypto";
import { b64urlDecode } from "./base64";
import { HS_SECRET } from "../keys";
import type { JwtPayload } from "./sign";

// VULNERABILITIES ON PURPOSE:
//   1. alg=none accepted when signature empty (classic CVE-2015-9235 style).
//   2. Algorithm chosen by the token header — no server-side allowlist.
//   3. No exp / iss / aud validation.
// Secure version (secure-api) fixes all of the above.
export function verifyVulnerable(token: string): JwtPayload {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("malformed token");
  const [h, p, s] = parts;

  const header = JSON.parse(b64urlDecode(h).toString("utf8"));
  const payload = JSON.parse(b64urlDecode(p).toString("utf8")) as JwtPayload;

  // VULN #1: trust the header's `alg` field.
  const alg = String(header.alg || "").toLowerCase();

  if (alg === "none") {
    // VULN #1 cont: accept token with no signature.
    if (s === "") return payload;
    throw new Error("alg=none with signature");
  }

  if (alg === "hs256") {
    const expected = createHmac("sha256", HS_SECRET).update(`${h}.${p}`).digest();
    const given = b64urlDecode(s);
    if (expected.length !== given.length || !timingSafeEqual(expected, given)) {
      throw new Error("bad signature");
    }
    // NOTE: no exp/iss/aud validation here — intentional.
    return payload;
  }

  throw new Error(`unsupported alg: ${alg}`);
}
