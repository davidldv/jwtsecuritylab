import { createHmac } from "node:crypto";
import { b64urlEncode } from "./base64";
import { HS_SECRET } from "../keys";

export interface JwtPayload {
  sub: string;
  role: string;
  iat: number;
  exp: number;
  iss?: string;
  aud?: string;
}

// Vulnerable issuer: always HS256, weak secret. No kid, no iss/aud by default.
export function signHS256(payload: JwtPayload): string {
  const header = { alg: "HS256", typ: "JWT" };
  const h = b64urlEncode(JSON.stringify(header));
  const p = b64urlEncode(JSON.stringify(payload));
  const sig = createHmac("sha256", HS_SECRET).update(`${h}.${p}`).digest();
  return `${h}.${p}.${b64urlEncode(sig)}`;
}
