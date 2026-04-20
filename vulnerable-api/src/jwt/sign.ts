import { createHmac, createSign } from "node:crypto";
import { b64urlEncode } from "./base64";
import { HS_SECRET, RSA_PRIVATE_KEY } from "../keys";

export interface JwtPayload {
  sub: string;
  role: string;
  iat: number;
  exp: number;
  iss?: string;
  aud?: string;
}

// Vulnerable issuer: HS256 with weak secret. No kid.
export function signHS256(payload: JwtPayload): string {
  const header = { alg: "HS256", typ: "JWT" };
  const h = b64urlEncode(JSON.stringify(header));
  const p = b64urlEncode(JSON.stringify(payload));
  const sig = createHmac("sha256", HS_SECRET).update(`${h}.${p}`).digest();
  return `${h}.${p}.${b64urlEncode(sig)}`;
}

// Alternate issuer: RS256. Exists so the server advertises a pubkey via /jwks
// and sets up the HS/RS key-confusion vulnerability.
export function signRS256(payload: JwtPayload): string {
  const header = { alg: "RS256", typ: "JWT", kid: "rsa-pub" };
  const h = b64urlEncode(JSON.stringify(header));
  const p = b64urlEncode(JSON.stringify(payload));
  const signer = createSign("RSA-SHA256");
  signer.update(`${h}.${p}`);
  const sig = signer.sign(RSA_PRIVATE_KEY);
  return `${h}.${p}.${b64urlEncode(sig)}`;
}
