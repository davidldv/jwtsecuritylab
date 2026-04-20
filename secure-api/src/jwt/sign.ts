import { createSign, randomUUID } from "node:crypto";
import { b64urlEncode } from "./base64";
import { getSigningKey, ISSUER, AUDIENCE } from "../keys";

export interface JwtPayload {
  sub: string;
  role: string;
  iat: number;
  exp: number;
  nbf: number;
  iss: string;
  aud: string;
  jti: string;
}

export function issueToken(sub: string, role: string, ttlSeconds = 15 * 60): string {
  const now = Math.floor(Date.now() / 1000);
  const payload: JwtPayload = {
    sub,
    role,
    iat: now,
    nbf: now,
    exp: now + ttlSeconds,
    iss: ISSUER,
    aud: AUDIENCE,
    jti: randomUUID(),
  };
  const key = getSigningKey();
  const header = { alg: "RS256", typ: "JWT", kid: key.kid };
  const h = b64urlEncode(JSON.stringify(header));
  const p = b64urlEncode(JSON.stringify(payload));
  const signer = createSign("RSA-SHA256");
  signer.update(`${h}.${p}`);
  const sig = signer.sign(key.privateKey);
  return `${h}.${p}.${b64urlEncode(sig)}`;
}
