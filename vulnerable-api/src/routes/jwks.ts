import type { FastifyInstance } from "fastify";
import { RSA_PUBLIC_KEY } from "../keys";

// Publishes the RSA public key. Realistic — most auth services do this.
// The flaw is not in publishing, but in the verifier (see jwt/verify.ts).
export async function jwksRoutes(app: FastifyInstance) {
  app.get("/jwks", async () => ({
    keys: [
      {
        kid: "rsa-pub",
        alg: "RS256",
        kty: "RSA",
        use: "sig",
        pem: RSA_PUBLIC_KEY,
      },
    ],
  }));

  app.get("/jwks.pem", async (_req, reply) => {
    reply.type("text/plain").send(RSA_PUBLIC_KEY);
  });
}
