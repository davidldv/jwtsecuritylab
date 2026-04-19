import type { FastifyInstance } from "fastify";
import { findUser } from "../users";
import { signHS256 } from "../jwt/sign";
import { ISSUER, AUDIENCE } from "../keys";

export async function authRoutes(app: FastifyInstance) {
  app.post<{ Body: { username?: string; password?: string } }>("/login", async (req, reply) => {
    const { username, password } = req.body ?? {};
    if (!username || !password) return reply.code(400).send({ error: "missing credentials" });

    const user = findUser(username, password);
    if (!user) return reply.code(401).send({ error: "invalid credentials" });

    const now = Math.floor(Date.now() / 1000);
    const token = signHS256({
      sub: user.username,
      role: user.role,
      iat: now,
      exp: now + 60 * 15,
      iss: ISSUER,
      aud: AUDIENCE,
    });
    return { token };
  });
}
