import type { FastifyInstance } from "fastify";
import { findUser } from "../users";
import { issueToken } from "../jwt/sign";

export async function authRoutes(app: FastifyInstance) {
  app.post<{ Body: { username?: string; password?: string } }>("/login", async (req, reply) => {
    const { username, password } = req.body ?? {};
    if (typeof username !== "string" || typeof password !== "string") {
      return reply.code(400).send({ error: "missing credentials" });
    }
    const user = findUser(username, password);
    if (!user) return reply.code(401).send({ error: "invalid credentials" });
    return { token: issueToken(user.username, user.role) };
  });
}
