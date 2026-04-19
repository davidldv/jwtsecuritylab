import type { FastifyInstance, FastifyRequest, FastifyReply } from "fastify";
import { verifyVulnerable } from "../jwt/verify";
import type { JwtPayload } from "../jwt/sign";

declare module "fastify" {
  interface FastifyRequest {
    jwt?: JwtPayload;
  }
}

function authGuard(req: FastifyRequest, reply: FastifyReply, done: (err?: Error) => void) {
  const h = req.headers.authorization;
  if (!h || !h.startsWith("Bearer ")) return reply.code(401).send({ error: "missing token" });
  try {
    req.jwt = verifyVulnerable(h.slice(7));
    done();
  } catch (e) {
    return reply.code(401).send({ error: (e as Error).message });
  }
}

export async function protectedRoutes(app: FastifyInstance) {
  app.get("/me", { preHandler: authGuard }, async (req) => ({ user: req.jwt }));

  app.get("/admin", { preHandler: authGuard }, async (req, reply) => {
    if (req.jwt?.role !== "admin") return reply.code(403).send({ error: "forbidden" });
    return { secret: "flag{admin-area-vulnerable}" };
  });
}
