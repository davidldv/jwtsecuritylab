import type { FastifyInstance } from "fastify";
import { listPublicKeys } from "../keys";

export async function jwksRoutes(app: FastifyInstance) {
  app.get("/jwks", async () => ({ keys: listPublicKeys() }));
}
