import Fastify from "fastify";
import { authRoutes } from "./routes/auth";
import { protectedRoutes } from "./routes/protected";

const app = Fastify({ logger: true });

app.get("/health", async () => ({ status: "ok", mode: "vulnerable" }));
app.register(authRoutes);
app.register(protectedRoutes);

const port = Number(process.env.PORT ?? 4000);
app.listen({ host: "0.0.0.0", port }).catch((err) => {
  app.log.error(err);
  process.exit(1);
});
