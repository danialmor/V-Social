import { bindings, defineConfig } from "cf/config";
import * as entrypoint from "./src/index.mjs" with { type: "cf-worker" };

// All deployment-specific settings must be supplied privately. No real secrets or IDs.
export default defineConfig({
 worker: {
  name: "v-social-linkedin",
  entrypoint,
  compatibilityDate: "2026-12-01",
  env: {
   DB: bindings.d1({ id: "00000000-0000-0000-0000-000000000000", name: "v-social-linkedin" }),
   PUBLIC_ORIGIN: "REPLACE",
   ACCESS_ISSUER: "REPLACE",
   ACCESS_AUDIENCE: "REPLACE",
   OWNER_EMAIL: bindings.secret(),
   LINKEDIN_CLIENT_ID: bindings.secret(),
   LINKEDIN_CLIENT_SECRET: bindings.secret(),
   TOKEN_ENCRYPTION_KEY_B64: bindings.secret(),
  },
 },
});
