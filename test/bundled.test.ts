import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { test } from "node:test";
import { createTokenVerifier } from "../src/server/index.ts";
import { fakeAuth, ISSUER, mint, mlDsaSupported, newKey, NOW } from "./fake-auth.ts";

test("verifies ML-DSA-65 where a bundler cannot resolve a dynamic import of node:crypto", { skip: !mlDsaSupported() && "no ML-DSA in this Node" }, async () => {
  const auth = await fakeAuth();
  // What a Turbopack server bundle does with `import(variable)`: the specifier is not found at run time.
  const bundle = registerHooks({
    resolve(specifier, context, next) {
      if (specifier === "node:crypto") throw new Error("Cannot find module as expression is too dynamic");
      return next(specifier, context);
    },
  });
  try {
    const pq = newKey("ML-DSA-65");
    auth.jwks.keys = [pq.jwk];
    const verifier = createTokenVerifier({ issuer: ISSUER, jwksUrl: `${auth.url}/.well-known/jwks.json`, now: () => NOW });
    assert.equal((await verifier.verify(mint(pq))).role, "authenticated");
  } finally {
    bundle.deregister();
    await auth.close();
  }
});
