import assert from "node:assert/strict";
import { after, before, beforeEach, describe, test } from "node:test";
import { createAuthClient } from "../src/client/index.ts";
import { AuthError } from "../src/errors.ts";
import { fakeAuth, type FakeAuth } from "./fake-auth.ts";

// An account without a verified address confirms a new or removed way in with a factor it has.

let auth: FakeAuth;
before(async () => {
  auth = await fakeAuth();
});
after(() => auth.close());
beforeEach(() => {
  auth.requests.length = 0;
});

const buffer = (...bytes: number[]) => new Uint8Array(bytes).buffer;
const credentials = {
  get: async () => ({ id: "cred-1", rawId: buffer(1), type: "public-key", response: { clientDataJSON: buffer(2), authenticatorData: buffer(3), signature: buffer(4) } }),
  create: async () => ({ id: "cred-2", rawId: buffer(5), type: "public-key", response: { clientDataJSON: buffer(6), attestationObject: buffer(7), getTransports: () => [] } }),
} as unknown as CredentialsContainer;
const client = () => createAuthClient({ baseUrl: auth.url, credentials });

const stopUntil = (field: string, confirmation: string, done: unknown) => (request: { body?: unknown }) =>
  (request.body as Record<string, unknown>)[field] ? { body: done } : { body: { status: "confirmation_required", confirmation } };
const confirmOptions = { body: { challenge: "AQI", rpId: "angler.test", timeout: 1, userVerification: "required", allowCredentials: [] } };
const rejectsAsking = (run: Promise<unknown>) => assert.rejects(run, (error: unknown) => error instanceof AuthError && error.code === "confirmation_required");
const sent = () => auth.requests.at(-1)!.body as Record<string, unknown>;

describe("confirming with a factor the account has", () => {
  test("a passkey confirms a removal with an assertion, next to the same body", async () => {
    auth.on("POST /identities/unlink", stopUntil("assertion", "passkey", { status: "unlinked" }));
    auth.on("POST /mfa/passkey/confirm/options", confirmOptions);
    await client().unlinkIdentity("solana:abc");
    assert.equal(sent().id, "solana:abc");
    assert.equal((sent().assertion as { id: string }).id, "cred-1");
  });

  test("an authenticator code is asked for; without a way to ask, it is an error", async () => {
    auth.on("POST /oauth/google/link", stopUntil("totpCode", "totp", { url: "https://accounts.google.com/x" }));
    await client().linkOAuth("google", { getTotpCode: () => "123456" });
    assert.equal(sent().totpCode, "123456");
    await rejectsAsking(client().linkOAuth("google"));
  });

  test("a recovery code goes instead of the passkey that is lost", async () => {
    auth.on("POST /passkey/remove/options", { body: { confirmation: "passkey" } });
    auth.on("POST /passkey/remove", { body: { status: "removed" } });
    await client().removePasskey("pk-1", { recoveryCode: "AAAA-BBBB" });
    assert.deepEqual(sent(), { id: "pk-1", recoveryCode: "AAAA-BBBB" });
  });

  test("a new passkey carries the assertion of the old one", async () => {
    auth.on("POST /passkey/register/options", {
      body: { challenge: "AQI", rp: { id: "angler.test", name: "Angler" }, user: { id: "AQ", name: "u", displayName: "u" }, pubKeyCredParams: [], excludeCredentials: [], confirmation: "passkey" },
    });
    auth.on("POST /mfa/passkey/confirm/options", confirmOptions);
    auth.on("POST /passkey/register/verify", { body: { status: "registered", id: "x", postQuantum: false } });
    await client().registerPasskey();
    assert.equal((sent().credential as { id: string }).id, "cred-2");
    assert.equal((sent().assertion as { id: string }).id, "cred-1");
  });

  test("a link call never sends a recovery code, the service takes none there", async () => {
    auth.on("POST /oauth/google/link", stopUntil("assertion", "passkey", { url: "https://accounts.google.com/x" }));
    auth.on("POST /mfa/passkey/confirm/options", confirmOptions);
    await client().linkOAuth("google", { recoveryCode: "AAAA-BBBB" } as object);
    assert.equal("recoveryCode" in sent(), false);
    assert.equal((sent().assertion as { id: string }).id, "cred-1");
  });

  test("the old passkey answers before the new one is made, so a dismissed prompt leaves no orphan", async () => {
    auth.on("POST /passkey/register/options", {
      body: { challenge: "AQI", rp: { id: "angler.test", name: "Angler" }, user: { id: "AQ", name: "u", displayName: "u" }, pubKeyCredParams: [], excludeCredentials: [], confirmation: "passkey" },
    });
    auth.on("POST /mfa/passkey/confirm/options", confirmOptions);
    let created = 0;
    const dismissed = {
      get: async () => Promise.reject(new DOMException("denied", "NotAllowedError")),
      create: async () => {
        created++;
        return credentials.create!();
      },
    } as unknown as CredentialsContainer;
    await assert.rejects(createAuthClient({ baseUrl: auth.url, credentials: dismissed }).registerPasskey(), (error: unknown) => error instanceof AuthError && error.code === "passkey_cancelled");
    assert.equal(created, 0);
  });

  test("a link call keeps a callback that is a method of a class", async () => {
    auth.on("POST /oauth/google/link", stopUntil("code", "email", { url: "https://accounts.google.com/x" }));
    class Prompter {
      getConfirmationCode() {
        return "654321";
      }
    }
    await client().linkOAuth("google", new Prompter());
    assert.equal(sent().code, "654321");
  });

  test("an authenticator code is asked for after the passkey prompt, so a slow prompt cannot expire it", async () => {
    auth.on("POST /passkey/register/options", {
      body: { challenge: "AQI", rp: { id: "angler.test", name: "Angler" }, user: { id: "AQ", name: "u", displayName: "u" }, pubKeyCredParams: [], excludeCredentials: [], confirmation: "totp" },
    });
    auth.on("POST /passkey/register/verify", { body: { status: "registered", id: "x", postQuantum: false } });
    const order: string[] = [];
    const slow = { create: async () => (order.push("passkey"), credentials.create!()) } as unknown as CredentialsContainer;
    await createAuthClient({ baseUrl: auth.url, credentials: slow }).registerPasskey({ getTotpCode: () => (order.push("code"), "123456") });
    assert.deepEqual(order, ["passkey", "code"]);
    assert.equal(sent().totpCode, "123456");
  });

  test("a first password takes the mailed code", async () => {
    auth.on("POST /password/change", stopUntil("code", "email", { status: "password_changed" }));
    await client().changePassword({ newPassword: "a new password" }, { getConfirmationCode: () => "654321" });
    assert.deepEqual(sent(), { newPassword: "a new password", code: "654321" });
    await rejectsAsking(client().changePassword({ newPassword: "a new password" }));
  });

  test("a confirmation this SDK does not know is an error, not a sent request", async () => {
    auth.on("POST /identities/unlink", { body: { status: "confirmation_required", confirmation: "carrier-pigeon" } });
    await rejectsAsking(client().unlinkIdentity("solana:abc"));
    assert.equal(auth.requests.length, 1);
  });
});
