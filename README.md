# @angler/auth

TypeScript SDK for [angler-auth](https://auth.angler.network), Angler's self-hosted sign-in service. No runtime dependencies. ESM only.

| Import | Runs in | What it is |
|---|---|---|
| `@angler/auth/client` | Browser | Sign-in flows, second factor, passkeys, sign-in with Ethereum, sessions, `getToken()` |
| `@angler/auth/server` | Node 22+, Deno, Workers (see below) | `verifyToken`, `getSessionToken`, admin client |
| `@angler/auth/next` | Next.js App Router (server and middleware) | Cookie → token → claims helpers |

```bash
npm install @angler/auth
```

Until the first npm release, install from GitHub: `npm install github:Angler-Network/angler-auth-js#<commit>`.
npm builds `dist/` on install (`prepare`).

Every call that fails throws an `AuthError`: `status` (HTTP status, or `0` when there was no answer),
`code` (the service's `{ "error": code }`, or one of the SDK's own), `retryAfter` (seconds, on `429`) and
`details` (the rest of the body, e.g. `field` or `reason`).

```ts
import { isAuthError } from "@angler/auth/client";

try {
  await auth.signIn({ email, password });
} catch (error) {
  if (isAuthError(error, "email_not_verified")) showCodeForm();
  else if (isAuthError(error, "rate_limited")) wait(error.retryAfter);
  else throw error;
}
```

## Client

```ts
import { createAuthClient } from "@angler/auth/client";

export const auth = createAuthClient({
  baseUrl: "https://auth.angler.network",
  // Only with TURNSTILE_SECRET_KEY set on the service: the widget's token, added to the calls that need one.
  captcha: () => turnstile.getResponse(),
});
```

Every call is `fetch` with `credentials: "include"` and a JSON body. The browser adds the `Origin` header
the service checks, so your page's origin must be in the service's `ALLOWED_ORIGINS`.

### Password, email code, magic link

```ts
await auth.signUp({ email, password, name: "Ada" }); // always "verification_sent"
const result = await auth.verifyEmail({ email, code }); // signs in

const result = await auth.signIn({ email, password });
if (result.status === "mfa_required") {
  await auth.verifyTotp(code); // or auth.verifyRecoveryCode(code), or auth.verifyMfaWithPasskey()
}

await auth.requestEmailCode({ email });
await auth.verifyEmailCode({ email, code }); // creates the account when the address is new

await auth.requestMagicLink({ email, redirect: "https://news.angler.network/home" });
```

A magic link works only in the browser that asked for it and ends on `redirect`, with `?mfa=required` when
the account still owes a second factor. `parseAuthReturn(location.href)` reads that and `?auth_error=<code>`.

`captchaToken` can also be passed to `signUp`, `signIn`, `forgotPassword`, `requestEmailCode` and
`requestMagicLink` one call at a time.

### Google, Apple, Discord, X

OAuth is a redirect, not a request:

```ts
const providers = await auth.providers(); // the ones the service has configured
location.assign(auth.oauthUrl("google", { redirect: location.href }));
```

### Sign-in with Ethereum

The caller supplies the signer. With viem:

```ts
await auth.signInWithEthereum({
  address: account.address,
  chainId: 8453,
  signMessage: (message) => account.signMessage({ message }),
});
```

The message is built here: EIP-4361, `domain` and `uri` from `location` unless you pass them (both must be
the auth host or one of the service's allowed origins). `linkEthereum` attaches a wallet to the signed-in
account. An embedded wallet's address is refused with `embedded_wallet_sign_in`.

An account with a verified email must confirm `linkEthereum` and `linkOAuth` with a code the service mails to it.
Pass `getConfirmationCode` (as for `registerPasskey`); the SDK asks for the code, then repeats the call with it. For
a wallet it sends the same message and signature again, so the wallet signs once. Without the callback the call
throws `confirmation_required`.

```ts
await auth.linkEthereum(signer, { getConfirmationCode: () => prompt("Code from your email") });
```

### Sign-in with Solana

The caller supplies the wallet. With a Wallet Standard wallet (Phantom, Solflare, Backpack), which builds and signs
the message itself:

```ts
await auth.signInWithSolana({
  signIn: (input) => wallet.features["solana:signIn"].signIn(input).then(([output]) => output),
});
```

With wallet-adapter, the SDK builds the message and the wallet signs its bytes (`signMessage` gives the 64-byte signature):

```ts
await auth.signInWithSolana({ address: publicKey.toBase58(), signMessage });
```

`domain` and `uri` come from `location` unless you pass them, `chainId` is `mainnet` (it must be in the service's
`SOLANA_CHAIN_IDS`). The account is made without an email. `linkSolana` attaches a wallet to the signed-in account and asks
for the emailed code the way `linkEthereum` does.

### Sign-in with Sui

The SDK builds the message (CAIP-122, "Sui account") and the wallet signs its bytes as a personal message. Pass the wallet's
`signPersonalMessage` (Wallet Standard `sui:signPersonalMessage`); the signature is what it returns, base64 of
`flag || signature || public key`:

`await auth.suiEnabled()` says whether the service has it on (`SUI_ENABLED`); off, every call throws `not_found`.

```ts
await auth.signInWithSui({
  address: account.address,
  signPersonalMessage: (message) => wallet.features["sui:signPersonalMessage"].signPersonalMessage({ message, account }),
});
```

`domain` and `uri` come from `location` unless you pass them, `chainId` is `sui:mainnet` (it must be in the service's
`SUI_CHAIN_IDS`). The account is made without an email. `linkSui` attaches a wallet to the signed-in account and asks for the
emailed code the way `linkEthereum` does. The service checks Ed25519, Secp256k1 and Secp256r1 signatures; a wallet that signs with
zkLogin ("Sign in with Google"), a multisig or a passkey fails with `unsupported_signature` (`error.details.scheme` names it).

### Sign-in with Starknet

The SDK builds a SNIP-12 typed message (revision 1) and the wallet signs it. Pass the wallet's `wallet_signTypedData`; it
gives back the signature felts:

```ts
await auth.signInWithStarknet({
  address,
  signTypedData: (typedData) => wallet.request({ type: "wallet_signTypedData", params: typedData }),
});
```

An account is a contract: the service has it check the signature on a Starknet node, so the account must be deployed, and
sign-in is on only where the service has `STARKNET_RPC_URLS` (`await auth.starknetEnabled()`; otherwise every call throws
`not_found`). `chainId` is `SN_MAIN`. `wallet_check_unavailable` (503) means the node did not answer and the same call may be
tried again. `linkStarknet` attaches the account to the signed-in account, with the emailed code.

### Telegram

Needs `TELEGRAM_BOT_TOKEN` on the service (`await auth.telegramEnabled()`); without it every call throws `not_found`.
Pass the Login Widget's `onauth` object as it came, or a Mini App's `initData`:

```ts
await auth.signInWithTelegram({ widget: user }); // window.onTelegramAuth = (user) => ...
await auth.signInWithTelegram({ initData: window.Telegram.WebApp.initData });
await auth.linkTelegram({ widget: user }, { getConfirmationCode: () => prompt("Code from your email") });
```

Telegram signs every field of the widget's object, so none may be edited, dropped or added. A payload works once
(`auth_replayed`) and only for a limited time after Telegram made it (`expired_auth`: a day for the widget, an hour
for a Mini App, unless the service says otherwise). The account is made without an email.

### Passkeys

```ts
await auth.signInWithPasskey(); // pass { mediation: "conditional" } to fill from an input's autofill
await auth.registerPasskey({
  name: "Laptop",
  // The service emails a code to accounts with a verified address; the call asks for it here.
  getConfirmationCode: () => prompt("Code from your email"),
});
```

An account without a verified email that has a second factor confirms with it instead, when it adds or removes a
passkey, a wallet or a social account. The SDK asks for the passkey by itself. For an account with only an
authenticator app, pass `getTotpCode`. For a lost device, pass `recoveryCode` to the passkey and unlink calls; a link call does not take it. Without a way to ask, the call throws
`confirmation_required`.

`registerPasskey` returns `recoveryCodes` for an account's first passkey: show them once. Under the strict
policy any other sign-in then needs a second step: `verifyMfaWithPasskey`, or a code. A passkey signs in on its own and
counts as two factors (`aal2`). A dismissed prompt throws `passkey_cancelled`.

Turning on an authenticator app takes the first code of the app and a confirmation, so a stolen session can't do it:

```ts
const { uri } = await auth.setupTotp(); // show it as a QR code; the account's address is mailed a code
const { recoveryCodes } = await auth.enableTotp(codeFromApp, { getConfirmationCode: () => prompt("Code from your email") });
```

An account without an address is asked for its passkey. A wrong mailed code throws `invalid_confirmation_code`.

### Step-up

For one change your server makes, ask the signed-in person for their second factor again and get a proof bound to
that change:

```ts
const action = `payout_wallet.approve:${id}`;
const { proof } = await auth.stepUpWithPasskey({ action }); // or auth.stepUp({ code } | { recoveryCode }, { action })
await fetch("/api/payout-wallets/approve", { method: "POST", body: JSON.stringify({ id, proof }) });
```

`action` is 1 to 200 printable ASCII characters with no spaces. A proof lasts five minutes. The session does not
change. An account without an authenticator app or a passkey can't step up (`invalid_code`, `no_passkeys`). A factor
made less than a day ago gives no proof (`factor_too_new`, with `details.usableAt`). Wrong
codes answer `invalid_code`, and a bad action answers `invalid_action`.

### Tokens

```ts
const token = await auth.getToken(); // string | null
```

`getToken()` asks the service for a JWT (10 minutes by default), keeps it in memory and fetches a new one
when it has less than a minute left (`refreshSkewSeconds`). Concurrent calls share one request. It answers
`null` when nobody is signed in or the sign-in still owes its second factor, and throws for anything else
(`rate_limited`, a network error). A sign-in, second factor or sign-out drops the cached token.

### Sessions

```ts
await auth.getSession();                  // null when signed out
await auth.listSessions();                // devices
await auth.revokeSession(id);
await auth.signOut();                     // this browser
await auth.signOut({ everywhere: true }); // every other session first
```

### Sign-in methods

```ts
const { methods, confirmation } = await auth.listIdentities(); // email, password, oauth, wallet, solana, sui, starknet, telegram, passkey (or unknown: a kind this SDK predates; show its label)
const google = methods.find((m) => m.kind === "oauth" && m.provider === "google");
if (google?.removable) {
  const result = await auth.unlinkIdentity(google.id, { getConfirmationCode: () => prompt("Code from your email") });
  if (result.signedOut) location.assign("/sign-in"); // the session that signed in with that kind ended too
}
```

Each method says whether it `canSignIn` now (the service's policy and settings applied) and whether it is `removable`.
Removing needs a sign-in from the last 15 minutes and, for an account with a verified email, the emailed code: pass
`getConfirmationCode` (the SDK repeats the call with it), or the call throws `confirmation_required`. Other errors:
`last_sign_in_method`, `email_not_removable`, `wallet_owner_passkey`, `not_found`. `unlinkOAuth(provider, options)`
removes every account of a provider by the same rules and now takes the same callback.

Also on the client: `forgotPassword`, `resetPassword`, `changePassword`, `linkOAuth`, `unlinkOAuth`,
`setupTotp`, `enableTotp`, `disableTotp`, `regenerateRecoveryCodes`, `removePasskey`, `revokeOtherSessions`, `solanaNonce`, `suiNonce`, `starknetNonce`.

## Server

### Verify a token

```ts
import { verifyToken } from "@angler/auth/server";

const claims = await verifyToken(jwt, { issuer: "https://auth.angler.network", audience: "authenticated" });
claims.sub; claims.email; claims.amr; claims.aal; claims.wallet_address;
```

`issuer` is the service's `AUTH_URL`, character for character; `audience` is `JWT_AUDIENCE` (default
`authenticated`). The signature is checked against `<issuer>/.well-known/jwks.json`, which is kept in the
process for 5 minutes and fetched again when a token names a key id nobody has seen (a rotation), at most
every 10 seconds. A key the service dropped stops verifying at the next fetch. If the JWKS can't be fetched,
a cached key keeps working for 10 more minutes.

`verifyToken` throws a `TokenError` whose `code` says why: `malformed`, `unsupported_alg`, `unknown_key`,
`key_mismatch`, `bad_signature`, `expired`, `not_yet_valid`, `bad_issuer`, `bad_audience`, `invalid_claims`,
`jwks_unavailable`, `ml_dsa_unsupported`. `tryVerifyToken` returns `null` for a token that is simply not
valid and still throws the last two, where the answer is unknown.

Only `ML-DSA-65` is accepted, unless `algorithms` names `EdDSA` (Ed25519, through WebCrypto) as well. The key is picked by `kid` and its
`alg` must equal the header's, so `none`, `HS*` and a header that relabels a key do not verify.

| Service `JWT_ALG` | Runs on |
|---|---|
| `EdDSA` | Anywhere with WebCrypto Ed25519: Node 22+, Deno, Workers, current browsers |
| `ML-DSA-65` (default) | Node 24.7+ only, through `node:crypto`. Elsewhere `verifyToken` throws `ml_dsa_unsupported`; set `JWT_ALG=EdDSA` on the service and `algorithms: ["EdDSA"]` here |

`node:crypto` is loaded only when an ML-DSA-65 token arrives, so an EdDSA-only deployment never touches it.

For tests or several services, `createTokenVerifier(options)` gives a verifier with its own cache, and
`fetch`/`now` can be injected.

### Verify a step-up proof

```ts
import { verifyStepUpProof } from "@angler/auth/server";

const proof = await verifyStepUpProof(body.proof, {
  userId: claims.sub,                       // from the request's access token
  action: `payout_wallet.approve:${id}`,    // the change about to be made
  origin: "https://pay.angler.network",     // this app
  sessionId: claims.sid,                    // the proof must come from this session
}, { issuer: "https://auth.angler.network" });
// Then store proof.jti with a unique index and refuse one seen before: a proof makes one change.
```

It checks the signature and `exp` like `verifyToken`, with audience `step-up`. Then it checks the user, the
session, the action, the app origin and an age of 300 seconds or less (`maxAgeSeconds`). A failed check throws a `TokenError`
(`invalid_claims`, `expired`, `bad_audience`). `verifyToken` refuses a proof, and `verifyStepUpProof` refuses an
access token.

### Token for a request (SSR)

```ts
import { getSessionToken, verifyToken } from "@angler/auth/server";

const jwt = await getSessionToken(request.headers.get("cookie"), {
  authUrl: "https://auth.angler.network",
  origin: "https://news.angler.network", // one of ALLOWED_ORIGINS: the service refuses a POST without it
});
const claims = jwt && (await verifyToken(jwt, { issuer: "https://auth.angler.network" }));
```

Only the `__Secure-angler_session` cookie is forwarded (a name that appears twice goes twice, so the
service sees the planted cookie), never the whole header. The result is `null` when nobody is signed in or
the sign-in owes its second factor, and an `AuthError` when the service can't answer. Keep the JWT on the
server.

### Admin

```ts
import { createAdminClient } from "@angler/auth/server";

const admin = createAdminClient({ authUrl, apiKey: process.env.ADMIN_API_KEY!, adminId: "ada" });
await admin.listUsers({ query: "ada", page: 1, perPage: 50 });
await admin.getUser(id);
await admin.banUser(id, "spam"); // ends every session
await admin.unbanUser(id);
await admin.deleteUser(id);      // has_embedded_wallet (409) for an account that holds one
```

The key never goes to a browser.

## Next.js

```ts
// lib/auth.ts
import { createNextAuth } from "@angler/auth/next";

export const auth = createNextAuth({
  authUrl: "https://auth.angler.network",
  origin: "https://news.angler.network",
});
```

Server component or route handler. `cookies()` can be passed as it is, awaited or not:

```tsx
// app/dashboard/page.tsx
import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { cache } from "react";
import { auth } from "@/lib/auth";

// Each call asks the service; cache() makes it one per request.
const currentUser = cache(() => auth.getClaims(cookies()));

export default async function Page() {
  const claims = await currentUser();
  if (!claims) redirect("/sign-in");
  return <p>Hello {claims.email}</p>;
}
```

```ts
// app/api/me/route.ts
export async function GET(request: Request) {
  const claims = await auth.getClaims(request); // a Request, Headers, cookie store or Cookie header
  if (!claims) return Response.json({ error: "unauthenticated" }, { status: 401 });
  return Response.json({ id: claims.sub });
}
```

Middleware. `protect` asks the service on every matched request, so match only the paths that need a
user. `hasSessionCookie` only looks for the cookie: use it to send an obvious stranger to the sign-in page
early, never to let someone in.

```ts
// middleware.ts
import { NextResponse, type NextRequest } from "next/server";
import { auth } from "@/lib/auth";

export async function middleware(request: NextRequest) {
  const denied = await auth.protect(request, { redirectTo: "/sign-in" });
  return denied ?? NextResponse.next();
}

export const config = { matcher: ["/dashboard/:path*"] };
```

On the Edge runtime the JWT must be EdDSA (see above): pass `algorithms: ["EdDSA"]`. `@angler/auth/next` does not import `next`.

## PostgREST and supabase-js

The tokens are Supabase compatible: `role: "authenticated"`, `aud`, `sub`. PostgREST (or Supabase) must be
set up to trust the service's JWKS; it can verify only an algorithm it knows, so use `JWT_ALG=EdDSA` on
the service if it can't read ML-DSA-65 (the service README, "Verifying tokens in an app").

Browser. `getToken` is made to be passed as it is, and renews the JWT before PostgREST sees it expire:

```ts
import { createClient } from "@supabase/supabase-js";
import { auth } from "./auth"; // createAuthClient(...)

export const supabase = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
  accessToken: () => auth.getToken(),
});
// With accessToken, supabase.auth is not used: sign in with `auth` instead.
```

Server, per request (a null token calls PostgREST as the anon role):

```ts
import { getSessionToken } from "@angler/auth/server";

export async function supabaseFor(request: Request) {
  const jwt = await getSessionToken(request.headers.get("cookie"), { authUrl, origin });
  return createClient(SUPABASE_URL, SUPABASE_ANON_KEY, { accessToken: async () => jwt });
}
```

Plain PostgREST needs no library, only the header:

```ts
await fetch(`${POSTGREST_URL}/items`, { headers: { authorization: `Bearer ${jwt}` } });
```

## Not covered

- The wallet host's routes (`/wallet/passkey/*`, `/wallet/embedded/*`, the session handoff): they answer only
  from the wallet origin, to the service's own wallet page.
- Apple's `form_post` callback and the magic-link page: they are served by the service to the browser.
- A server-side client for the signed-in user's own endpoints (`/sessions`, `/mfa/*`, `/passkey/*`): the
  session cookie is not forwarded for them, only for `/token`.
- Publishing to a registry.

## Development

```bash
npm ci
npm run typecheck
npm test        # node:test against a fake server; tokens are minted with local keys
npm run build   # tsc: dist/**/*.js and *.d.ts
```

The tests run the TypeScript source directly (Node 22.18+). ML-DSA tests need Node 24.7+ and are skipped
without it.
