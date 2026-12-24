import { base64urlEncode, decodeJwtPart } from "../base64url.ts";
import { AuthError } from "../errors.ts";
import { joinUrl, requestJson } from "../http.ts";
import type { AccountInfo, AuthMethod, Confirmation, Language, OAuthProvider, SignInMethod } from "../types.ts";
import {
  assertionJson,
  creationOptions,
  credentialsContainer,
  prompt,
  registrationJson,
  requestOptions,
  type RegistrationOptionsJson,
  type RequestOptionsJson,
} from "./webauthn.ts";
import { buildSiweMessage, pageIdentity } from "./siwe.ts";
import { buildSiwsMessage, DEFAULT_SIWS_STATEMENT } from "./solana.ts";
import { buildStarknetTypedData, DEFAULT_STARKNET_CHAIN, DEFAULT_STARKNET_STATEMENT, normalizeStarknetAddress, type StarknetTypedData } from "./starknet.ts";
import { buildSuiMessage, DEFAULT_SUI_CHAIN, DEFAULT_SUI_STATEMENT, normalizeSuiAddress } from "./sui.ts";

export { AuthError, isAuthError } from "../errors.ts";
export type { AuthErrorCode, AuthErrorInit } from "../errors.ts";
export type { AccountInfo, AuthClaims, AuthMethod, Confirmation, Language, OAuthProvider, SignInMethod, SignInMethodKind, WalletInfo } from "../types.ts";
export { buildSiweMessage, DEFAULT_SIWE_STATEMENT, type SiweMessageInput } from "./siwe.ts";
export { buildSiwsMessage, DEFAULT_SIWS_STATEMENT, type SiwsMessageInput } from "./solana.ts";
export { buildSuiMessage, DEFAULT_SUI_CHAIN, DEFAULT_SUI_STATEMENT, normalizeSuiAddress, type SuiMessageInput } from "./sui.ts";
export {
  buildStarknetTypedData,
  DEFAULT_STARKNET_CHAIN,
  DEFAULT_STARKNET_STATEMENT,
  normalizeStarknetAddress,
  type StarknetMessageInput,
  type StarknetTypedData,
} from "./starknet.ts";

// --- types ------------------------------------------------------------------------------

export interface AuthClientOptions {
  /** The auth service, e.g. `https://auth.angler.network`. */
  baseUrl: string;
  /** Defaults to the global `fetch`. Every call is made with `credentials: "include"`. */
  fetch?: typeof fetch;
  /**
   * Gives the Cloudflare Turnstile token for the calls that need one (`captchaToken` of sign-up, sign-in,
   * forgot password, email code and magic link). A `captchaToken` passed to a call wins.
   */
  captcha?: () => string | Promise<string>;
  /** `getToken()` fetches a new token when the cached one has less than this left. Default 60. */
  refreshSkewSeconds?: number;
  /** Defaults to `navigator.credentials`. */
  credentials?: CredentialsContainer;
  /** Milliseconds since the epoch. Defaults to `Date.now`. */
  now?: () => number;
}

export interface CaptchaInput {
  captchaToken?: string;
}

/** `mfa_required`: the account has a second factor; finish with `verifyTotp`, `verifyRecoveryCode` or `verifyMfaWithPasskey`. */
export interface SignInResult {
  status: "signed_in" | "mfa_required";
  userId: string;
}

/** `proof` is a five-minute JWT for one change: send it to the app's server, which checks it with `verifyStepUpProof`. */
export interface StepUpResult {
  status: "verified";
  proof: string;
  proofExpiresAt: number;
}

export interface MfaResult {
  status: "signed_in";
}

export type SessionInfo =
  | {
      status: "signed_in";
      user: AccountInfo;
      session: { id: string; methods: AuthMethod[]; expiresAt: string; authAt: string };
    }
  | { status: "mfa_required"; session: { methods: AuthMethod[] } };

export interface DeviceSession {
  id: string;
  current: boolean;
  methods: AuthMethod[];
  mfaPending: boolean;
  createdAt: string;
  lastSeenAt: string;
  ip: string | null;
  userAgent: string | null;
}

export interface PasskeyRegistered {
  status: "registered";
  id: string;
  postQuantum: boolean;
  /** Present for the account's first passkey: show them once. */
  recoveryCodes?: string[];
}

export interface EthereumSigner {
  /** EIP-55 checksummed or all-lowercase. */
  address: string;
  chainId: number;
  /** `personal_sign` of the message; a `0x` hex string. */
  signMessage: (message: string) => Promise<string>;
  /** Defaults to the page's `location.host` and `location.origin`; both must be allowed by the service. */
  domain?: string;
  uri?: string;
  statement?: string;
  /** Seconds the message stays valid. Default: the service's own limit (10 minutes). */
  expiresInSeconds?: number;
}

/** What Wallet Standard's `solana:signIn` takes. */
export interface SolanaSignInInput {
  domain: string;
  address?: string;
  statement: string;
  uri: string;
  version: "1";
  chainId: string;
  nonce: string;
  issuedAt: string;
  expirationTime?: string;
}

/** What Wallet Standard's `solana:signIn` gives back. */
export interface SolanaSignInOutput {
  signedMessage: Uint8Array;
  signature: Uint8Array;
}

/**
 * A Solana wallet. Give `signIn` (Wallet Standard, Phantom: the wallet builds and signs the message) or `address` and
 * `signMessage` (wallet-adapter: the SDK builds the message and the wallet signs its bytes, giving the 64-byte signature).
 */
export type SolanaSigner = {
  /** Defaults to `mainnet`. Must be one of the service's `SOLANA_CHAIN_IDS`. */
  chainId?: string;
  /** Defaults to the page's `location.host` and `location.origin`; both must be allowed by the service. */
  domain?: string;
  uri?: string;
  statement?: string;
  /** Seconds the message stays valid. Default: the service's own limit (10 minutes). */
  expiresInSeconds?: number;
} & (
  | { address: string; signMessage: (message: Uint8Array) => Promise<Uint8Array> }
  | { address?: string; signIn: (input: SolanaSignInInput) => Promise<SolanaSignInOutput> }
);

/**
 * A Sui wallet. The SDK builds the message and the wallet signs its bytes as a personal message
 * (`sui:signPersonalMessage`), giving back the serialized signature: base64 of `flag || signature || public key`.
 * Wallets that sign with zkLogin, a multisig or a passkey give signatures the service refuses (`unsupported_signature`).
 */
export interface SuiSigner {
  /** The connected account. Shortened or upper-case forms are normalised. */
  address: string;
  /** Defaults to `sui:mainnet`. Must be one of the service's `SUI_CHAIN_IDS`. */
  chainId?: string;
  /** Defaults to the page's `location.host` and `location.origin`; both must be allowed by the service. */
  domain?: string;
  uri?: string;
  statement?: string;
  /** Seconds the message stays valid. Default: the service's own limit (10 minutes). */
  expiresInSeconds?: number;
  /** `signPersonalMessage` of the wallet: `signature` as the wallet returns it. */
  signPersonalMessage: (message: Uint8Array) => Promise<string | { signature: string }>;
}

/**
 * A Starknet account. The SDK builds the SNIP-12 typed message and the wallet signs it (`wallet_signTypedData`), giving
 * back the signature felts. The service has an account contract check them, so the account must be deployed.
 */
export interface StarknetSigner {
  /** The connected account. Shortened or upper-case forms are normalised. */
  address: string;
  /** Defaults to `SN_MAIN`. Must be a chain the service has a node for (`STARKNET_RPC_URLS`). */
  chainId?: string;
  /** Defaults to the page's `location.host` and `location.origin`; both must be allowed by the service. */
  domain?: string;
  uri?: string;
  statement?: string;
  /** Seconds the message stays valid, at most 3600. Default 600. */
  expiresInSeconds?: number;
  /** `wallet_signTypedData` of the wallet: the felts of the signature. */
  signTypedData: (typedData: StarknetTypedData) => Promise<string[]>;
}

/** The Login Widget's `onauth` object, exactly as Telegram gave it: every field is signed, so none may be edited or left out. */
export interface TelegramWidgetData {
  id: number | string;
  auth_date: number | string;
  hash: string;
  [field: string]: string | number | undefined;
}

/** The Login Widget's data, or a Mini App's `Telegram.WebApp.initData` string. */
export type TelegramLogin = { widget: TelegramWidgetData } | { initData: string };

export interface TotpSetup {
  secret: string;
  /** For the QR code. */
  uri: string;
  /** What `enableTotp` will ask for next to the app's code. A service from before December 2026 leaves it out: nothing. */
  confirmation?: "email" | "passkey" | "none";
}

export interface ConfirmationCallback {
  /** Asked for the emailed code when the service says one was sent. Without it the call throws `confirmation_required`. */
  getConfirmationCode?: () => string | Promise<string>;
  /** Asked for the authenticator app's code by an account with no verified address and no passkey. */
  getTotpCode?: () => string | Promise<string>;
}

/** For the calls that get a person back in: adding or removing a passkey, and unlinking. A link call takes no recovery code. */
export interface RecoveryCallback extends ConfirmationCallback {
  /** Sent in place of the passkey or the app when the person lost it. */
  recoveryCode?: string;
}

/** What a removal answers. `signedOut` is true when the session that asked signed in with the removed kind and ended too. */
export interface UnlinkResult {
  status: "unlinked";
  ids: string[];
  /** Sessions of the account that ended, this one included. */
  sessionsEnded: number;
  signedOut: boolean;
}

export interface AuthClient {
  // password
  /** Always answers `verification_sent`; finish with `verifyEmail`. */
  signUp(input: { email: string; password: string; name?: string; lang?: Language } & CaptchaInput): Promise<{ status: "verification_sent" }>;
  verifyEmail(input: { email: string; code: string }): Promise<SignInResult>;
  signIn(input: { email: string; password: string } & CaptchaInput): Promise<SignInResult>;
  /** Always answers `sent`. */
  forgotPassword(input: { email: string; lang?: Language } & CaptchaInput): Promise<{ status: "sent" }>;
  /** Signs in and ends every other session. */
  resetPassword(input: { email: string; code: string; password: string }): Promise<SignInResult>;
  /**
   * Needs a sign-in from the last 15 minutes. For an account's first password the service may mail a code:
   * `getConfirmationCode` asks for it, and without it the call throws `confirmation_required`.
   */
  changePassword(input: { currentPassword?: string; newPassword: string }, options?: ConfirmationCallback): Promise<{ status: "password_changed" }>;

  // passwordless
  requestEmailCode(input: { email: string; lang?: Language } & CaptchaInput): Promise<{ status: "sent" }>;
  /** Creates the account when the address is new. */
  verifyEmailCode(input: { email: string; code: string }): Promise<SignInResult>;
  /** The link only works in the browser that asked for it, and lands on `redirect` (an allowed origin). */
  requestMagicLink(input: { email: string; redirect?: string; lang?: Language } & CaptchaInput): Promise<{ status: "sent" }>;

  // OAuth
  /** The URL to navigate to (`location.assign`). OAuth is a redirect flow, not a fetch. */
  oauthUrl(provider: OAuthProvider, options?: { redirect?: string }): string;
  providers(): Promise<OAuthProvider[]>;
  /**
   * `{ url }` to navigate to. Needs a recent sign-in. An account with a verified email gets a code mailed first:
   * `getConfirmationCode` asks for it, and without it the call throws `confirmation_required`.
   */
  linkOAuth(provider: OAuthProvider, options?: { redirect?: string } & ConfirmationCallback): Promise<{ url: string }>;
  /**
   * Removes every account of the provider, by the rules of `unlinkIdentity` (a recent sign-in, the emailed code, never the
   * last way in).
   */
  unlinkOAuth(provider: OAuthProvider, options?: RecoveryCallback): Promise<UnlinkResult>;

  // sign-in methods
  /** The account's ways to sign in, and which of them can be removed now. `confirmation` says what a removal asks for. */
  listIdentities(): Promise<{ methods: SignInMethod[]; confirmation: Confirmation }>;
  /**
   * Removes one method (`id` from `listIdentities`). Needs a recent sign-in. An account with a verified email gets a code
   * mailed first: `getConfirmationCode` asks for it, and without it the call throws `confirmation_required`. Fails with
   * `last_sign_in_method` when nothing else could sign in, `email_not_removable` and `wallet_owner_passkey` for the two
   * that are fixed, and `not_found` for an id the account doesn't have. Every session that signed in with the same kind
   * of method ends, this one too when it is one of them: check `signedOut`.
   */
  unlinkIdentity(id: string, options?: RecoveryCallback): Promise<UnlinkResult>;

  // wallets
  /** One-time nonce for an EIP-4361 message. */
  siweNonce(): Promise<{ nonce: string }>;
  /** Builds the message, has the caller sign it and verifies it. Creates the account when the wallet is new. */
  signInWithEthereum(signer: EthereumSigner): Promise<SignInResult>;
  /**
   * Attaches the wallet to the signed-in account. Needs a recent sign-in. An account with a verified email gets a
   * code mailed first: `getConfirmationCode` asks for it (the wallet is not asked to sign again), and without it
   * the call throws `confirmation_required`.
   */
  linkEthereum(signer: EthereumSigner, options?: ConfirmationCallback): Promise<{ status: "linked"; address: string }>;

  // Solana wallets
  /** One-time nonce for a Sign-In With Solana message. */
  solanaNonce(): Promise<{ nonce: string }>;
  /** Has the wallet sign a message and verifies it. Creates the account (no email) when the wallet is new. */
  signInWithSolana(signer: SolanaSigner): Promise<SignInResult>;
  /**
   * Attaches the wallet to the signed-in account. Needs a recent sign-in. An account with a verified email gets a
   * code mailed first: `getConfirmationCode` asks for it (the wallet is not asked to sign again), and without it
   * the call throws `confirmation_required`.
   */
  linkSolana(signer: SolanaSigner, options?: ConfirmationCallback): Promise<{ status: "linked"; identity: string }>;

  // Sui wallets
  /** Whether the service has Sui sign-in on (`SUI_ENABLED`); otherwise its routes answer `not_found`. */
  suiEnabled(): Promise<boolean>;
  /** One-time nonce for a Sign-In With Sui message. */
  suiNonce(): Promise<{ nonce: string }>;
  /** Has the wallet sign a message and verifies it. Creates the account (no email) when the wallet is new. */
  signInWithSui(signer: SuiSigner): Promise<SignInResult>;
  /**
   * Attaches the wallet to the signed-in account. Needs a recent sign-in. An account with a verified email gets a code
   * mailed first: `getConfirmationCode` asks for it (the wallet is not asked to sign again), and without it the call
   * throws `confirmation_required`.
   */
  linkSui(signer: SuiSigner, options?: ConfirmationCallback): Promise<{ status: "linked"; identity: string }>;

  // Starknet accounts
  /** Whether the service has Starknet sign-in on (`STARKNET_RPC_URLS`); otherwise its routes answer `not_found`. */
  starknetEnabled(): Promise<boolean>;
  /** One-time nonce for a Sign-In With Starknet message. */
  starknetNonce(): Promise<{ nonce: string }>;
  /**
   * Has the wallet sign a typed message and verifies it with the account contract. Creates the account (no email) when the
   * account is new. Throws `wallet_check_unavailable` (503) when the service's node did not answer: the same call may be tried again.
   */
  signInWithStarknet(signer: StarknetSigner): Promise<SignInResult>;
  /** Attaches the account to the signed-in account; the emailed code works as for `linkSui`. */
  linkStarknet(signer: StarknetSigner, options?: ConfirmationCallback): Promise<{ status: "linked"; identity: string }>;

  // Telegram
  /** Whether the service has Telegram sign-in on (`TELEGRAM_BOT_TOKEN`); otherwise its routes answer `not_found`. */
  telegramEnabled(): Promise<boolean>;
  /** Creates the account (no email) when the Telegram user is new. A payload works once. */
  signInWithTelegram(login: TelegramLogin): Promise<SignInResult>;
  /** Attaches the Telegram account to the signed-in account; the emailed code works as for `linkSolana`. */
  linkTelegram(login: TelegramLogin, options?: ConfirmationCallback): Promise<{ status: "linked"; identity: string }>;

  // passkeys
  registerPasskey(options?: { name?: string; lang?: Language } & RecoveryCallback): Promise<PasskeyRegistered>;
  signInWithPasskey(options?: { mediation?: CredentialMediationRequirement; signal?: AbortSignal }): Promise<SignInResult>;
  removePasskey(id: string, options?: { lang?: Language } & RecoveryCallback): Promise<{ status: "removed" }>;

  // second factor
  verifyTotp(code: string): Promise<MfaResult>;
  verifyRecoveryCode(recoveryCode: string): Promise<MfaResult>;
  verifyMfaWithPasskey(): Promise<MfaResult>;
  /** Starts enrolment: show `uri` as a QR code. */
  /** Starts enrolment. An account with a verified email is mailed a code that `enableTotp` asks for; `lang` picks that mail's language. */
  setupTotp(options?: { lang?: Language }): Promise<TotpSetup>;
  /**
   * Confirms enrolment with a first `code` from the app; the recovery codes are shown once. The session alone is not
   * enough: `getConfirmationCode` asks for the code mailed by `setupTotp` (without it the call throws
   * `confirmation_required`), and an account without an address is asked for the passkey it has.
   */
  enableTotp(code: string, options?: ConfirmationCallback): Promise<{ status: "enabled"; recoveryCodes: string[] }>;
  disableTotp(proof: { code: string } | { recoveryCode: string }): Promise<{ status: "disabled" }>;
  /** Needs a `code` from the authenticator app. Without an app the browser asks for the passkey. */
  regenerateRecoveryCodes(code?: string): Promise<{ recoveryCodes: string[] }>;
  /**
   * Asks the signed-in person for their second factor again and returns a proof for one change. `action` names it,
   * such as `payout_wallet.approve:<id>`: 1 to 200 printable ASCII characters, no spaces. The session does not change.
   */
  stepUp(proof: { code: string } | { recoveryCode: string }, options: { action: string }): Promise<StepUpResult>;
  stepUpWithPasskey(options: { action: string }): Promise<StepUpResult>;

  // session
  /** `null` when nobody is signed in. */
  getSession(): Promise<SessionInfo | null>;
  listSessions(): Promise<DeviceSession[]>;
  /** `id` is a session's `id` from `listSessions`. */
  revokeSession(id: string): Promise<{ status: "revoked" }>;
  revokeOtherSessions(): Promise<{ status: "revoked" }>;
  /** Ends this session; with `everywhere`, every other session first. */
  signOut(options?: { everywhere?: boolean }): Promise<void>;

  /**
   * A JWT for your servers and PostgREST (`Authorization: Bearer`). Cached in memory and renewed before it
   * expires; concurrent calls share one request. `null` when nobody is signed in (or the sign-in waits for
   * its second factor). Safe to pass as a callback: `accessToken: auth.getToken`.
   */
  getToken(options?: { forceRefresh?: boolean }): Promise<string | null>;
}

// --- helpers ------------------------------------------------------------------------------

/** What angler-auth put on the URL it sent the browser back to (`redirect` of OAuth and magic links). */
export function parseAuthReturn(url: string | URL): { authError: string | null; mfaRequired: boolean } {
  const params = new URL(url, "https://placeholder.invalid").searchParams;
  return { authError: params.get("auth_error"), mfaRequired: params.get("mfa") === "required" };
}

const DEFAULT_SKEW_SECONDS = 60;

interface CachedToken {
  token: string;
  refreshAt: number;
}

export function createAuthClient(options: AuthClientOptions): AuthClient {
  const baseUrl = options.baseUrl.replace(/\/+$/, "");
  const fetchImpl: typeof fetch = options.fetch ?? ((input, init) => globalThis.fetch(input, init));
  const now = options.now ?? Date.now;
  const skewMs = (options.refreshSkewSeconds ?? DEFAULT_SKEW_SECONDS) * 1000;

  const call = <T>(method: "GET" | "POST", path: string, body?: unknown): Promise<T> =>
    requestJson<T>(fetchImpl, joinUrl(baseUrl, path), { method, body, credentials: "include" });
  const post = <T>(path: string, body?: unknown) => call<T>("POST", path, body);

  async function withCaptcha<T extends CaptchaInput>(input: T): Promise<Omit<T, "captchaToken"> & CaptchaInput> {
    const { captchaToken, ...rest } = input;
    const token = captchaToken ?? (await options.captcha?.());
    return token === undefined ? rest : { ...rest, captchaToken: token };
  }

  // --- access token cache ---
  let cached: CachedToken | null = null;
  let inflight: Promise<string | null> | null = null;
  let generation = 0;

  function clearToken(): void {
    cached = null;
    inflight = null;
    generation++;
  }

  function refreshAtFor(token: string, expiresAt: number, receivedAt: number): number {
    // Measure the lifetime on the token itself so a wrong clock on this device can't make the cache
    // useless (clock ahead) or serve an expired token (clock behind).
    const part = token.split(".")[1];
    const iat = (part ? decodeJwtPart(part) : null)?.iat;
    const lifetimeMs = typeof iat === "number" && expiresAt > iat ? (expiresAt - iat) * 1000 : expiresAt * 1000 - receivedAt;
    return receivedAt + lifetimeMs - skewMs;
  }

  async function fetchToken(): Promise<string | null> {
    const started = generation;
    let result: { token: string; expiresAt: number };
    try {
      result = await post<{ token: string; expiresAt: number }>("/token");
    } catch (error) {
      if (error instanceof AuthError && (error.code === "unauthenticated" || error.code === "mfa_required")) {
        if (started === generation) cached = null;
        return null;
      }
      throw error;
    }
    if (typeof result.token !== "string" || typeof result.expiresAt !== "number") {
      throw new AuthError({ status: 200, code: "invalid_response" });
    }
    // Signed in or out while this was in flight: the token belongs to the old session.
    if (started === generation) cached = { token: result.token, refreshAt: refreshAtFor(result.token, result.expiresAt, now()) };
    return result.token;
  }

  function getToken(opts: { forceRefresh?: boolean } = {}): Promise<string | null> {
    if (!opts.forceRefresh && cached && now() < cached.refreshAt) return Promise.resolve(cached.token);
    if (!inflight || opts.forceRefresh) {
      const request = fetchToken().finally(() => {
        if (inflight === request) inflight = null;
      });
      inflight = request;
    }
    return inflight;
  }

  /** A call that changes who is signed in or how: the cached token describes the old state. */
  async function changesSession<T>(run: () => Promise<T>): Promise<T> {
    try {
      return await run();
    } finally {
      clearToken();
    }
  }

  // --- WebAuthn ---
  /** What the service asks for before it adds or removes a way in, when it stopped to ask. */
  const asked = (answer: unknown): unknown => {
    const { status, confirmation } = (answer ?? {}) as { status?: unknown; confirmation?: unknown };
    return status === "confirmation_required" ? (confirmation ?? "email") : undefined;
  };

  /** What the service wants next to a new second factor, when that is why it refused. */
  const confirmationAsked = (error: unknown): unknown =>
    error instanceof AuthError && error.code === "confirmation_required" ? error.details.confirmation : undefined;

  /** The emailed code as a string (the service ignores any other type), or `confirmation_required`. */
  async function emailedCode(callback: ConfirmationCallback): Promise<string> {
    const code = await callback.getConfirmationCode?.();
    if (typeof code !== "string" || code === "") throw new AuthError({ status: 0, code: "confirmation_required" });
    return code;
  }

  const required = () => new AuthError({ status: 0, code: "confirmation_required" });

  /** What goes back with the same body: the mailed code, or a factor of an account without a verified address. */
  async function proofFor(confirmation: unknown, callback: RecoveryCallback, recovery: boolean): Promise<Record<string, unknown>> {
    if (confirmation === "email") return { code: await emailedCode(callback) };
    if (confirmation !== "passkey" && confirmation !== "totp") throw required();
    // A caller may pass one object to every call: the service takes no recovery code on a link.
    if (recovery && callback.recoveryCode) return { recoveryCode: callback.recoveryCode };
    if (confirmation === "passkey") return { assertion: await getAssertion("/mfa/passkey/confirm/options") };
    const totpCode = await callback.getTotpCode?.();
    if (typeof totpCode !== "string" || totpCode === "") throw required();
    return { totpCode };
  }

  /** Posts `body`, and once more with the proof when the service asks for one. */
  async function confirmed<T>(path: string, body: Record<string, unknown>, callback: RecoveryCallback, recovery = false): Promise<T> {
    const answer = await post<T>(path, body);
    const confirmation = asked(answer);
    if (confirmation === undefined) return answer;
    const again = await post<T>(path, { ...body, ...(await proofFor(confirmation, callback, recovery)) });
    if (asked(again) !== undefined) throw new AuthError({ status: 200, code: "confirmation_required" });
    return again;
  }

  async function getAssertion(optionsPath: string, extra: { mediation?: CredentialMediationRequirement; signal?: AbortSignal } = {}) {
    const json = await post<RequestOptionsJson>(optionsPath);
    const container = credentialsContainer(options.credentials);
    const credential = await prompt(() =>
      container.get({
        publicKey: requestOptions(json),
        ...(extra.mediation ? { mediation: extra.mediation } : {}),
        ...(extra.signal ? { signal: extra.signal } : {}),
      }),
    );
    return assertionJson(credential);
  }

  // --- SIWE ---
  async function ethereum<T>(signer: EthereumSigner, link: boolean, callback: ConfirmationCallback = {}): Promise<T> {
    const domain = signer.domain ?? pageIdentity().domain;
    const uri = signer.uri ?? pageIdentity().uri;
    const { nonce } = await post<{ nonce: string }>("/wallet/nonce");
    const issued = new Date(now());
    const message = buildSiweMessage({
      domain,
      uri,
      address: signer.address,
      chainId: signer.chainId,
      nonce,
      issuedAt: issued.toISOString(),
      ...(signer.statement ? { statement: signer.statement } : {}),
      ...(signer.expiresInSeconds ? { expirationTime: new Date(issued.getTime() + signer.expiresInSeconds * 1000).toISOString() } : {}),
    });
    const signature = await signer.signMessage(message);
    return changesSession(() => verifyLinkable<T>("/wallet/verify", { message, signature }, link, callback));
  }

  /**
   * A call that signs in, or links with `link`. The service may stop before it uses anything single-use and ask for a
   * confirmation: the same body goes back with it, so the wallet or Telegram does not sign twice.
   */
  async function verifyLinkable<T>(path: string, payload: Record<string, unknown>, link: boolean, callback: ConfirmationCallback): Promise<T> {
    return link ? confirmed<T>(path, { ...payload, link: true }, callback) : post<T>(path, payload);
  }

  // --- SIWS ---
  async function solana<T>(signer: SolanaSigner, link: boolean, callback: ConfirmationCallback = {}): Promise<T> {
    const domain = signer.domain ?? pageIdentity().domain;
    const uri = signer.uri ?? pageIdentity().uri;
    const chainId = signer.chainId ?? "mainnet";
    const statement = signer.statement ?? DEFAULT_SIWS_STATEMENT;
    const { nonce } = await post<{ nonce: string }>("/solana/nonce");
    const issued = new Date(now());
    const issuedAt = issued.toISOString();
    const expirationTime = signer.expiresInSeconds ? new Date(issued.getTime() + signer.expiresInSeconds * 1000).toISOString() : undefined;

    let message: string;
    let signature: Uint8Array;
    if ("signIn" in signer) {
      const output = await signer.signIn({
        domain,
        ...(signer.address ? { address: signer.address } : {}),
        statement,
        uri,
        version: "1",
        chainId,
        nonce,
        issuedAt,
        ...(expirationTime ? { expirationTime } : {}),
      });
      // The wallet may word the message its own way: what it signed is what the service reads.
      try {
        message = new TextDecoder("utf-8", { fatal: true }).decode(output.signedMessage);
      } catch {
        throw new AuthError({ status: 0, code: "invalid_message" });
      }
      signature = output.signature;
    } else {
      message = buildSiwsMessage({ domain, uri, address: signer.address, chainId, nonce, issuedAt, statement, ...(expirationTime ? { expirationTime } : {}) });
      signature = await signer.signMessage(new TextEncoder().encode(message));
    }
    return changesSession(() => verifyLinkable<T>("/solana/verify", { message, signature: base64urlEncode(signature) }, link, callback));
  }

  // --- Sui ---
  async function sui<T>(signer: SuiSigner, link: boolean, callback: ConfirmationCallback = {}): Promise<T> {
    const domain = signer.domain ?? pageIdentity().domain;
    const uri = signer.uri ?? pageIdentity().uri;
    const address = normalizeSuiAddress(signer.address);
    const { nonce } = await post<{ nonce: string }>("/sui/nonce");
    const issued = new Date(now());
    const message = buildSuiMessage({
      domain,
      uri,
      address,
      chainId: signer.chainId ?? DEFAULT_SUI_CHAIN,
      nonce,
      issuedAt: issued.toISOString(),
      statement: signer.statement ?? DEFAULT_SUI_STATEMENT,
      ...(signer.expiresInSeconds ? { expirationTime: new Date(issued.getTime() + signer.expiresInSeconds * 1000).toISOString() } : {}),
    });
    const signed = await signer.signPersonalMessage(new TextEncoder().encode(message));
    const signature = typeof signed === "string" ? signed : signed?.signature;
    if (typeof signature !== "string" || signature === "") throw new AuthError({ status: 0, code: "invalid_signature" });
    return changesSession(() => verifyLinkable<T>("/sui/verify", { message, signature }, link, callback));
  }

  // --- Starknet ---
  async function starknet<T>(signer: StarknetSigner, link: boolean, callback: ConfirmationCallback = {}): Promise<T> {
    const host = signer.domain ?? pageIdentity().domain;
    const uri = signer.uri ?? pageIdentity().uri;
    const address = normalizeStarknetAddress(signer.address);
    const { nonce } = await post<{ nonce: string }>("/starknet/nonce");
    const issuedAt = Math.floor(now() / 1000);
    const typedData = buildStarknetTypedData({
      address,
      chainId: signer.chainId ?? DEFAULT_STARKNET_CHAIN,
      host,
      uri,
      statement: signer.statement ?? DEFAULT_STARKNET_STATEMENT,
      nonce,
      issuedAt,
      expirationTime: issuedAt + (signer.expiresInSeconds ?? 600),
    });
    const signature = await signer.signTypedData(typedData);
    if (!Array.isArray(signature) || signature.length === 0 || signature.some((felt) => typeof felt !== "string")) {
      throw new AuthError({ status: 0, code: "invalid_signature" });
    }
    return changesSession(() => verifyLinkable<T>("/starknet/verify", { typedData, signature }, link, callback));
  }

  async function telegram<T>(login: TelegramLogin, link: boolean, callback: ConfirmationCallback = {}): Promise<T> {
    return changesSession(() => verifyLinkable<T>("/telegram/verify", { ...login }, link, callback));
  }

  const unlink = (path: string, body: Record<string, unknown>, callback: RecoveryCallback): Promise<UnlinkResult> =>
    changesSession(() => confirmed<UnlinkResult>(path, body, callback, true));

  const oauthQuery = (redirect?: string) => (redirect ? `?redirect=${encodeURIComponent(redirect)}` : "");

  return {
    signUp: async (input) => post("/password/sign-up", await withCaptcha(input)),
    verifyEmail: (input) => changesSession(() => post("/password/verify-email", input)),
    signIn: async (input) => changesSession(async () => post("/password/sign-in", await withCaptcha(input))),
    forgotPassword: async (input) => post("/password/forgot", await withCaptcha(input)),
    resetPassword: (input) => changesSession(() => post("/password/reset", input)),
    changePassword: (input, opts = {}) => confirmed<{ status: "password_changed" }>("/password/change", input, opts),

    requestEmailCode: async (input) => post("/email-code/send", await withCaptcha(input)),
    verifyEmailCode: (input) => changesSession(() => post("/email-code/verify", input)),
    requestMagicLink: async (input) => post("/magic-link/send", await withCaptcha(input)),

    oauthUrl: (provider, opts) => `${baseUrl}/oauth/${provider}${oauthQuery(opts?.redirect)}`,
    providers: async () => (await call<{ oauth: OAuthProvider[] }>("GET", "/providers")).oauth,
    linkOAuth: (provider, opts = {}) => confirmed<{ url: string }>(`/oauth/${provider}/link`, opts.redirect ? { redirect: opts.redirect } : {}, opts),
    unlinkOAuth: (provider, opts = {}) => unlink(`/oauth/${provider}/unlink`, {}, opts),
    listIdentities: () => call("GET", "/identities"),
    unlinkIdentity: (id, opts = {}) => unlink("/identities/unlink", { id }, opts),

    siweNonce: () => post("/wallet/nonce"),
    signInWithEthereum: (signer) => ethereum<SignInResult>(signer, false),
    linkEthereum: (signer, opts) => ethereum<{ status: "linked"; address: string }>(signer, true, opts),

    solanaNonce: () => post("/solana/nonce"),
    signInWithSolana: (signer) => solana<SignInResult>(signer, false),
    linkSolana: (signer, opts) => solana<{ status: "linked"; identity: string }>(signer, true, opts),

    suiEnabled: async () => (await call<{ sui?: boolean }>("GET", "/providers")).sui === true,
    suiNonce: () => post("/sui/nonce"),
    signInWithSui: (signer) => sui<SignInResult>(signer, false),
    linkSui: (signer, opts) => sui<{ status: "linked"; identity: string }>(signer, true, opts),

    starknetEnabled: async () => (await call<{ starknet?: boolean }>("GET", "/providers")).starknet === true,
    starknetNonce: () => post("/starknet/nonce"),
    signInWithStarknet: (signer) => starknet<SignInResult>(signer, false),
    linkStarknet: (signer, opts) => starknet<{ status: "linked"; identity: string }>(signer, true, opts),

    telegramEnabled: async () => (await call<{ telegram?: boolean }>("GET", "/providers")).telegram === true,
    signInWithTelegram: (login) => telegram<SignInResult>(login, false),
    linkTelegram: (login, opts) => telegram<{ status: "linked"; identity: string }>(login, true, opts),

    async registerPasskey(opts = {}) {
      const json = await post<RegistrationOptionsJson>("/passkey/register/options", opts.lang ? { lang: opts.lang } : {});
      const container = credentialsContainer(options.credentials);
      // The old passkey proves itself before the new one is made: a dismissed prompt then leaves none the service never
      // heard of. A code is asked for after, so a slow prompt cannot expire it.
      const factor = json.confirmation === "passkey" ? await proofFor(json.confirmation, opts, true) : undefined;
      const credential = await prompt(() => container.create({ publicKey: creationOptions(json) }));
      const proof = factor ?? (json.confirmation === "none" ? {} : await proofFor(json.confirmation, opts, true));
      return post("/passkey/register/verify", {
        credential: registrationJson(credential),
        ...proof,
        ...(opts.name ? { name: opts.name } : {}),
      });
    },
    async signInWithPasskey(opts) {
      const credential = await getAssertion("/passkey/login/options", opts);
      return changesSession(() => post<SignInResult>("/passkey/login/verify", { credential }));
    },
    async removePasskey(id, opts = {}) {
      const { confirmation } = await post<{ confirmation: Confirmation }>("/passkey/remove/options", opts.lang ? { lang: opts.lang } : {});
      return post("/passkey/remove", { id, ...(confirmation === "none" ? {} : await proofFor(confirmation, opts, true)) });
    },

    verifyTotp: (code) => changesSession(() => post("/mfa/verify", { code })),
    verifyRecoveryCode: (recoveryCode) => changesSession(() => post("/mfa/verify", { recoveryCode })),
    async verifyMfaWithPasskey() {
      const credential = await getAssertion("/mfa/passkey/options");
      return changesSession(() => post<MfaResult>("/mfa/passkey/verify", { credential }));
    },
    setupTotp: (opts = {}) => post("/mfa/totp/setup", opts.lang ? { lang: opts.lang } : {}),
    async enableTotp(code, opts = {}) {
      const enable = (extra: Record<string, unknown> = {}) => post<{ status: "enabled"; recoveryCodes: string[] }>("/mfa/totp/enable", { code, ...extra });
      try {
        return await enable();
      } catch (error) {
        // The service looks at the app's code first and spends nothing, so the same one goes with the confirmation.
        const confirmation = confirmationAsked(error);
        if (confirmation === "email") return enable({ confirmationCode: await emailedCode(opts) });
        if (confirmation === "passkey") return enable({ credential: await getAssertion("/mfa/passkey/confirm/options") });
        throw error;
      }
    },
    disableTotp: (proof) => post("/mfa/totp/disable", proof),
    async regenerateRecoveryCodes(code) {
      const regenerate = (body: Record<string, unknown>) => post<{ recoveryCodes: string[] }>("/mfa/recovery-codes", body);
      if (code !== undefined) return regenerate({ code });
      try {
        return await regenerate({});
      } catch (error) {
        if (confirmationAsked(error) !== "passkey") throw error;
        return regenerate({ credential: await getAssertion("/mfa/passkey/confirm/options") });
      }
    },
    stepUp: (proof, opts) => post<StepUpResult>("/mfa/step-up", { ...proof, action: opts.action }),
    async stepUpWithPasskey(opts) {
      const credential = await getAssertion("/mfa/passkey/step-up/options");
      return post<StepUpResult>("/mfa/passkey/step-up/verify", { credential, action: opts.action });
    },

    async getSession() {
      try {
        return await call<SessionInfo>("GET", "/session");
      } catch (error) {
        if (error instanceof AuthError && error.code === "unauthenticated") return null;
        throw error;
      }
    },
    listSessions: async () => (await call<{ sessions: DeviceSession[] }>("GET", "/sessions")).sessions,
    revokeSession: (id) => post("/sessions/revoke", { id }),
    revokeOtherSessions: () => post("/sessions/revoke-others"),
    async signOut(opts = {}) {
      try {
        if (opts.everywhere) {
          try {
            await post("/sessions/revoke-others");
          } catch (error) {
            // Signed out already: nothing to revoke, and the call below is still fine.
            if (!(error instanceof AuthError && error.code === "unauthenticated")) throw error;
          }
        }
      } finally {
        await changesSession(() => post("/sign-out"));
      }
    },

    getToken,
  };
}
