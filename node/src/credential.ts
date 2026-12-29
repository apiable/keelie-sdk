/**
 * Talk to keelie with your SDK credential.
 *
 * The usage reporter and the AI Catalog call keelie's API. Each call carries a
 * token of the `sdk_credential` from your signup: it may report usage and read
 * your products, and nothing else. {@link sdkCredential} mints that token at your
 * issuer with the client credentials grant, keeps it until shortly before it
 * expires, and mints again on a `401`.
 *
 * The SDK holds no secret of its own. Read the client id and the secret from the
 * environment, never from source code. Never give it your admin credential.
 * With a {@link SdkKeyPair}, there is no secret: each mint signs a new assertion
 * with your private key (`private_key_jwt`, RFC 7523).
 *
 * No request that carries the secret or the token follows a redirect. A `307`
 * or `308` would send the same body, and so the secret, to wherever it points.
 * A redirect fails the request instead, as a network error does.
 *
 * `keelieUrl` and `tokenUrl` must be https: the secret and the token go there.
 * Plain http is taken only for a loopback host, for local development.
 */

import { createPrivateKey, randomUUID, type KeyObject } from "node:crypto";

import { SignJWT } from "jose";

import { requireHttps } from "./discovery.js";
import type { Fetch } from "./keys.js";

/**
 * Sends one request to keelie. `path` is keelie's path, such as
 * `/usage-events:report`; the base URL and the auth are its own.
 */
export type KeelieFetch = (path: string, init?: RequestInit) => Promise<Response>;

/** Sign in with a key pair, with no client secret. keelie holds the public key only. */
export interface SdkKeyPair {
  /** The private key as PEM text: EC P-256, or RSA of 2048 bits or more. */
  privateKey: string;
  /** The `issuer` of the realm of `tokenUrl`, as its discovery document names it. */
  audience: string;
  /** The `kid` of the public key you gave keelie. `k1` unless you set another. */
  kid?: string;
}

export interface SdkCredentialOptions {
  /** The address of keelie: `KEELIE_URL`. */
  keelieUrl: string;
  /** The token endpoint of keelie's issuer: `KEELIE_TOKEN_URL`. */
  tokenUrl: string;
  /** `sdk_credential.client_id` from the signup answer, or the client id of a key pair. */
  clientId: string;
  /** `sdk_credential.client_secret` from the signup answer. Give this or `keyPair`, not both. */
  clientSecret?: string;
  /** The key pair of a credential that has no secret. Give this or `clientSecret`, not both. */
  keyPair?: SdkKeyPair;
  /** Seconds before a call to keelie, or to the token endpoint, gives up. 10 unless you set another. */
  timeoutSeconds?: number;
  fetch?: Fetch;
}

/** A {@link KeelieFetch} that sends a token of your SDK credential with each request. */
export function sdkCredential(options: SdkCredentialOptions): KeelieFetch {
  const base = requireHttps("keelieUrl", options.keelieUrl).replace(/\/+$/, "");
  const tokenUrl = requireHttps("tokenUrl", options.tokenUrl);
  const timeout = (options.timeoutSeconds ?? 10) * 1000;
  const send: Fetch = options.fetch ?? ((input, init) => fetch(input, init));
  const proof = proofOf(options);
  let token = "";
  let expiresAt = 0;
  let minting: Promise<void> | null = null;

  async function mint(): Promise<void> {
    const form = new URLSearchParams({
      grant_type: "client_credentials",
      client_id: options.clientId,
      ...(await proof()),
    });
    const response = await send(tokenUrl, {
      method: "POST",
      body: form.toString(),
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      signal: AbortSignal.timeout(timeout),
      // The body holds the secret or the assertion: never send it on to another address.
      redirect: "error",
    });
    if (!response.ok) {
      await response.body?.cancel();
      const refused = new Error(`the token endpoint answered ${response.status}`);
      // The log line holds the name: a refused mint, such as after a revoked
      // credential, reads apart from a network error.
      refused.name = `TokenStatus${response.status}`;
      throw refused;
    }
    const body = (await response.json()) as Record<string, unknown>;
    const accessToken = body["access_token"];
    const lifetime = body["expires_in"];
    if (typeof accessToken !== "string" || typeof lifetime !== "number") {
      throw new Error("the token endpoint answered without a token");
    }
    token = accessToken;
    // Mint again before the token expires.
    expiresAt = performance.now() / 1000 + Math.max(lifetime - 30, lifetime / 2);
  }

  async function fresh(force: boolean): Promise<void> {
    if (minting === null && (force || performance.now() / 1000 >= expiresAt)) {
      minting = mint().finally(() => {
        minting = null;
      });
    }
    if (minting !== null) await minting;
  }

  return async (path, init = {}) => {
    await fresh(false);
    const request = (): Promise<Response> => {
      const headers = new Headers(init.headers);
      headers.set("Authorization", `Bearer ${token}`);
      return send(`${base}${path}`, {
        ...init,
        headers,
        signal: init.signal ?? AbortSignal.timeout(timeout),
        // The token goes to keelie only. A redirect fails the request.
        redirect: "error",
      });
    };
    const response = await request();
    if (response.status !== 401) return response;
    await response.body?.cancel();
    await fresh(true);
    return request();
  };
}

/** What proves the client in the token request: its secret, or a newly signed assertion. */
function proofOf(options: SdkCredentialOptions): () => Promise<Record<string, string>> {
  const { clientId, clientSecret, keyPair } = options;
  if ((clientSecret === undefined) === (keyPair === undefined)) {
    throw new TypeError("give clientSecret or keyPair, and not both");
  }
  if (keyPair === undefined) return async () => ({ client_secret: clientSecret! });
  const { audience, kid = "k1" } = keyPair;
  if (typeof audience !== "string" || audience === "") {
    throw new TypeError("keyPair.audience is required: the issuer of tokenUrl");
  }
  const { key, alg } = signingKey(keyPair.privateKey);
  return async () => {
    const now = Math.floor(Date.now() / 1000);
    const assertion = await new SignJWT()
      .setProtectedHeader({ alg, kid, typ: "JWT" })
      .setIssuer(clientId)
      .setSubject(clientId)
      .setAudience(audience)
      // New for each mint: the issuer refuses an assertion it has seen.
      .setJti(randomUUID())
      .setIssuedAt(now)
      .setExpirationTime(now + 60)
      .sign(key);
    return {
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: assertion,
    };
  };
}

function signingKey(pem: string): { key: KeyObject; alg: "ES256" | "RS256" } {
  let key: KeyObject;
  try {
    key = createPrivateKey(pem);
  } catch {
    // The parser's own error could quote what it was given.
    throw new TypeError("keyPair.privateKey is not a private key in PEM");
  }
  const { namedCurve, modulusLength = 0 } = key.asymmetricKeyDetails ?? {};
  if (key.asymmetricKeyType === "ec" && namedCurve === "prime256v1") return { key, alg: "ES256" };
  if (key.asymmetricKeyType === "rsa" && modulusLength >= 2048) return { key, alg: "RS256" };
  throw new TypeError("keyPair.privateKey must be EC P-256, or RSA of 2048 bits or more");
}
