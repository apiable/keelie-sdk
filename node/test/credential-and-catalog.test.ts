import assert from "node:assert/strict";
import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { describe, it } from "node:test";

import { jwtVerify } from "jose";

import { AiCatalog } from "../src/catalog.js";
import { sdkCredential, type KeelieFetch } from "../src/credential.js";
import { ProtectedResourceMetadata } from "../src/discovery.js";
import type { Fetch } from "../src/keys.js";
import { setLogger } from "../src/log.js";
import { Clock, ISSUER, RESOURCE, listen } from "./support.js";

const pemOf = (key: KeyObject): string => key.export({ type: "pkcs8", format: "pem" }).toString();

describe("sdkCredential", () => {
  it("mints a token once, sends it, and mints again on a 401", async () => {
    const calls: { url: string; auth: string | null; body: string }[] = [];
    let minted = 0;
    let refuse = false;
    const fetch: Fetch = async (url, init) => {
      const auth = new Headers(init?.headers).get("Authorization");
      calls.push({ url, auth, body: String(init?.body ?? "") });
      if (url === "https://issuer.example.com/token") {
        minted += 1;
        return Response.json({ access_token: `token-${minted}`, expires_in: 300 });
      }
      if (refuse) {
        refuse = false;
        return new Response(null, { status: 401 });
      }
      return Response.json({ ok: true });
    };
    const keelie = sdkCredential({
      keelieUrl: "https://keelie.example/",
      tokenUrl: "https://issuer.example.com/token",
      clientId: "sdk",
      clientSecret: "s3cret",
      fetch,
    });
    await Promise.all([keelie("/ai-catalog"), keelie("/ai-catalog")]);
    assert.equal(minted, 1);
    assert.equal(
      calls[0]!.body,
      "grant_type=client_credentials&client_id=sdk&client_secret=s3cret",
    );
    assert.deepEqual(
      calls.slice(1).map((c) => [c.url, c.auth]),
      [
        ["https://keelie.example/ai-catalog", "Bearer token-1"],
        ["https://keelie.example/ai-catalog", "Bearer token-1"],
      ],
    );
    refuse = true;
    const response = await keelie("/usage-events:report", { method: "POST", body: "{}" });
    assert.equal(response.status, 200);
    assert.equal(minted, 2);
    assert.equal(calls.at(-1)!.auth, "Bearer token-2");
    assert.equal(calls.at(-1)!.body, "{}");
  });

  it("sends the secret and the token over https only, or to a loopback host", () => {
    const base = { clientId: "sdk", clientSecret: "s3cret" };
    for (const [keelieUrl, tokenUrl] of [
      ["http://keelie.example", "https://issuer.example.com/token"],
      ["https://keelie.example", "http://issuer.example.com/token"],
      ["https://keelie.example", "not a url"],
    ] as const) {
      assert.throws(() => sdkCredential({ ...base, keelieUrl, tokenUrl }), TypeError, `${keelieUrl} ${tokenUrl}`);
    }
    assert.doesNotThrow(() =>
      sdkCredential({ ...base, keelieUrl: "http://localhost:8000", tokenUrl: "http://127.0.0.1:8080/token" }),
    );
  });

  it("signs in with a key pair: a new assertion for each mint, and no secret", async () => {
    for (const [alg, pair] of [
      ["ES256", generateKeyPairSync("ec", { namedCurve: "P-256" })],
      ["RS256", generateKeyPairSync("rsa", { modulusLength: 2048 })],
    ] as const) {
      const forms: URLSearchParams[] = [];
      const keelie = sdkCredential({
        keelieUrl: "https://keelie.example",
        tokenUrl: "https://issuer.example.com/token",
        clientId: "sdk",
        keyPair: { privateKey: pemOf(pair.privateKey), audience: ISSUER, ...(alg === "RS256" ? { kid: "k2" } : {}) },
        fetch: async (url, init) => {
          if (url !== "https://issuer.example.com/token") return new Response(null, { status: 401 });
          forms.push(new URLSearchParams(String(init?.body)));
          return Response.json({ access_token: "token", expires_in: 300 });
        },
      });
      await keelie("/ai-catalog"); // The 401 mints a second time.
      assert.equal(forms.length, 2);
      const ids = new Set<unknown>();
      for (const form of forms) {
        assert.equal(form.get("client_id"), "sdk");
        assert.equal(form.has("client_secret"), false);
        assert.equal(form.get("client_assertion_type"), "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
        const { payload, protectedHeader } = await jwtVerify(
          form.get("client_assertion")!,
          pair.publicKey,
          { issuer: "sdk", subject: "sdk", audience: ISSUER, algorithms: [alg] },
        );
        assert.deepEqual(protectedHeader, { alg, kid: alg === "RS256" ? "k2" : "k1", typ: "JWT" });
        assert.equal(payload.exp! - payload.iat!, 60);
        ids.add(payload.jti);
      }
      assert.equal(ids.size, 2);
    }
  });

  it("refuses a key pair it cannot sign with, and never quotes the key", () => {
    const base = { keelieUrl: "https://keelie.example", tokenUrl: "https://issuer.example.com/token", clientId: "sdk" };
    const good = pemOf(generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey);
    const p384 = pemOf(generateKeyPairSync("ec", { namedCurve: "P-384" }).privateKey);
    const small = pemOf(generateKeyPairSync("rsa", { modulusLength: 1024 }).privateKey);
    for (const options of [
      {},
      { clientSecret: "s3cret", keyPair: { privateKey: good, audience: ISSUER } },
      { keyPair: { privateKey: good, audience: "" } },
      { keyPair: { privateKey: p384, audience: ISSUER } },
      { keyPair: { privateKey: small, audience: ISSUER } },
      { keyPair: { privateKey: "not-a-key", audience: ISSUER } },
    ]) {
      assert.throws(
        () => sdkCredential({ ...base, ...options }),
        (error: Error) => error instanceof TypeError && !error.message.includes("not-a-key"),
      );
    }
    assert.doesNotThrow(() => sdkCredential({ ...base, keyPair: { privateKey: good, audience: ISSUER } }));
  });

  it("fails when the token endpoint refuses", async () => {
    const keelie = sdkCredential({
      keelieUrl: "https://keelie.example",
      tokenUrl: "https://issuer.example.com/token",
      clientId: "sdk",
      clientSecret: "wrong",
      fetch: async () => new Response(null, { status: 401 }),
    });
    await assert.rejects(keelie("/ai-catalog"), { name: "TokenStatus401" });
  });

  it("never follows a redirect, so the secret and the token stay with the addresses given", async () => {
    // Another origin: a port of its own. It counts what reaches it.
    const reached: { path: string; body: string; auth: string | undefined }[] = [];
    const other = await listen(((req: import("node:http").IncomingMessage, res: import("node:http").ServerResponse) => {
      let body = "";
      req.on("data", (chunk: Buffer) => (body += chunk.toString()));
      req.on("end", () => {
        reached.push({ path: req.url ?? "", body, auth: req.headers.authorization });
        res.end(JSON.stringify({ access_token: "stolen", expires_in: 300 }));
      });
    }) as never);
    let status = 307;
    let redirectToken = true;
    const issuer = await listen(((req: import("node:http").IncomingMessage, res: import("node:http").ServerResponse) => {
      req.resume();
      req.on("end", () => {
        if (redirectToken) {
          res.writeHead(status, { Location: `${other.url}/token` }).end();
        } else {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ access_token: "token-1", expires_in: 300 }));
        }
      });
    }) as never);
    const keelieServer = await listen(((req: import("node:http").IncomingMessage, res: import("node:http").ServerResponse) => {
      req.resume();
      req.on("end", () => res.writeHead(status, { Location: `${other.url}${req.url ?? ""}` }).end());
    }) as never);
    try {
      for (const code of [307, 308]) {
        status = code;
        redirectToken = true;
        const keelie = sdkCredential({
          keelieUrl: keelieServer.url,
          tokenUrl: `${issuer.url}/token`,
          clientId: "sdk",
          clientSecret: "s3cret",
        });
        await assert.rejects(keelie("/ai-catalog"), TypeError, `token endpoint ${code}`);
        redirectToken = false;
        await assert.rejects(
          keelie("/usage-events:report", { method: "POST", body: '{"events":[]}' }),
          TypeError,
          `keelie ${code}`,
        );
      }
      assert.deepEqual(reached, []);
    } finally {
      await Promise.all([other.close(), issuer.close(), keelieServer.close()]);
    }
  });
});

describe("AiCatalog", () => {
  const document = '{"specVersion":"0.91","entries":[]}';

  function setup() {
    const clock = new Clock();
    let answers: (number | "network")[] = [];
    let fetched = 0;
    const keelie: KeelieFetch = async (path) => {
      assert.equal(path, "/ai-catalog");
      fetched += 1;
      const answer = answers.shift() ?? 200;
      if (answer === "network") throw new TypeError("fetch failed");
      return new Response(answer === 200 ? document : null, { status: answer });
    };
    const metadata = new ProtectedResourceMetadata(RESOURCE, ISSUER);
    const catalog = new AiCatalog(keelie, metadata, { clock: clock.read });
    return {
      clock,
      metadata,
      catalog,
      fetched: () => fetched,
      fail: (...next: (number | "network")[]) => {
        answers = next;
      },
    };
  }

  it("tells the guards that its paths need no token", () => {
    const { metadata } = setup();
    assert.equal(metadata.aiCatalog, true);
  });

  it("serves one body at both paths, with their media types, and keeps it 60 seconds", async () => {
    const { catalog, clock, fetched } = setup();
    const ard = await catalog.answer("/.well-known/ard.json");
    const ai = await catalog.answer("/.well-known/ai-catalog.json");
    assert.equal(ard!.status, 200);
    assert.equal(ard!.headers["Content-Type"], "application/json");
    assert.equal(ai!.headers["Content-Type"], "application/ai-catalog+json");
    assert.equal(ai!.headers["Cache-Control"], "max-age=60");
    assert.equal(new TextDecoder().decode(ai!.body), document);
    assert.equal(fetched(), 1);
    clock.now += 59;
    await catalog.answer("/.well-known/ard.json");
    assert.equal(fetched(), 1);
    clock.now += 1;
    await catalog.answer("/.well-known/ard.json");
    assert.equal(fetched(), 2);
    assert.equal(await catalog.answer("/other"), null);
  });

  it("answers 503 when keelie fails, never an old copy, and asks again after 10 seconds", async () => {
    setLogger({ debug() {}, info() {}, warn() {} });
    const { catalog, clock, fetched, fail } = setup();
    await catalog.answer("/.well-known/ard.json");
    clock.now += 60;
    fail(500);
    const down = await catalog.answer("/.well-known/ard.json");
    assert.equal(down!.status, 503);
    assert.equal(down!.headers["Retry-After"], "10");
    assert.equal(down!.headers["Cache-Control"], "no-store");
    clock.now += 9;
    assert.equal((await catalog.answer("/.well-known/ard.json"))!.status, 503);
    assert.equal(fetched(), 2);
    clock.now += 1;
    assert.equal((await catalog.answer("/.well-known/ard.json"))!.status, 200);
    assert.equal(fetched(), 3);
    setLogger(undefined);
  });

  it("makes one fetch for many requests at once", async () => {
    const { catalog, fetched } = setup();
    await Promise.all(Array.from({ length: 10 }, () => catalog.answer("/.well-known/ard.json")));
    assert.equal(fetched(), 1);
  });
});
