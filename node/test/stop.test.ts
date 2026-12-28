// A caller with nothing left to spend is refused inside the Provider's process.

import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";

import express from "express";

import type { KeelieFetch } from "../src/credential.js";
import { ProtectedResourceMetadata } from "../src/discovery.js";
import { mcpGuard, tokenGuard } from "../src/express/index.js";
import { SigningKeys } from "../src/keys.js";
import { setLogger } from "../src/log.js";
import {
  STALE_SECONDS,
  STOP_SECONDS,
  Standings,
  millionths,
  type Caller,
} from "../src/standings.js";
import { TokenVerifier } from "../src/tokens.js";
import { STANDINGS_PATH, USAGE_PATH, UsageReporter } from "../src/usage.js";
import { CONSUMER, FakeIssuer, ISSUER, ORG_ID, RESOURCE, keyPair, listen, sign, until } from "./support.js";

const BILLING = "https://portal.example.test/billing";
const COST = 10;
const pair = await keyPair("key-1");
const issuer = new FakeIssuer(pair);
const verifier = new TokenVerifier(ISSUER, RESOURCE, ORG_ID, {
  keys: new SigningKeys(ISSUER, { fetch: issuer.fetch }),
});
const metadata = new ProtectedResourceMetadata(RESOURCE, ISSUER);
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** keelie's ledger for the Consumers of one Provider, served without a network. */
class Keelie {
  balance: Record<string, number | null> = { "sub-1": 30 };
  clients: Record<string, string> = { "client-1": "sub-1", "client-2": "sub-1" };
  limitedBy = "credits";
  checks: Record<string, string>[][] = [];
  reports = 0;
  onReport = () => {};
  down = false;
  /** A keelie from before the stop answers 404 to a check, and no standings in a report. */
  old = false;

  fetch: KeelieFetch = async (path, init) => {
    if (this.down) throw new TypeError("fetch failed");
    const body = JSON.parse(String(init?.body)) as {
      callers: Record<string, string>[];
      events: Record<string, string>[];
    };
    let named: string[];
    if (path === STANDINGS_PATH) {
      this.checks.push(body.callers);
      if (this.old) return new Response(null, { status: 404 });
      named = body.callers.map((caller) => caller["client_id"]!);
    } else {
      assert.equal(path, USAGE_PATH);
      this.reports += 1;
      this.onReport();
      named = body.events.map((event) => event["client_id"]!);
      for (const event of body.events) {
        const subscription = this.clients[event["client_id"]!]!;
        const left = this.balance[subscription]!;
        if (left !== null) this.balance[subscription] = left - Number(event["credits"] ?? 0);
      }
      if (this.old) return Response.json({ accepted: named.length, duplicates: 0 });
    }
    const standings = [...new Set(named)]
      .filter((name) => name in this.clients)
      .map((name) => {
        const left = this.balance[this.clients[name]!]!;
        return {
          client_id: name,
          consumer_id: null,
          subscription_id: this.clients[name],
          credits_left: left === null ? null : String(Math.max(left, 0)),
          limited_by: left === null ? null : this.limitedBy,
        };
      });
    return Response.json({ standings });
  };
}

describe("the stop", () => {
  let keelie: Keelie;
  let served = 0;
  let lines: string[] = [];
  const closing: (() => Promise<void>)[] = [];

  beforeEach(() => {
    keelie = new Keelie();
    served = 0;
    lines = [];
    setLogger({ debug() {}, info() {}, warn: (line) => lines.push(line) });
  });
  afterEach(async () => {
    for (const close of closing.splice(0)) await close();
    setLogger(undefined);
  });

  function reporterFor(flushIntervalSeconds: number): UsageReporter {
    const reporter = new UsageReporter(keelie.fetch, { flushIntervalSeconds });
    closing.push(() => reporter.close());
    return reporter;
  }

  /** The Provider's API behind the guard. Each call that runs is reported, at its end. */
  async function api(reporter: UsageReporter, extra: Record<string, unknown> = {}, guarded = true) {
    const app = express();
    app.use(tokenGuard({ verifier, metadata, ...(guarded ? { reporter, billingUrl: BILLING } : {}) }));
    app.get("/v1/sun", (req, res) => {
      served += 1;
      const { azp, consumerId } = req.keelieClaims!;
      reporter.record(azp, "GET /v1/sun", { credits: COST, consumerId });
      res.json({});
    });
    const { url, close } = await listen(app as never);
    closing.unshift(close);
    const own = await sign(pair, { azp: "client-1", ...extra });
    return (token = own, method = "GET") =>
      fetch(`${url}/v1/sun`, { method, headers: { Authorization: `Bearer ${token}` } });
  }
  type Call = Awaited<ReturnType<typeof api>>;

  /** The first call, and keelie's answer to the check it starts. */
  async function met(call: Call): Promise<void> {
    const checks = keelie.checks.length;
    assert.equal((await call()).status, 200);
    await until(() => keelie.checks.length > checks);
    await sleep(20);
  }

  async function statuses(call: Call, times: number): Promise<number[]> {
    const answers: number[] = [];
    for (let n = 0; n < times; n++) answers.push((await call()).status);
    return answers;
  }

  it("stops a burst at zero with no report between", async () => {
    keelie.balance["sub-1"] = 100;
    // The interval never ends in this test: only the countdown can stop the calls.
    const call = await api(reporterFor(60));
    await met(call);

    const answers = await statuses(call, 50);

    assert.deepEqual(answers, [...Array(9).fill(200), ...Array(41).fill(402)]);
    // The call that took the last credits is reported at once, for the top-up to start.
    await until(() => keelie.reports === 1);
    assert.equal(keelie.balance["sub-1"], 0);
  });

  for (const [limitedBy, word] of [
    ["credits", "credits left"],
    ["spend_limit", "limit"],
    ["subscription_inactive", "active"],
  ] as const) {
    it(`says why and where to pay: ${limitedBy}`, async () => {
      keelie.balance["sub-1"] = 0;
      keelie.limitedBy = limitedBy;
      const call = await api(reporterFor(60));
      await met(call);

      const refused = await call();

      assert.equal(refused.status, 402);
      assert.equal(refused.headers.get("content-type"), "application/problem+json");
      assert.equal(refused.headers.get("cache-control"), "no-store");
      const { detail, ...body } = (await refused.json()) as Record<string, unknown>;
      assert.ok(String(detail).includes(word));
      assert.deepEqual(body, {
        title: "Payment required",
        status: 402,
        reason: limitedBy,
        billing_url: BILLING,
      });
      const head = await call(undefined, "HEAD");
      assert.equal(head.status, 402);
      assert.equal(served, 1);
    });
  }

  it("gives a revoked credential the answer of a bad token", async () => {
    keelie.balance["sub-1"] = 0;
    keelie.limitedBy = "credential_revoked";
    const call = await api(reporterFor(60));
    await met(call);

    const [revoked, bad] = [await call(), await call("not-a-token")];

    assert.equal(revoked.status, 401);
    assert.equal(await revoked.text(), "");
    assert.equal(revoked.headers.get("www-authenticate"), bad.headers.get("www-authenticate"));
  });

  it("lets the caller back in after a top-up, with no call in between", async () => {
    keelie.balance["sub-1"] = 0;
    const call = await api(reporterFor(0.05));
    await met(call);
    await until(() => keelie.reports === 1);
    assert.equal((await call()).status, 402);

    keelie.balance["sub-1"] = 100;
    const seen = keelie.checks.length;
    await until(() => keelie.checks.length > seen);
    await sleep(20);

    assert.equal((await call()).status, 200);
  });

  it("never stops a caller during an outage that was not stopped before", async () => {
    keelie.down = true;
    const call = await api(reporterFor(0.02));
    for (let n = 0; n < 10; n++) {
      assert.equal((await call()).status, 200);
      await sleep(20);
    }
  });

  it("stops nobody with an older keelie, and still sends it full batches", async () => {
    keelie.old = true;
    const call = await api(reporterFor(60));
    await met(call);

    assert.deepEqual(await statuses(call, 60), Array(60).fill(200));

    // 50 events fill a batch. The failed check does not hold it back until the interval.
    await until(() => keelie.reports >= 1);
    const failed = lines.filter((line) => line.startsWith("apiable.standings_not_read"));
    assert.deepEqual(failed, ["apiable.standings_not_read callers=1 status=404"]);
  });

  it("never stops a caller with no limit", async () => {
    keelie.balance["sub-1"] = null;
    const call = await api(reporterFor(0.02));
    for (let n = 0; n < 30; n++) {
      assert.equal((await call()).status, 200);
      await sleep(3);
    }
  });

  it("stops nobody when the guard has no reporter", async () => {
    keelie.balance["sub-1"] = 0;
    const call = await api(reporterFor(60), {}, false);
    assert.deepEqual(await statuses(call, 3), [200, 200, 200]);
  });

  it("asks about new callers at once, and together", async () => {
    keelie.balance["sub-1"] = null;
    keelie.clients = Object.fromEntries(Array.from({ length: 40 }, (_, n) => [`client-${n}`, "sub-1"]));
    const call = await api(reporterFor(60));
    for (let n = 0; n < 40; n++) await call(await sign(pair, { azp: `client-${n}` }));
    await until(() => keelie.checks.flat().length === 40);
    assert.ok(keelie.checks.length <= 4, `${keelie.checks.length} checks`);
  });

  it("still asks about its stopped callers in a busy process", async () => {
    keelie.clients["busy"] = "sub-2";
    keelie.balance = { "sub-1": 0, "sub-2": null };
    const reporter = reporterFor(0.05);
    // Another caller's event comes in during every report, so the buffer is never empty.
    keelie.onReport = () => reporter.record("busy", "GET /moon", { credits: COST });
    const call = await api(reporter);
    await met(call);
    await until(() => keelie.reports >= 3);
    assert.equal((await call()).status, 402);

    keelie.balance["sub-1"] = 100;
    await sleep(200);

    assert.equal((await call()).status, 200);
    // One report for each interval, and not one for each event.
    assert.ok(keelie.reports < 20, `${keelie.reports} reports`);
  });

  it("asks about a token for a person with its Consumer", async () => {
    const call = await api(reporterFor(60), { consumer_id: CONSUMER });
    await met(call);
    assert.deepEqual(keelie.checks, [[{ client_id: "client-1", consumer_id: CONSUMER }]]);
  });

  it("refuses an MCP tool call, and passes the rest", async () => {
    keelie.balance["sub-1"] = 0;
    const app = express();
    app.use(
      mcpGuard({
        verifier,
        metadata,
        tools: { get_order: "orders:read", admin: "admin" },
        reporter: reporterFor(60),
        billingUrl: BILLING,
      }),
    );
    app.post("/v1", (_req, res) => void res.status(202).end());
    const { url, close } = await listen(app as never);
    closing.unshift(close);
    const token = await sign(pair, { azp: "client-1" });
    const post = (method: string, name = "get_order") =>
      fetch(`${url}/v1`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 7, method, params: { name } }),
      });

    assert.equal((await post("tools/list")).status, 202);
    await until(() => keelie.checks.length === 1);
    await sleep(20);

    const refused = await post("tools/call");
    assert.equal(refused.status, 402);
    assert.deepEqual(await refused.json(), {
      jsonrpc: "2.0",
      id: 7,
      error: {
        code: -31002,
        message: "There are no credits left. Buy credits, then try again.",
        data: { reason: "credits", billing_url: BILLING },
      },
    });
    assert.equal((await post("tools/list")).status, 202);
    // The scope comes first: credits do not help a caller that may not use the tool.
    const unscoped = (await (await post("tools/call", "admin")).json()) as { error: object };
    assert.deepEqual(unscoped.error, { code: -31001, message: "Insufficient scope" });
  });
});

describe("Standings", () => {
  const ONE: Caller = { clientId: "client-1", consumerId: null };
  const TWO: Caller = { clientId: "client-2", consumerId: null };
  const ten = millionths("10");

  function answer(
    left: unknown,
    { client = "client-1", subscription = "sub-1", by = "credits" } = {},
  ): { standings: unknown[] } {
    return {
      standings: [
        {
          client_id: client,
          consumer_id: null,
          subscription_id: subscription,
          credits_left: left,
          limited_by: by,
        },
      ],
    };
  }
  const reason = (standings: Standings, caller: Caller, now = 0) => standings.stopped(caller, now).reason;

  it("does not give back what keelie has not seen", () => {
    const standings = new Standings();
    standings.stopped(ONE, 0);
    for (let n = 0; n < 3; n++) standings.spend(ONE, ten, 0);

    // keelie has the first event only.
    standings.settle(ONE, ten);
    standings.read(answer("20"), 1);
    assert.deepEqual(standings.stopped(ONE, 1), { reason: "credits", askNow: false });

    standings.settle(ONE, ten * 2n);
    standings.read(answer("0.000001"), 2);
    assert.deepEqual(standings.stopped(ONE, 2), { reason: null, askNow: false });
  });

  it("shares the credits of one subscription between its callers", () => {
    const standings = new Standings();
    for (const caller of [ONE, TWO]) {
      standings.stopped(caller, 0);
      standings.read(answer("20", { client: caller.clientId }), 0, [caller]);
    }
    assert.equal(standings.spend(ONE, ten, 0), false);
    assert.equal(standings.spend(TWO, ten, 0), true);
    assert.equal(reason(standings, ONE), "credits");
    assert.equal(reason(standings, TWO), "credits");
    // A second subscription has its own. keelie does not have the 10 of this caller yet.
    standings.read(answer("15", { client: "client-2", subscription: "sub-2" }), 0);
    assert.equal(reason(standings, ONE), "credits");
    assert.equal(reason(standings, TWO), null);
  });

  it("does not stop the others for a revoked credential", () => {
    const standings = new Standings();
    for (const caller of [ONE, TWO]) {
      standings.stopped(caller, 0);
      standings.read(answer("20", { client: caller.clientId }), 0, [caller]);
    }
    standings.read(answer("0", { by: "credential_revoked" }), 0);
    assert.equal(reason(standings, ONE), "credential_revoked");
    assert.equal(reason(standings, TWO), null);
  });

  it("ends a stop when keelie no longer answers", () => {
    const standings = new Standings();
    standings.stopped(ONE, 0);
    standings.read(answer("0"), 0, [ONE]);
    assert.deepEqual(standings.stopped(ONE, STOP_SECONDS), { reason: "credits", askNow: false });
    // The call passes, and keelie is asked at once.
    assert.deepEqual(standings.stopped(ONE, STOP_SECONDS + 1), { reason: null, askNow: true });
  });

  it("knows who to ask about", () => {
    const standings = new Standings();
    assert.deepEqual(standings.stopped(ONE, 0), { reason: null, askNow: true });
    assert.deepEqual(standings.stopped(ONE, 0), { reason: null, askNow: false });
    assert.deepEqual(standings.toAsk(0, false), [ONE]);

    standings.read(answer("5"), 0, [ONE]);
    assert.deepEqual(standings.toAsk(0, true), []);
    // An old standing, on a call.
    standings.stopped(ONE, STALE_SECONDS + 1);
    assert.deepEqual(standings.toAsk(STALE_SECONDS + 1, false), [ONE]);

    standings.read(answer("0"), 40, [ONE]);
    assert.deepEqual(standings.toAsk(40, false), []);
    assert.deepEqual(standings.toAsk(40, true), [ONE]);
    // Nobody calls any more.
    assert.deepEqual(standings.toAsk(40 + 3600, true), []);
  });

  it("passes a caller keelie does not know", () => {
    const standings = new Standings();
    standings.stopped(ONE, 0);
    standings.read(answer("0"), 0, [ONE]);
    standings.read({ standings: [] }, 1, [ONE]);
    assert.deepEqual(standings.stopped(ONE, 1), { reason: null, askNow: false });
  });

  it("stops nobody for an answer that is not a standing", () => {
    for (const bad of [
      null,
      [],
      {},
      { standings: null },
      { standings: [null, 3, {}, { client_id: 3 }] },
      answer("NaN"),
      answer("many"),
      answer(0),
    ]) {
      const standings = new Standings();
      standings.stopped(ONE, 0);
      standings.read(bad, 0);
      assert.equal(reason(standings, ONE), null, JSON.stringify(bad));
    }
  });

  it("holds a bounded number of callers", () => {
    const standings = new Standings(3);
    for (let n = 0; n < 10; n++) {
      const caller = { clientId: `client-${n}`, consumerId: null };
      standings.stopped(caller, n);
      standings.read(answer("5", { client: caller.clientId, subscription: `sub-${n}` }), n, [caller]);
    }
    assert.deepEqual(standings.size, { callers: 3, subscriptions: 3 });
    assert.deepEqual(standings.stopped({ clientId: "client-9", consumerId: null }, 10), {
      reason: null,
      askNow: false,
    });
  });
});
