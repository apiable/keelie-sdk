/**
 * How much each caller may still spend, counted down inside your own process.
 *
 * keelie tells the SDK the credits each caller has left. It answers so to every
 * usage report, and to a check of the callers it names. The SDK takes off the
 * cost of each call your app records, and refuses the next call when nothing is
 * left. keelie is never asked while a request waits.
 *
 * A caller is a `client_id`, with the `consumer_id` of a token for a person.
 * Callers of one subscription share its credits.
 *
 * What this does not promise:
 *
 * - A caller the process has not seen passes until keelie answers the first
 *   check. That takes one round trip, and it is so in each process.
 * - A call is counted when your app records it, at its end. Calls that start
 *   together all pass.
 * - Other processes spend the same credits. They are taken off with the next
 *   answer of keelie, at most one report interval later.
 * - When keelie has not answered for {@link STOP_SECONDS}, a stop ends. A lost
 *   answer must not refuse a Consumer who has paid. The token's own expiry is
 *   then the bound.
 *
 * Credits are counted in millionths, as `bigint`: keelie keeps six places.
 *
 * @internal
 */

export type StopReason = "credits" | "spend_limit" | "subscription_inactive" | "credential_revoked";

export interface Caller {
  readonly clientId: string;
  readonly consumerId: string | null;
}

/** A stop ends this long after keelie's last answer. */
export const STOP_SECONDS = 60;
/**
 * A caller whose standing is older is read again when it calls. A caller whose
 * use is reported never gets there: each report brings its standing.
 */
export const STALE_SECONDS = 30;
/**
 * A stopped caller is read at each interval, so a top-up lets it back in within
 * seconds. After this long without a call, it is not.
 */
export const FORGET_SECONDS = 3600;
/** The most callers held. The one that has not called for longest goes first. */
export const MAX_CALLERS = 10_000;

/** The credits that the callers of one subscription share. */
interface Account {
  callers: Set<Known>;
  /** `null` is no limit, or not known yet. */
  left: bigint | null;
  reason: StopReason;
  /** The id keelie gave. `null` until its first answer. */
  subscription: string | null;
}

interface Known {
  readonly caller: Caller;
  account: Account;
  calledAt: number;
  /** When keelie last answered for this caller. `null` before the first answer. */
  readAt: number | null;
  stopped: StopReason | null;
  /** The credits recorded here that keelie has not taken yet. */
  unreported: bigint;
}

/** The callers of this process. It does no I/O. Times are in seconds, of any one clock. */
export class Standings {
  readonly #max: number;
  // In the order of the last call, the oldest first.
  readonly #callers = new Map<string, Known>();
  readonly #accounts = new Map<string, Account>();
  readonly #asks = new Set<string>();

  constructor(maxCallers = MAX_CALLERS) {
    this.#max = maxCallers;
  }

  /** The number of callers and of subscriptions held. */
  get size(): { callers: number; subscriptions: number } {
    return { callers: this.#callers.size, subscriptions: this.#accounts.size };
  }

  /**
   * Why a call of `caller` is refused now, or `null`. And whether to ask keelie
   * at once: for a caller this process sees for the first time, and for a stop
   * that is too old.
   */
  stopped(caller: Caller, now: number): { reason: StopReason | null; askNow: boolean } {
    const key = keyOf(caller);
    const known = this.#callers.get(key);
    if (known === undefined) {
      this.#add(key, caller, now);
      this.#asks.add(key);
      return { reason: null, askNow: true };
    }
    known.calledAt = now;
    this.#callers.delete(key);
    this.#callers.set(key, known);
    if (known.readAt === null) {
      const first = !this.#asks.has(key);
      this.#asks.add(key);
      return { reason: null, askNow: first };
    }
    const age = now - known.readAt;
    if (age > STALE_SECONDS) this.#asks.add(key);
    const reason = reasonOf(known);
    // The stop has ended. If it still holds, the caller must not get a whole interval.
    if (age > STOP_SECONDS) return { reason: null, askNow: reason !== null };
    return { reason, askNow: false };
  }

  /** Take the cost of a call off. True when that leaves nothing, for the first time. */
  spend(caller: Caller, credits: bigint, now: number): boolean {
    const key = keyOf(caller);
    const known = this.#callers.get(key) ?? this.#add(key, caller, now);
    known.unreported += credits;
    const { account } = known;
    if (account.left === null || credits <= 0n) return false;
    const before = account.left;
    account.left -= credits;
    return before > 0n && account.left <= 0n;
  }

  /** keelie has the event, or never will. The cost stays taken off until the next answer. */
  settle(caller: Caller, credits: bigint): void {
    const known = this.#callers.get(keyOf(caller));
    if (known === undefined) return;
    known.unreported = known.unreported > credits ? known.unreported - credits : 0n;
  }

  /** The callers to ask keelie about. With `stopped`, the ones refused now too. */
  toAsk(now: number, stopped: boolean): Caller[] {
    const asks: Caller[] = [];
    for (const [key, known] of this.#callers) {
      const refused =
        stopped && now - known.calledAt < FORGET_SECONDS && reasonOf(known) !== null;
      if (refused || this.#asks.has(key)) asks.push(known.caller);
    }
    return asks;
  }

  /**
   * Take in the `standings` of an answer. A caller of `asked` that is not in it is
   * one keelie does not know: nothing stops it here. What is not a standing is
   * left out.
   */
  read(answer: unknown, now: number, asked: readonly Caller[] = []): void {
    const items = record(answer)?.["standings"];
    if (!Array.isArray(items)) return;
    const named = new Set(items.map((item: unknown) => this.#take(item, now)));
    for (const caller of asked) {
      const key = keyOf(caller);
      this.#asks.delete(key);
      const known = this.#callers.get(key);
      if (known === undefined || named.has(key)) continue;
      known.readAt = now;
      known.stopped = null;
      this.#move(known, newAccount(null));
    }
  }

  /** Take in one standing. Returns the key of its caller. */
  #take(item: unknown, now: number): string | null {
    const standing = record(item);
    const clientId = standing?.["client_id"];
    const consumerId = standing?.["consumer_id"] ?? null;
    if (typeof clientId !== "string" || (consumerId !== null && typeof consumerId !== "string")) {
      return null;
    }
    const key = keyOf({ clientId, consumerId });
    const known = this.#callers.get(key);
    const left = creditsLeft(standing?.["credits_left"]);
    if (known === undefined || left === undefined) return key;
    known.readAt = now;
    this.#asks.delete(key);
    const limitedBy = standing?.["limited_by"];
    if (limitedBy === "subscription_inactive" || limitedBy === "credential_revoked") {
      // The credits stay as they are: another credential of the subscription can still work.
      known.stopped = limitedBy;
      return key;
    }
    known.stopped = null;
    const subscription = standing?.["subscription_id"];
    if (typeof subscription === "string" && known.account.subscription !== subscription) {
      const account = this.#accounts.get(subscription) ?? newAccount(subscription);
      this.#move(known, account);
      this.#accounts.set(subscription, account);
    }
    const { account } = known;
    account.reason = limitedBy === "spend_limit" ? "spend_limit" : "credits";
    account.left = left;
    if (account.left !== null) {
      // keelie does not have these yet, so its number still holds them.
      for (const one of account.callers) account.left -= one.unreported;
    }
    return key;
  }

  #add(key: string, caller: Caller, now: number): Known {
    while (this.#callers.size >= this.#max) {
      const [oldest, gone] = this.#callers.entries().next().value!;
      this.#callers.delete(oldest);
      this.#asks.delete(oldest);
      this.#leave(gone);
    }
    const account = newAccount(null);
    const known: Known = { caller, account, calledAt: now, readAt: null, stopped: null, unreported: 0n };
    account.callers.add(known);
    this.#callers.set(key, known);
    return known;
  }

  #move(known: Known, account: Account): void {
    this.#leave(known);
    known.account = account;
    account.callers.add(known);
  }

  #leave(known: Known): void {
    const { account } = known;
    account.callers.delete(known);
    if (account.callers.size === 0 && account.subscription !== null) {
      this.#accounts.delete(account.subscription);
    }
  }
}

/** Credits in millionths, from a plain decimal with no sign. The caller checked its form. */
export function millionths(amount: string): bigint {
  const [whole, fraction = ""] = amount.split(".");
  return BigInt(whole + fraction.slice(0, 6).padEnd(6, "0"));
}

/** The credits of an answer. `null` is no limit, and `undefined` is not a number of credits. */
function creditsLeft(value: unknown): bigint | null | undefined {
  if (value === null || value === undefined) return null;
  if (typeof value !== "string") return undefined;
  const match = /^(-?)(\d{1,30}(?:\.\d{1,30})?)$/.exec(value);
  if (match === null) return undefined;
  const left = millionths(match[2]!);
  return match[1] === "-" ? -left : left;
}

function reasonOf(known: Known): StopReason | null {
  if (known.stopped !== null) return known.stopped;
  const { left, reason } = known.account;
  return left !== null && left <= 0n ? reason : null;
}

function newAccount(subscription: string | null): Account {
  return { callers: new Set(), left: null, reason: "credits", subscription };
}

/** One string for a caller. A name keelie accepts has no control character in it. */
function keyOf({ clientId, consumerId }: Caller): string {
  return `${clientId}\u0000${consumerId ?? ""}`;
}

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" ? (value as Record<string, unknown>) : null;
}
