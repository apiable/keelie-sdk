/**
 * Report usage to keelie in batches, off the request path.
 *
 * {@link UsageReporter.record} puts one event in a buffer in memory and returns.
 * It does no I/O and never awaits, so it adds no time to the request that calls
 * it. A timer sends the buffer to keelie's usage endpoint: when it holds a full
 * batch, and at each interval. The interval is 5 seconds unless you set another.
 *
 * What the SDK reports is telemetry. It feeds the Provider's dashboards and the
 * Consumer's spend cap. Apiable never puts it on an invoice.
 *
 * Each event carries its own idempotency key, and each batch carries an
 * `Idempotency-Key`. A batch that fails on the way is sent again later with the
 * same key and the same body, so keelie keeps each event once.
 *
 * A token for a person names its Consumer in `consumer_id`: its `azp` is an
 * agent's client, which serves every Consumer. Pass `claims.consumerId` to
 * `record()` with each event. keelie then burns that Consumer's credits. On a
 * credential's token it is `null`, and nothing is sent.
 *
 * An outcome is charged once. `record(..., { unit: "outcome", outcomeId })`
 * makes the event's key from the outcome ID, with
 * {@link KEELIE_OUTCOME_NAMESPACE}. The same outcome then has the same key on
 * every repeat, in every process and in every language, and keelie keeps the
 * key in every month. A repeat burns nothing.
 *
 * keelie answers each report with the credits its callers have left. The
 * reporter counts them down as your app records use, and
 * {@link UsageReporter.stopped} says why a call must be refused. The guards ask
 * it for you when you give them the reporter. The reporter also asks keelie, in
 * the background, about a caller it sees for the first time, and at each interval
 * about the callers it refuses.
 *
 * A report that fails never stops a request:
 *
 * - A network error, a `401`, `408`, `409`, `429` or a `5xx` keeps the batch.
 *   The reporter sends it again after one interval. It does not read
 *   `Retry-After`.
 * - A batch that keelie answers with `401` or `409` five times is dropped, with
 *   a log line. Those answers rarely change, and the batch must not block the
 *   buffer for good.
 * - Any other answer drops the batch, with a log line. A retry gets the same
 *   answer. `usage-out-of-range` is one of these: the batch would take a counter
 *   or a balance past the largest value keelie keeps.
 * - When the buffer is full, the oldest event goes, and a log line counts it.
 *
 * keelie refuses an event older than the start of the previous month. After an
 * outage that long, a batch that holds such an event is dropped.
 *
 * Nothing is written to disk, and the timer does not keep the process alive.
 * {@link UsageReporter.close} sends what is left at shutdown. Events it cannot
 * send in time are lost, with a log line. On a serverless platform, await
 * `close()` before the invocation ends, or the events in the buffer are lost.
 */

import { randomUUID } from "node:crypto";

import type { KeelieFetch } from "./credential.js";
import { errorName, log } from "./log.js";
import { Standings, millionths, type Caller, type StopReason } from "./standings.js";
import type { Claims } from "./tokens.js";
import { parseUuid, uuid5 } from "./uuid.js";

/** The one place that names keelie's usage endpoints. */
export const USAGE_PATH = "/usage-events:report";
export const STANDINGS_PATH = "/usage-standings:check";

export type Unit = "request" | "tool_call" | "token" | "outcome";
const UNITS: ReadonlySet<string> = new Set(["request", "tool_call", "token", "outcome"]);

/**
 * The namespace of an outcome's key: `uuid5(KEELIE_OUTCOME_NAMESPACE, outcomeId)`.
 * Fixed for good, and the same in every language. A UUIDv5 and not a random key:
 * the key must be the same on every repeat of the outcome, so that keelie
 * charges it once.
 */
export const KEELIE_OUTCOME_NAMESPACE = "a29fa190-9b27-5a07-a1ba-3a0902a3bdcc";

// What keelie takes in one event, and in one batch.
export const MAX_NAME_LENGTH = 255;
const MAX_AMOUNT_DIGITS = 10; // 10 ** 9, the largest amount, has ten digits
const PLACES = 6;
export const MAX_BATCH_SIZE = 1000;
export const BATCH_SIZE = 50;
/**
 * At most 5 seconds. A Consumer's balance may go below zero for 60 seconds at
 * most, and that window must hold one flush, one failed flush, a retry and a
 * burst.
 */
export const FLUSH_INTERVAL_SECONDS = 5;
export const MAX_BUFFERED_EVENTS = 10_000;
export const CLOSE_TIMEOUT_SECONDS = 10;
// The most callers keelie takes in one check.
const MAX_CHECKED_CALLERS = 1000;
// A pause after a check that did not wait for the interval, so a process that
// meets many new callers asks about them together.
const CHECK_PAUSE_SECONDS = 0.25;

// The answers that can change on a retry. Every other failure drops the batch.
// A `401` is one: the credential mints a new token for the next try.
const RETRY_STATUSES: ReadonlySet<number> = new Set([401, 408, 409, 429]);

// Of those, the answers that rarely change. A batch gets one of them this many
// times at most, then it is dropped.
const REFUSED_STATUSES: ReadonlySet<number> = new Set([401, 409]);
export const MAX_REFUSED_SENDS = 5;

// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f]/;
const PROBLEM_CODE = /^[a-z0-9-]{1,64}$/;

/**
 * An amount: a whole number, a decimal with at most six places, or a string
 * that holds one, such as `"0.25"`. A string keeps exact cents that a `number`
 * cannot.
 */
export type Amount = number | bigint | string;

export interface RecordOptions {
  unit?: Unit;
  quantity?: Amount;
  /** What the call costs the Consumer's balance. Leave it out when the call is free. */
  credits?: Amount | null;
  /**
   * The outcome of a `unit: "outcome"` event, such as the ID of the job. It must
   * be unique across all your Consumers. The event's key is made from it, so
   * keelie charges the outcome once, however often it is reported. An outcome
   * with credits needs it. Any other unit must not have it.
   */
  outcomeId?: string | null;
  /**
   * `claims.consumerId`: the Consumer of a token for a person, whose credits the
   * call burns. Always pass it. It is `null` on a credential's token: keelie
   * refuses a `consumer_id` there. keelie refuses a batch with an event of an
   * agent's client that has no `consumer_id`.
   */
  consumerId?: string | null;
}

export interface UsageReporterOptions {
  batchSize?: number;
  flushIntervalSeconds?: number;
  maxBufferedEvents?: number;
}

type EventBody = Record<string, string>;
type Batch = { key: string; body: string; events: EventBody[]; refused: number };

/**
 * Collects usage events and sends them to keelie in batches, in the background.
 *
 * `keelie` sends a request to keelie with the auth of a credential that may
 * report usage: use {@link sdkCredential}.
 *
 * Make one reporter for the process. The first `record()` or `stopped()` starts
 * its timer.
 * Call {@link close} when the process shuts down, after the server has finished
 * its last request. The timer does not keep the process alive.
 */
export class UsageReporter {
  readonly #keelie: KeelieFetch;
  readonly #batchSize: number;
  readonly #interval: number;
  readonly #max: number;
  #events: EventBody[] = [];
  // The batch on its way, kept as sent: a retry repeats its key and its body.
  #pending: Batch | null = null;
  #dropped = 0;
  #closed = false;
  // `close()` has returned. A later `record()` logs its own drop.
  #shutDown = false;
  // Events given to `record()` while `close()` runs. Its log line counts them.
  #late = 0;
  // `close()` gave up waiting. The flush on its way sends no further batch.
  #abandoned = false;
  #timer: NodeJS.Timeout | null = null;
  #flushing: Promise<boolean> | null = null;
  readonly #standings = new Standings();
  // When the interval ends. `null` until the timer first starts.
  #due: number | null = null;
  // A round of the background work is on its way. It sets the timer at its end.
  #busy = false;
  // There is work that must not wait for the interval, and it may start from here on.
  #woken = false;
  #pausedUntil = 0;
  // Whether that work is the buffer: it must be sent before the interval ends.
  #hurry = false;
  // After a failure of keelie or the network, nothing is sent before the next
  // interval, whatever fills the buffer. Then the same batch goes again.
  #sent = true;
  // The same for the checks. A keelie that answers no check still gets the full
  // batches. An outage writes one log line, and not one for each check.
  #answered = true;

  constructor(keelie: KeelieFetch, options: UsageReporterOptions = {}) {
    const batchSize = options.batchSize ?? BATCH_SIZE;
    const interval = options.flushIntervalSeconds ?? FLUSH_INTERVAL_SECONDS;
    const max = options.maxBufferedEvents ?? MAX_BUFFERED_EVENTS;
    if (!Number.isInteger(batchSize) || batchSize < 1 || batchSize > MAX_BATCH_SIZE) {
      throw new RangeError(`batchSize must be from 1 to ${MAX_BATCH_SIZE}`);
    }
    if (!(interval > 0)) throw new RangeError("flushIntervalSeconds must be more than 0");
    if (!Number.isInteger(max) || max < batchSize) {
      throw new RangeError("maxBufferedEvents must be at least batchSize");
    }
    this.#keelie = keelie;
    this.#batchSize = batchSize;
    this.#interval = interval;
    this.#max = max;
  }

  /**
   * Put one event in the buffer, and return at once.
   *
   * `clientId` is the `azp` of the Consumer's token. `capabilityKey` names the
   * route or the tool that was called.
   *
   * It never throws and never waits. An event keelie would refuse is logged and
   * left out, so it cannot cost the other events of its batch. An option given
   * as `null` counts as left out, as `None` does in Python: `credits`,
   * `outcomeId` and `consumerId` take no value, and `options` itself takes the
   * defaults. A `unit` or a `quantity` of `null` is refused, as in Python.
   *
   * After `close()` has begun, the event is dropped and counted in the
   * `apiable.usage_dropped ... reason=closed` log line.
   */
  record(clientId: string, capabilityKey: string, options?: RecordOptions | null): void {
    if (this.#closed) {
      this.#dropLate();
      return;
    }
    let event: EventBody | null;
    try {
      event = usageEvent(clientId, capabilityKey, options);
    } catch {
      // Nothing a caller passes may throw from here, such as an option whose
      // getter throws. The event is left out, as an invalid one is.
      try {
        log.warn("apiable.usage_event_invalid reason=options");
      } catch {
        // Your logger failed. record() still does not throw.
      }
      return;
    }
    if (event === null) return;
    if (this.#events.length >= this.#max) {
      // The oldest event goes to take this one.
      this.#settle(this.#events.splice(0, 1));
      this.#dropped += 1;
    }
    this.#events.push(event);
    const empty = this.#standings.spend(callerOf(event), costOf(event), seconds());
    // With `empty` the last credits are gone: tell keelie now, so a top-up can
    // start and other processes hear of it.
    const now = empty || this.#events.length >= this.#batchSize;
    if (now) this.#hurry = true;
    this.#arm(now);
  }

  /**
   * Why the call of this token must be refused, or `null`. It makes no network
   * call and never throws.
   *
   * - `credits`: the balance is used up.
   * - `spend_limit`: the spend limit of this month is reached.
   * - `subscription_inactive`: the subscription is canceled, suspended or not paid.
   * - `credential_revoked`: the credential is revoked.
   *
   * Ask it at the start of a call, after the token verified. `tokenGuard` and
   * `mcpGuard` do so when they have the reporter. A caller this process has not
   * seen passes, and the reporter asks keelie about it at once.
   */
  stopped(claims: Claims): StopReason | null {
    if (this.#closed || !nameOk(claims.azp)) return null;
    const caller = { clientId: claims.azp, consumerId: claims.consumerId ?? null };
    const { reason, askNow } = this.#standings.stopped(caller, seconds());
    this.#arm(askNow);
    return reason;
  }

  /**
   * Start the timer. `record()` and `stopped()` start it too; this is for a
   * process that wants it running first.
   */
  start(): void {
    this.#arm(false);
  }

  /**
   * Stop the timer, and send what is in the buffer, once.
   *
   * If a batch fails, or `timeoutSeconds` pass, what is not sent is dropped,
   * with one log line. It never rejects.
   *
   * A batch still on its way at the timeout is not sent twice. It goes on, and
   * is logged as `apiable.usage_unconfirmed`, since keelie may still keep it. If
   * it then fails, it is logged as dropped.
   */
  async close(timeoutSeconds: number = CLOSE_TIMEOUT_SECONDS): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    if (this.#timer !== null) clearTimeout(this.#timer);
    this.#timer = null;
    let timeout: NodeJS.Timeout | undefined;
    let timedOut = false;
    const expired = new Promise<void>((resolve) => {
      timeout = setTimeout(() => {
        timedOut = true;
        resolve();
      }, timeoutSeconds * 1000);
    });
    try {
      // A flush already on its way finishes first; then one more sends the rest.
      // Never a second beside the first: it would send the same batch twice.
      if (this.#flushing !== null) await Promise.race([this.#flushing, expired]);
      if (!timedOut && this.#flushing === null) await Promise.race([this.#startFlush(), expired]);
    } finally {
      clearTimeout(timeout);
    }
    this.#shutDown = true;
    const flushing = this.#flushing;
    // The batch on its way is not lost yet. Everything else is.
    const onItsWay = flushing === null ? 0 : (this.#pending?.events.length ?? 0);
    const lost =
      this.#events.length + (flushing === null ? (this.#pending?.events.length ?? 0) : 0) + this.#late;
    this.#late = 0;
    if (flushing !== null) {
      this.#abandoned = true;
      if (onItsWay) log.warn(`apiable.usage_unconfirmed events=${onItsWay} reason=closed`);
      void flushing.then(() => {
        if (this.#pending !== null) {
          log.warn(`apiable.usage_dropped events=${this.#pending.events.length} reason=closed`);
        }
      });
    }
    if (lost) log.warn(`apiable.usage_dropped events=${lost} reason=closed`);
  }

  /** An event given to `record()` after `close()` began. It never throws. */
  #dropLate(): void {
    if (!this.#shutDown) {
      this.#late += 1;
      return;
    }
    try {
      log.warn("apiable.usage_dropped events=1 reason=closed");
    } catch {
      // Your logger failed. record() still does not throw.
    }
  }

  /** Make sure the timer runs, and with `now`, that it does not wait for the interval. */
  #arm(now: boolean): void {
    if (this.#closed) return;
    if (now) this.#woken = true;
    // The round on its way sets the timer. Otherwise only `now` can move it.
    if (this.#busy || (this.#timer !== null && !now)) return;
    this.#due ??= seconds() + this.#interval;
    const at =
      this.#woken && this.#sent ? Math.min(this.#due, this.#pausedUntil) : this.#due;
    if (this.#timer !== null) clearTimeout(this.#timer);
    this.#timer = setTimeout(() => void this.#round(), Math.max(at - seconds(), 0) * 1000);
    this.#timer.unref();
  }

  /** One round of the background work: send the buffer, then ask about callers. */
  async #round(): Promise<void> {
    this.#timer = null;
    this.#busy = true;
    this.#woken = false;
    // A timer can fire a little early.
    const atInterval = seconds() >= this.#due! - 0.001;
    let asked = 0;
    try {
      if (atInterval || this.#hurry) {
        this.#hurry = false;
        this.#sent = await this.#startFlush();
      }
      // The answers of a flush bring the standing of the callers in it. Ask for the rest.
      if (this.#sent && !this.#closed && (atInterval || this.#answered)) {
        asked = await this.#check(atInterval);
      }
    } catch (error) {
      // The reporter must outlive any failure.
      log.warn(`apiable.usage_flush_failed error=${errorName(error)}`);
      this.#sent = false;
    } finally {
      const now = seconds();
      if (atInterval || !this.#sent) this.#due = now + this.#interval;
      else if (asked > 0) this.#pausedUntil = now + CHECK_PAUSE_SECONDS;
      this.#busy = false;
      this.#arm(false);
    }
  }

  /**
   * Ask keelie what the callers in question may still spend. Returns how many
   * there were. If keelie does not answer, they stay in question.
   */
  async #check(stopped: boolean): Promise<number> {
    const callers = this.#standings.toAsk(seconds(), stopped);
    if (callers.length === 0) this.#answered = true;
    for (let start = 0; start < callers.length; start += MAX_CHECKED_CALLERS) {
      const some = callers.slice(start, start + MAX_CHECKED_CALLERS);
      const body = JSON.stringify({
        callers: some.map(({ clientId, consumerId }) =>
          consumerId === null ? { client_id: clientId } : { client_id: clientId, consumer_id: consumerId },
        ),
      });
      let failure: string | null = null;
      let answer: unknown = null;
      try {
        const response = await this.#keelie(STANDINGS_PATH, {
          method: "POST",
          body,
          headers: { "Content-Type": "application/json" },
        });
        if (response.ok) {
          answer = await json(response);
        } else {
          failure = `status=${response.status}`;
          await response.body?.cancel();
        }
      } catch (error) {
        failure ??= `error=${errorName(error)}`;
      }
      if (failure !== null) {
        if (this.#answered) log.warn(`apiable.standings_not_read callers=${some.length} ${failure}`);
        this.#answered = false;
        return callers.length;
      }
      this.#answered = true;
      this.#standings.read(answer, seconds(), some);
    }
    return callers.length;
  }

  /** Start a flush, the only one on its way. Its promise never rejects. */
  #startFlush(): Promise<boolean> {
    const flushing = this.#flush()
      .catch((error: unknown) => {
        // The reporter must outlive any failure.
        log.warn(`apiable.usage_flush_failed error=${errorName(error)}`);
        return false;
      })
      .then((done) => {
        this.#flushing = null;
        return done;
      });
    this.#flushing = flushing;
    return flushing;
  }

  /**
   * Send what is in the buffer now. False if a batch must be sent again later.
   *
   * Events that come in while it sends wait for the next flush. Otherwise a busy
   * process would send without end, a few events at a time, and never check its
   * callers.
   */
  async #flush(): Promise<boolean> {
    let waiting = this.#events.length;
    try {
      while (this.#pending !== null || waiting > 0) {
        // close() gave up: it counted what is left as lost, so send no more.
        if (this.#abandoned) return false;
        if (this.#pending === null) {
          this.#pending = this.#nextBatch();
          waiting -= this.#pending.events.length;
        }
        if (!(await this.#send(this.#pending))) return false;
        this.#pending = null;
      }
      return true;
    } finally {
      this.#logDropped();
    }
  }

  #nextBatch(): Batch {
    const events = this.#events.splice(0, this.#batchSize);
    return { key: randomUUID(), body: JSON.stringify({ events }), events, refused: 0 };
  }

  #settle(events: readonly EventBody[]): void {
    for (const event of events) this.#standings.settle(callerOf(event), costOf(event));
  }

  /** Send one batch. True when it is done with: kept by keelie, or dropped. */
  async #send(batch: Batch): Promise<boolean> {
    const { key, body, events } = batch;
    const count = events.length;
    let response: Response;
    try {
      response = await this.#keelie(USAGE_PATH, {
        method: "POST",
        body,
        headers: { "Content-Type": "application/json", "Idempotency-Key": key },
      });
    } catch (error) {
      log.warn(`apiable.usage_not_sent events=${count} error=${errorName(error)}`);
      return false;
    }
    const status = response.status;
    if (response.ok) {
      log.debug(`apiable.usage_sent events=${count}`);
      const answer = await json(response);
      // First the events, then the answer, which has them taken off already.
      this.#settle(events);
      this.#standings.read(answer, seconds());
      return true;
    }
    if (REFUSED_STATUSES.has(status)) {
      batch.refused += 1;
      if (batch.refused >= MAX_REFUSED_SENDS) {
        await response.body?.cancel();
        log.warn(`apiable.usage_dropped events=${count} reason=refused status=${status}`);
        this.#settle(events);
        return true;
      }
    }
    if (RETRY_STATUSES.has(status) || status >= 500) {
      await response.body?.cancel();
      log.warn(`apiable.usage_not_sent events=${count} status=${status}`);
      return false;
    }
    log.warn(
      `apiable.usage_dropped events=${count} status=${status} type=${await problemType(response)}`,
    );
    this.#settle(events);
    return true;
  }

  #logDropped(): void {
    if (this.#dropped) {
      log.warn(`apiable.usage_dropped events=${this.#dropped} reason=buffer_full`);
      this.#dropped = 0;
    }
  }
}

/** A clock that only goes forward, in seconds. */
function seconds(): number {
  return performance.now() / 1000;
}

function callerOf(event: EventBody): Caller {
  return { clientId: event["client_id"]!, consumerId: event["consumer_id"] ?? null };
}

function costOf(event: EventBody): bigint {
  return millionths(event["credits"] ?? "0");
}

/** The answer's body, or `null` when it is not JSON or does not arrive. */
async function json(response: Response): Promise<unknown> {
  try {
    return await response.json();
  } catch {
    return null;
  }
}

/** The event to send, or `null`, with a log line, when keelie would refuse it. */
function usageEvent(
  clientId: unknown,
  capabilityKey: unknown,
  options: RecordOptions | null | undefined,
): EventBody | null {
  if (options !== undefined && options !== null && (typeof options !== "object" || Array.isArray(options))) {
    log.warn("apiable.usage_event_invalid reason=options");
    return null;
  }
  // Read each option once: a getter could answer differently on a second read.
  // `null` is Python's `None`: no credits, no outcome, no Consumer. A `unit` or
  // a `quantity` of `null` is refused below, as Python refuses `None` there.
  const { unit = "request", quantity = 1, credits: givenCredits, outcomeId: givenOutcome, consumerId: givenConsumer } =
    (options ?? {}) as Record<string, unknown>;
  const credits = givenCredits ?? undefined;
  const outcomeId = givenOutcome ?? undefined;
  const consumerId = givenConsumer ?? undefined;
  const amount = formatAmount(quantity, true);
  const cost = credits === undefined ? null : formatAmount(credits, false);
  const consumer = consumerId === undefined ? null : parseUuid(consumerId);
  let reason: string | null = null;
  if (!nameOk(clientId)) reason = "client_id";
  else if (!nameOk(capabilityKey)) reason = "capability_key";
  else if (typeof unit !== "string" || !UNITS.has(unit)) reason = "unit";
  else if (amount === null) reason = "quantity";
  else if (credits !== undefined && cost === null) reason = "credits";
  else if (outcomeId !== undefined && (unit !== "outcome" || !nameOk(outcomeId))) {
    reason = "outcome_id";
  } else if (outcomeId === undefined && unit === "outcome" && cost !== null && /[1-9]/.test(cost)) {
    // Without the ID, each repeat of the outcome would burn the balance again.
    reason = "outcome_id";
  } else if (consumerId !== undefined && consumer === null) {
    reason = "consumer_id";
  }
  if (reason !== null) {
    // A fixed word: the value can come from the request, and stays out of the log.
    log.warn(`apiable.usage_event_invalid reason=${reason}`);
    return null;
  }
  const event: EventBody = {
    idempotency_key:
      outcomeId === undefined ? randomUUID() : uuid5(KEELIE_OUTCOME_NAMESPACE, outcomeId as string),
    client_id: clientId as string,
    capability_key: capabilityKey as string,
    unit: unit as string,
    quantity: amount!,
    ts: new Date().toISOString(),
  };
  if (cost !== null) event["credits"] = cost;
  if (consumer !== null) event["consumer_id"] = consumer;
  return event;
}

function nameOk(name: unknown): name is string {
  return (
    typeof name === "string" &&
    name.length > 0 &&
    name.length <= MAX_NAME_LENGTH &&
    !CONTROL.test(name)
  );
}

/**
 * The amount as keelie reads it, a plain decimal string with no sign and at most
 * six places, or `null` if keelie would refuse it.
 */
export function formatAmount(value: unknown, positive: boolean): string | null {
  let text: string;
  if (typeof value === "bigint") {
    text = value.toString();
  } else if (typeof value === "number") {
    if (!Number.isFinite(value) || Object.is(value, -0)) return null;
    // The shortest decimal that reads back as this number. An exponent means
    // more places, or more digits, than keelie keeps.
    text = String(value);
  } else if (typeof value === "string") {
    text = value;
  } else {
    return null;
  }
  const match = /^(\d+)(?:\.(\d+))?$/.exec(text);
  if (match === null) return null;
  const whole = match[1]!.replace(/^0+(?=\d)/, "");
  let fraction = match[2] ?? "";
  // Zeros past the sixth place change nothing, and keelie reads six at most.
  if (fraction.length > PLACES) {
    if (/[1-9]/.test(fraction.slice(PLACES))) return null;
    fraction = fraction.slice(0, PLACES);
  }
  if (whole.length > MAX_AMOUNT_DIGITS) return null;
  if (whole.length === MAX_AMOUNT_DIGITS && (whole !== "1000000000" || /[1-9]/.test(fraction))) {
    return null;
  }
  if (positive && !/[1-9]/.test(whole + fraction)) return null;
  return fraction === "" ? whole : `${whole}.${fraction}`;
}

/** The last segment of the problem's `type`, such as `usage-out-of-range`. */
async function problemType(response: Response): Promise<string> {
  const problem = await json(response);
  const kind =
    problem !== null && typeof problem === "object" && !Array.isArray(problem)
      ? (problem as Record<string, unknown>)["type"]
      : undefined;
  if (typeof kind !== "string") return "unknown";
  const code = kind.replace(/\/+$/, "").split("/").pop() ?? "";
  // keelie's codes are short and plain. Anything else stays out of the log.
  return PROBLEM_CODE.test(code) ? code : "unknown";
}
