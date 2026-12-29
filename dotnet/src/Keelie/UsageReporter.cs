using System.Diagnostics;
using System.Globalization;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Keelie;

/// <summary>What a usage event counts.</summary>
public enum UsageUnit
{
    /// <summary>One call of a route. Sent as <c>request</c>.</summary>
    Request,

    /// <summary>One call of an MCP tool. Sent as <c>tool_call</c>.</summary>
    ToolCall,

    /// <summary>Tokens, such as of a model. Sent as <c>token</c>.</summary>
    Token,

    /// <summary>One outcome, such as a finished job. Sent as <c>outcome</c>.</summary>
    Outcome,
}

/// <summary>Options of <see cref="UsageReporter"/>.</summary>
public sealed class UsageReporterOptions
{
    /// <summary>Events in one batch, from 1 to 1000. A full batch is sent at once. 50.</summary>
    public int BatchSize { get; init; } = UsageReporter.DefaultBatchSize;

    /// <summary>The reporter sends what waits at least this often. Keep it at 5 seconds or less. 5 seconds.</summary>
    public TimeSpan FlushInterval { get; init; } = UsageReporter.DefaultFlushInterval;

    /// <summary>When the buffer is full, the oldest event goes, with a log line. 10,000.</summary>
    public int MaxBufferedEvents { get; init; } = UsageReporter.DefaultMaxBufferedEvents;
}

/// <summary>
/// Collects usage events and sends them to keelie in batches, in the background.
/// </summary>
/// <remarks>
/// <see cref="Record"/> puts one event in a buffer in memory and returns. It does no I/O and never
/// waits on the network, so it adds no time to the request that calls it. A background task sends
/// the buffer to keelie's usage endpoint: when it holds a full batch, and at each interval.
/// <para>
/// What the SDK reports is telemetry. It feeds the Provider's dashboards and the Consumer's spend
/// cap. Apiable never puts it on an invoice.
/// </para>
/// <para>
/// Each event carries its own idempotency key, and each batch carries an <c>Idempotency-Key</c>. A
/// batch that fails on the way is sent again later with the same key and the same body, so keelie
/// keeps each event once. An outcome's key is made from its outcome ID, so the same outcome has the
/// same key on every repeat, in every process and in every language.
/// </para>
/// <para>
/// keelie answers each report with the credits its callers have left. The reporter counts them down
/// as your app records use, and <see cref="Stopped"/> says why a call must be refused. The guards ask
/// it for you when you give them the reporter. The reporter also asks keelie, in the background, about
/// a caller it sees for the first time, and at each interval about the callers it refuses.
/// </para>
/// <para>A report that fails never stops a request:</para>
/// <list type="bullet">
/// <item>A network error, a <c>401</c>, <c>408</c>, <c>409</c>, <c>429</c> or a <c>5xx</c> keeps the
/// batch. The reporter sends it again after one interval. It does not read <c>Retry-After</c>.</item>
/// <item>A batch that keelie answers with <c>401</c> or <c>409</c> 5 times is dropped, with a log
/// line: <c>apiable.usage_dropped events=N reason=refused</c>. A revoked credential gets these
/// answers for good, and the batch must not block the batches after it.</item>
/// <item>Any other answer drops the batch, with a log line. A retry gets the same answer.</item>
/// <item>When the buffer is full, the oldest event goes, and a log line counts it.</item>
/// </list>
/// <para>
/// Nothing is written to disk. <see cref="CloseAsync"/> sends what is left at shutdown. Events it
/// cannot send in time are lost, with a log line.
/// </para>
/// </remarks>
public sealed class UsageReporter : IAsyncDisposable
{
    /// <summary>The one place that names keelie's usage endpoint.</summary>
    public const string Path = "/usage-events:report";

    /// <summary>The one place that names keelie's check of what callers have left.</summary>
    public const string StandingsPath = "/usage-standings:check";

    /// <summary>
    /// The namespace of an outcome's key: <c>uuid5(KeelieOutcomeNamespace, outcomeId)</c>. Fixed for
    /// good, and the same in every language. A UUIDv5 and not a random key: the key must be the same
    /// on every repeat of the outcome, so that keelie charges it once.
    /// </summary>
    public static readonly Guid KeelieOutcomeNamespace = new("a29fa190-9b27-5a07-a1ba-3a0902a3bdcc");

    /// <summary>Events in one batch.</summary>
    public const int DefaultBatchSize = 50;

    /// <summary>The most events keelie takes in one batch.</summary>
    public const int MaxBatchSize = 1000;

    /// <summary>The most events the buffer holds.</summary>
    public const int DefaultMaxBufferedEvents = 10_000;

    /// <summary>
    /// At most 5 seconds. A Consumer's balance may go below zero for 60 seconds at most, and that
    /// window must hold one flush, one failed flush, a retry and a burst.
    /// </summary>
    public static readonly TimeSpan DefaultFlushInterval = TimeSpan.FromSeconds(5);

    /// <summary>How long <see cref="CloseAsync"/> tries to send what is left.</summary>
    public static readonly TimeSpan DefaultCloseTimeout = TimeSpan.FromSeconds(10);

    // How many times a batch may be answered 401 or 409 before it is dropped.
    private const int MaxRefusals = 5;

    // The most callers keelie takes in one check.
    private const int MaxCheckedCallers = 1000;

    private const int MaxNameLength = 255;
    private const decimal MaxAmount = 1_000_000_000m;
    private const string Category = "Keelie.UsageReporter";

    // A pause after a check that did not wait for the interval, so a process that meets many new
    // callers asks about them together.
    private static readonly TimeSpan CheckPause = TimeSpan.FromSeconds(0.25);

    private static readonly Regex ProblemCode = new("^[a-z0-9-]{1,64}$", RegexOptions.CultureInvariant);

    private readonly HttpClient _keelie;
    private readonly int _batchSize;
    private readonly TimeSpan _interval;
    private readonly int _max;
    private readonly object _gate = new();
    private readonly LinkedList<Buffered> _events = new();
    private readonly SemaphoreSlim _wake = new(0, 1);
    private readonly CancellationTokenSource _stop = new();
    // Ends the batch on its way. CloseAsync cancels it only when it gives up.
    private readonly CancellationTokenSource _abandon = new();
    private readonly Standings _standings = new();
    // The batch on its way, kept as sent: a retry repeats its key and its body. Only the one
    // flushing task reads or writes it.
    private Batch? _pending;
    private int _dropped;
    private bool _closed;
    // The buffer must be sent before the interval ends.
    private bool _hurry;
    // False after a check that failed, so an outage writes one log line and not one each time.
    private bool _checksWork = true;
    private Task? _task;

    /// <summary>A reporter that sends through <paramref name="keelie"/>.</summary>
    /// <param name="keelie">
    /// keelie's address as its <see cref="HttpClient.BaseAddress"/>, and the auth of a credential
    /// that may report usage: use <see cref="SdkCredential.CreateClient"/>. It is not disposed here.
    /// </param>
    /// <param name="options">The batch size, the interval and the size of the buffer.</param>
    /// <exception cref="ArgumentOutOfRangeException">An option is out of range.</exception>
    public UsageReporter(HttpClient keelie, UsageReporterOptions? options = null)
    {
        KeelieHttp.RequireBaseAddress(keelie, nameof(keelie));
        options ??= new UsageReporterOptions();
        if (options.BatchSize is < 1 or > MaxBatchSize)
        {
            throw new ArgumentOutOfRangeException(nameof(options), $"BatchSize must be from 1 to {MaxBatchSize}");
        }
        if (options.FlushInterval <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "FlushInterval must be more than 0");
        }
        if (options.MaxBufferedEvents < options.BatchSize)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxBufferedEvents must be at least BatchSize");
        }
        _keelie = keelie;
        _batchSize = options.BatchSize;
        _interval = options.FlushInterval;
        _max = options.MaxBufferedEvents;
    }

    /// <summary>Put one event in the buffer, and return at once.</summary>
    /// <remarks>
    /// It never throws and never waits on the network. An event keelie would refuse is logged and
    /// left out, so it cannot cost the other events of its batch.
    /// </remarks>
    /// <param name="clientId"><c>claims.Azp</c>: the Consumer's credential, or the agent's client on a token for a person.</param>
    /// <param name="capabilityKey">The route or the tool that was called, such as <c>GET /v1/orders/{orderId}</c>. 255 characters at most.</param>
    /// <param name="unit">What the event counts.</param>
    /// <param name="quantity">How many units: more than 0, at most six decimal places.</param>
    /// <param name="credits">What the call costs the Consumer's balance. Leave it out when the call is free.</param>
    /// <param name="outcomeId">
    /// The ID of the outcome of a <see cref="UsageUnit.Outcome"/> event, such as the ID of the job.
    /// It must be unique across all your Consumers. keelie charges the outcome once, however often it
    /// is reported. An outcome with credits needs it. Any other unit must not have it.
    /// </param>
    /// <param name="consumerId">
    /// <c>claims.ConsumerId</c>: the Consumer of a token for a person, whose credits the call burns.
    /// Always pass it. It is <see langword="null"/> on a credential's token, and nothing is sent.
    /// </param>
    public void Record(
        string clientId,
        string capabilityKey,
        UsageUnit unit = UsageUnit.Request,
        decimal quantity = 1,
        decimal? credits = null,
        string? outcomeId = null,
        Guid? consumerId = null)
    {
        lock (_gate)
        {
            if (_closed)
            {
                return;
            }
        }
        var amount = FormatAmount(quantity, positive: true);
        var cost = credits is { } c ? FormatAmount(c, positive: false) : null;
        var unitName = UnitName(unit);
        string? reason = null;
        if (!NameOk(clientId))
        {
            reason = "client_id";
        }
        else if (!NameOk(capabilityKey))
        {
            reason = "capability_key";
        }
        else if (unitName is null)
        {
            reason = "unit";
        }
        else if (amount is null)
        {
            reason = "quantity";
        }
        else if (credits is not null && cost is null)
        {
            reason = "credits";
        }
        else if (outcomeId is not null && (unit != UsageUnit.Outcome || !NameOk(outcomeId)))
        {
            reason = "outcome_id";
        }
        else if (outcomeId is null && unit == UsageUnit.Outcome && credits > 0)
        {
            // Without the ID, each repeat of the outcome would burn the balance again.
            reason = "outcome_id";
        }
        if (reason is not null)
        {
            // A fixed word: the value can come from the request, and stays out of the log.
            Log.Warn(Category, "apiable.usage_event_invalid reason={Reason}", reason);
            return;
        }

        var key = outcomeId is null ? Guid.NewGuid() : Uuid5.Create(KeelieOutcomeNamespace, outcomeId);
        var json = Compat.WriteJson(writer =>
        {
            writer.WriteString("idempotency_key", key.ToString("D"));
            writer.WriteString("client_id", clientId);
            writer.WriteString("capability_key", capabilityKey);
            writer.WriteString("unit", unitName);
            writer.WriteString("quantity", amount);
            writer.WriteString("ts", DateTimeOffset.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'+00:00'", CultureInfo.InvariantCulture));
            if (cost is not null)
            {
                writer.WriteString("credits", cost);
            }
            if (consumerId is { } consumer)
            {
                writer.WriteString("consumer_id", consumer.ToString("D"));
            }
        });

        var buffered = new Buffered(json, new Caller(clientId, consumerId), credits ?? 0);
        bool now;
        lock (_gate)
        {
            if (_closed)
            {
                return;
            }
            if (_events.Count >= _max)
            {
                // The oldest event goes to take this one.
                Settle([_events.First!.Value]);
                _events.RemoveFirst();
                _dropped++;
            }
            var empty = _standings.Spend(buffered.Caller, buffered.Cost, Now());
            _events.AddLast(buffered);
            // With empty, the last credits are gone: tell keelie now, so a top-up can start and
            // other processes hear of it.
            now = empty || _events.Count >= _batchSize;
            _hurry |= now;
            _task ??= Task.Run(RunAsync);
        }
        if (now)
        {
            Wake();
        }
    }

    /// <summary>
    /// Why the call of this token must be refused, or <see langword="null"/> when it may run. It makes
    /// no network call and never throws.
    /// </summary>
    /// <remarks>
    /// Ask it at the start of a call, after the token verified. The guards of Keelie.AspNetCore do so
    /// when they have the reporter. A caller this process has not seen passes, and the reporter asks
    /// keelie about it at once.
    /// </remarks>
    /// <param name="claims">The claims of the verified token.</param>
    public StopReason? Stopped(Claims claims)
    {
        if (claims is null || !NameOk(claims.Azp))
        {
            return null;
        }
        lock (_gate)
        {
            if (_closed)
            {
                return null;
            }
            _task ??= Task.Run(RunAsync);
        }
        var (reason, askNow) = _standings.Stopped(new Caller(claims.Azp, claims.ConsumerId), Now());
        if (askNow)
        {
            Wake();
        }
        return reason;
    }

    /// <summary>
    /// Start the background task. <see cref="Record"/> and <see cref="Stopped"/> start it too; this is
    /// for a process that wants it running first.
    /// </summary>
    public void Start()
    {
        lock (_gate)
        {
            if (!_closed)
            {
                _task ??= Task.Run(RunAsync);
            }
        }
    }

    /// <summary>
    /// Stop the background task, and send what is in the buffer, once.
    /// </summary>
    /// <remarks>
    /// A batch on its way finishes first. If a batch fails, or <paramref name="timeout"/> passes, what
    /// is not sent is dropped, with one log line. A batch still on its way then is logged as
    /// unconfirmed: keelie can still keep it. It never throws.
    /// </remarks>
    /// <param name="timeout">How long to try. 10 seconds unless you give another.</param>
    public async Task CloseAsync(TimeSpan? timeout = null)
    {
        Task? task;
        lock (_gate)
        {
            if (_closed)
            {
                return;
            }
            _closed = true;
            task = _task;
        }
        using var expired = new CancellationTokenSource(timeout ?? DefaultCloseTimeout);
        await _stop.CancelAsync().ConfigureAwait(false);
        if (task is not null)
        {
            // A second send beside the first would get a 409, and would be logged as lost.
            using (expired.Token.Register(_abandon.Cancel))
            {
                await task.ConfigureAwait(false);
            }
        }
        try
        {
            await FlushAsync(expired.Token).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Timed out, or failed: what is left is counted below.
        }
        int lost;
        lock (_gate)
        {
            lost = _events.Count;
        }
        if (_pending is { Unconfirmed: true } sending)
        {
            Log.Warn(Category, "apiable.usage_unconfirmed events={Events} reason=closed", sending.Events.Count);
        }
        else
        {
            lost += _pending?.Events.Count ?? 0;
        }
        if (lost > 0)
        {
            Log.Warn(Category, "apiable.usage_dropped events={Events} reason=closed", lost);
        }
    }

    /// <summary>The same as <see cref="CloseAsync"/>, with its default timeout.</summary>
    public async ValueTask DisposeAsync() => await CloseAsync().ConfigureAwait(false);

    private void Wake()
    {
        try
        {
            if (_wake.CurrentCount == 0)
            {
                _wake.Release();
            }
        }
        catch (SemaphoreFullException)
        {
            // Already awake.
        }
    }

    /// <summary>A clock that only goes forward.</summary>
    private static TimeSpan Now() => Stopwatch.GetElapsedTime(0);

    private async Task RunAsync()
    {
        var stop = _stop.Token;
        var due = Now() + _interval;
        // After a failure of keelie or the network, nothing is sent before the next interval, whatever
        // fills the buffer. Then the same batch goes again.
        var sent = true;
        // The same for the checks. A keelie that answers no check still gets the full batches.
        var answered = true;
        try
        {
            while (true)
            {
                var wait = due - Now();
                if (wait > TimeSpan.Zero)
                {
                    if (sent)
                    {
                        await _wake.WaitAsync(wait, stop).ConfigureAwait(false);
                    }
                    else
                    {
                        await Task.Delay(wait, stop).ConfigureAwait(false);
                    }
                }
                stop.ThrowIfCancellationRequested();
                // Clear the wake: a batch that fills while this round runs wakes the next.
                _wake.Wait(0, CancellationToken.None);
                // A timer counts whole milliseconds, so it can end a little early.
                var atInterval = Now() >= due - TimeSpan.FromMilliseconds(1);
                bool flush;
                lock (_gate)
                {
                    flush = atInterval || _hurry;
                    _hurry = false;
                }
                var asked = 0;
                try
                {
                    if (flush)
                    {
                        // Not the stop: a batch on its way finishes, and is not sent a second time beside itself.
                        sent = await FlushAsync(_abandon.Token).ConfigureAwait(false);
                    }
                    // The answers of a flush bring the standing of the callers in it. Ask for the rest.
                    if (sent && (atInterval || answered))
                    {
                        (asked, answered) = await CheckAsync(atInterval, stop).ConfigureAwait(false);
                    }
                }
                catch (Exception error) when (!stop.IsCancellationRequested)
                {
                    // The task must outlive any failure.
                    Log.Warn(Category, "apiable.usage_flush_failed error={Error}", Log.ErrorName(error));
                    sent = false;
                }
                if (atInterval || !sent)
                {
                    due = Now() + _interval;
                }
                else if (asked > 0)
                {
                    await Task.Delay(CheckPause < _interval ? CheckPause : _interval, stop).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            // CloseAsync sends what is left.
        }
    }

    /// <summary>
    /// Ask keelie what the callers in question may still spend. Returns how many there were, and
    /// false if keelie did not answer: they stay in question.
    /// </summary>
    private async Task<(int Asked, bool Answered)> CheckAsync(bool stopped, CancellationToken cancel)
    {
        var callers = _standings.ToAsk(Now(), stopped);
        foreach (var some in callers.Chunk(MaxCheckedCallers))
        {
            var body = Compat.WriteJson(writer =>
            {
                writer.WriteStartArray("callers");
                foreach (var (clientId, consumerId) in some)
                {
                    writer.WriteStartObject();
                    writer.WriteString("client_id", clientId);
                    if (consumerId is { } consumer)
                    {
                        writer.WriteString("consumer_id", consumer.ToString("D"));
                    }
                    writer.WriteEndObject();
                }
                writer.WriteEndArray();
            });
            object? status = null;
            string? failure = null;
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, KeelieHttp.UriFor(_keelie, StandingsPath));
                request.Content = new ByteArrayContent(Encoding.UTF8.GetBytes(body));
                request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
                using var response = await _keelie.SendAsync(request, cancel).ConfigureAwait(false);
                if (response.IsSuccessStatusCode)
                {
                    await ReadStandingsAsync(response, some, cancel).ConfigureAwait(false);
                }
                else
                {
                    status = (int)response.StatusCode;
                }
            }
            catch (Exception error) when (!cancel.IsCancellationRequested)
            {
                failure = Log.ErrorName(error);
            }
            if (status is not null || failure is not null)
            {
                if (_checksWork && status is not null)
                {
                    Log.Warn(Category, "apiable.standings_not_read callers={Callers} status={Status}", some.Length, status);
                }
                else if (_checksWork)
                {
                    Log.Warn(Category, "apiable.standings_not_read callers={Callers} error={Error}", some.Length, failure);
                }
                _checksWork = false;
                return (callers.Count, false);
            }
            _checksWork = true;
        }
        return (callers.Count, true);
    }

    /// <summary>Take in what an answer says its callers have left. An answer that is not JSON says nothing.</summary>
    private async Task ReadStandingsAsync(HttpResponseMessage response, IReadOnlyCollection<Caller>? asked, CancellationToken cancel)
    {
        var body = await response.Content.ReadAsByteArrayAsync(cancel).ConfigureAwait(false);
        try
        {
            using var answer = JsonDocument.Parse(body);
            if (Compat.AllText(answer.RootElement))
            {
                _standings.Read(answer.RootElement, Now(), asked);
            }
        }
        catch (JsonException)
        {
        }
    }

    /// <summary>Send what is in the buffer now. False if a batch must be sent again later.</summary>
    /// <remarks>
    /// Events that come in while it sends wait for the next flush. Otherwise a busy process would send
    /// without end, a few events at a time, and never check its callers.
    /// </remarks>
    private async Task<bool> FlushAsync(CancellationToken cancel)
    {
        int waiting;
        lock (_gate)
        {
            waiting = _events.Count;
        }
        try
        {
            while (true)
            {
                if (_pending is null)
                {
                    _pending = waiting > 0 ? NextBatch() : null;
                    if (_pending is null)
                    {
                        return true;
                    }
                    waiting -= _pending.Events.Count;
                }
                if (!await SendAsync(_pending, cancel).ConfigureAwait(false))
                {
                    return false;
                }
                _pending = null;
            }
        }
        finally
        {
            LogDropped();
        }
    }

    private Batch? NextBatch()
    {
        var body = new StringBuilder("{\"events\":[");
        var events = new List<Buffered>();
        lock (_gate)
        {
            while (_events.First is { } first && events.Count < _batchSize)
            {
                if (events.Count > 0)
                {
                    body.Append(',');
                }
                body.Append(first.Value.Json);
                _events.RemoveFirst();
                events.Add(first.Value);
            }
        }
        if (events.Count == 0)
        {
            return null;
        }
        body.Append("]}");
        return new Batch(Guid.NewGuid().ToString("D"), Encoding.UTF8.GetBytes(body.ToString()), events);
    }

    private void Settle(IEnumerable<Buffered> events)
    {
        foreach (var one in events)
        {
            _standings.Settle(one.Caller, one.Cost);
        }
    }

    /// <summary>Send one batch. True when it is done with: kept by keelie, or dropped.</summary>
    private async Task<bool> SendAsync(Batch batch, CancellationToken cancel)
    {
        cancel.ThrowIfCancellationRequested();
        HttpResponseMessage response;
        batch.Unconfirmed = true;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, KeelieHttp.UriFor(_keelie, Path));
            request.Content = new ByteArrayContent(batch.Body);
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            request.Headers.Add("Idempotency-Key", batch.Key);
            response = await _keelie.SendAsync(request, cancel).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error)
        {
            batch.Unconfirmed = false;
            Log.Warn(Category, "apiable.usage_not_sent events={Events} error={Error}", batch.Events.Count, Log.ErrorName(error));
            return false;
        }
        batch.Unconfirmed = false;
        using (response)
        {
            var status = (int)response.StatusCode;
            if (response.IsSuccessStatusCode)
            {
                Log.Debug(Category, "apiable.usage_sent events={Events}", batch.Events.Count);
                // First the events, then the answer, which has them taken off already.
                Settle(batch.Events);
                try
                {
                    await ReadStandingsAsync(response, null, cancel).ConfigureAwait(false);
                }
                catch (Exception)
                {
                    // keelie has the batch. Only its answer is lost, and the next one brings it.
                }
                return true;
            }
            if (status is 401 or 409 && ++batch.Refusals >= MaxRefusals)
            {
                // keelie refuses the batch every time, such as for a revoked credential. Sent
                // again, it would block every batch after it.
                Log.Warn(Category, "apiable.usage_dropped events={Events} reason=refused status={Status}", batch.Events.Count, status);
                Settle(batch.Events);
                return true;
            }
            if (status is 401 or 408 or 409 or 429 || status >= 500)
            {
                Log.Warn(Category, "apiable.usage_not_sent events={Events} status={Status}", batch.Events.Count, status);
                return false;
            }
            Log.Warn(
                Category,
                "apiable.usage_dropped events={Events} status={Status} type={Type}",
                batch.Events.Count,
                status,
                await ProblemTypeAsync(response, cancel).ConfigureAwait(false));
            Settle(batch.Events);
            return true;
        }
    }

    private void LogDropped()
    {
        int dropped;
        lock (_gate)
        {
            dropped = _dropped;
            _dropped = 0;
        }
        if (dropped > 0)
        {
            Log.Warn(Category, "apiable.usage_dropped events={Events} reason=buffer_full", dropped);
        }
    }

    private static string? UnitName(UsageUnit unit) => unit switch
    {
        UsageUnit.Request => "request",
        UsageUnit.ToolCall => "tool_call",
        UsageUnit.Token => "token",
        UsageUnit.Outcome => "outcome",
        _ => null,
    };

    private static bool NameOk(string? name)
    {
        if (name is null || name.Length == 0 || Compat.CodePoints(name) > MaxNameLength)
        {
            return false;
        }
        foreach (var c in name)
        {
            if (c < ' ' || c == '\u007f')
            {
                return false;
            }
        }
        // A lone surrogate is no text: the JSON writer would turn it into U+FFFD, another name.
        return Compat.IsWellFormed(name);
    }

    /// <summary>
    /// The amount as keelie reads it, a plain decimal with no sign and at most six places, or
    /// <see langword="null"/> if keelie would refuse it. Zeros past the sixth place are dropped.
    /// </summary>
    internal static string? FormatAmount(decimal value, bool positive)
    {
        if (decimal.IsNegative(value) || value > MaxAmount || (positive && value == 0))
        {
            return null;
        }
        var places = value.Scale;
        if (places > 6)
        {
            var rounded = Math.Round(value, 6, MidpointRounding.ToZero);
            if (rounded != value)
            {
                return null;
            }
            value = rounded;
        }
        return value.ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>The last segment of the problem's <c>type</c>, such as <c>usage-out-of-range</c>.</summary>
    private static async Task<string> ProblemTypeAsync(HttpResponseMessage response, CancellationToken cancel)
    {
        try
        {
            var body = await response.Content.ReadAsByteArrayAsync(cancel).ConfigureAwait(false);
            using var problem = JsonDocument.Parse(body);
            if (problem.RootElement.ValueKind != JsonValueKind.Object
                || !problem.RootElement.TryGetProperty("type", out var type)
                || type.ValueKind != JsonValueKind.String)
            {
                return "unknown";
            }
            var kind = type.GetString()!.TrimEnd('/');
            var code = kind[(kind.LastIndexOf('/') + 1)..];
            // keelie's codes are short and plain. Anything else stays out of the log.
            return ProblemCode.IsMatch(code) ? code : "unknown";
        }
        catch (Exception error) when (error is JsonException or InvalidOperationException or HttpRequestException or IOException or OperationCanceledException)
        {
            return "unknown";
        }
    }

    /// <summary>One event that waits: its JSON, and what it costs whom.</summary>
    private sealed record Buffered(string Json, Caller Caller, decimal Cost);

    private sealed record Batch(string Key, byte[] Body, IReadOnlyList<Buffered> Events)
    {
        /// <summary>How many times keelie answered it <c>401</c> or <c>409</c>.</summary>
        public int Refusals { get; set; }

        /// <summary>True while a send is on its way, and after one that was given up: keelie can still keep it.</summary>
        public bool Unconfirmed { get; set; }
    }
}
