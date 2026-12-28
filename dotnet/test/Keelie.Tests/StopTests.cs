using System.Net;
using System.Text.Json;
using Keelie.AspNetCore;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace Keelie.Tests;

/// <summary>keelie's ledger for the Consumers of one Provider, served without a network.</summary>
internal sealed class Ledger : HttpMessageHandler
{
    private readonly object _gate = new();
    private readonly List<List<Dictionary<string, string>>> _checks = [];
    private int _reports;

    /// <summary>What each subscription has left. Null is no limit.</summary>
    public Dictionary<string, decimal?> Balance { get; } = new() { ["sub-1"] = 30 };

    public Dictionary<string, string> Clients { get; } = new() { ["client-1"] = "sub-1", ["client-2"] = "sub-1" };

    public string LimitedBy { get; set; } = "credits";

    public Action OnReport { get; set; } = () => { };

    public bool Down { get; set; }

    /// <summary>A keelie from before the stop: 404 to a check, and no standings in a report.</summary>
    public bool Old { get; set; }

    public int Reports => Volatile.Read(ref _reports);

    public List<List<Dictionary<string, string>>> Checks
    {
        get
        {
            lock (_gate)
            {
                return [.. _checks];
            }
        }
    }

    public decimal? this[string subscription]
    {
        get
        {
            lock (_gate)
            {
                return Balance[subscription];
            }
        }
        set
        {
            lock (_gate)
            {
                Balance[subscription] = value;
            }
        }
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (Down)
        {
            throw new HttpRequestException("down");
        }
        var body = JsonSerializer.Deserialize<Dictionary<string, List<Dictionary<string, string>>>>(
            await request.Content!.ReadAsStringAsync(cancellationToken))!;
        var path = request.RequestUri!.AbsolutePath;
        if (path == UsageReporter.Path)
        {
            Interlocked.Increment(ref _reports);
            OnReport();
        }
        lock (_gate)
        {
            List<string> named;
            if (path == UsageReporter.StandingsPath)
            {
                _checks.Add(body["callers"]);
                if (Old)
                {
                    return new HttpResponseMessage(HttpStatusCode.NotFound);
                }
                named = body["callers"].ConvertAll(caller => caller["client_id"]);
            }
            else
            {
                Assert.Equal(UsageReporter.Path, path);
                named = body["events"].ConvertAll(one => one["client_id"]);
                foreach (var one in body["events"])
                {
                    Balance[Clients[one["client_id"]]] -= decimal.Parse(one.GetValueOrDefault("credits", "0"), System.Globalization.CultureInfo.InvariantCulture);
                }
                if (Old)
                {
                    return FakeIssuer.Json(new { accepted = named.Count, duplicates = 0 });
                }
            }
            return FakeIssuer.Json(new
            {
                standings = named.Distinct().Where(Clients.ContainsKey).Select(name =>
                {
                    var left = Balance[Clients[name]];
                    return new Dictionary<string, string?>
                    {
                        ["client_id"] = name,
                        ["consumer_id"] = null,
                        ["subscription_id"] = Clients[name],
                        ["credits_left"] = left is { } number ? Math.Max(number, 0).ToString(System.Globalization.CultureInfo.InvariantCulture) : null,
                        ["limited_by"] = left is null ? null : LimitedBy,
                    };
                }).ToList(),
            });
        }
    }
}

/// <summary>A caller with nothing left to spend is refused inside the Provider's process.</summary>
[Collection("logs")]
public sealed class StopTests : IAsyncLifetime
{
    private const string Billing = "https://portal.example.test/billing";
    // An interval that never ends in a test.
    private const double Never = 3600;

    private readonly FakeIssuer _issuer;
    private readonly TestKey _key;
    private readonly Ledger _keelie = new();
    private readonly List<IAsyncDisposable> _open = [];
    private int _served;

    public StopTests() => (_issuer, _key) = StandardIssuer.Make();

    public ValueTask InitializeAsync()
    {
        LogCapture.Clear();
        return ValueTask.CompletedTask;
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var one in Enumerable.Reverse(_open))
        {
            await one.DisposeAsync();
        }
    }

    private UsageReporter Reporter(double intervalSeconds)
    {
        var client = new HttpClient(_keelie, disposeHandler: false) { BaseAddress = new Uri(FakeKeelie.BaseUrl) };
        var reporter = new UsageReporter(client, new UsageReporterOptions { FlushInterval = TimeSpan.FromSeconds(intervalSeconds) });
        _open.Add(reporter);
        return reporter;
    }

    private string Auth(Dictionary<string, object?>? claims = null) => $"Bearer {Tokens.Sign(_key, claims)}";

    /// <summary>The Provider's API behind the guard. Each call that runs is reported, at its end. Gives one call of it.</summary>
    private async Task<Func<string?, HttpMethod?, Task<HttpResponseMessage>>> ApiAsync(UsageReporter reporter, bool guarded = true, Dictionary<string, object?>? claims = null)
    {
        var app = await TestApp.StartAsync(app =>
        {
            app.UseKeelieTokenGuard(
                _issuer.Verifier(),
                new ProtectedResourceMetadata(Values.Audience, Values.Issuer),
                guarded ? reporter : null,
                Billing);
            app.Run(async context =>
            {
                Interlocked.Increment(ref _served);
                var token = context.GetKeelieClaims()!;
                reporter.Record(token.Azp, "GET /sun", credits: 10, consumerId: token.ConsumerId);
                await context.Response.WriteAsync("{}");
            });
        });
        _open.Add(app);
        var own = Auth(claims);
        return (auth, method) => app.SendAsync(method ?? HttpMethod.Get, "/api/sun", auth ?? own);
    }

    private static async Task<int> StatusAsync(Func<string?, HttpMethod?, Task<HttpResponseMessage>> call) => (int)(await call(null, null)).StatusCode;

    /// <summary>The first call, and keelie's answer to the check it starts.</summary>
    private async Task MetAsync(Func<string?, HttpMethod?, Task<HttpResponseMessage>> call)
    {
        var checks = _keelie.Checks.Count;
        Assert.Equal(200, await StatusAsync(call));
        await Wait.UntilAsync(() => _keelie.Checks.Count > checks);
        await Task.Delay(50);
    }

    [Fact]
    public async Task A_burst_stops_at_zero_with_no_report_between()
    {
        _keelie["sub-1"] = 100;
        var call = await ApiAsync(Reporter(Never));
        await MetAsync(call);

        var answers = new List<int>();
        for (var i = 0; i < 50; i++)
        {
            answers.Add(await StatusAsync(call));
        }

        Assert.Equal([.. Enumerable.Repeat(200, 9), .. Enumerable.Repeat(402, 41)], answers);
        // The call that took the last credits is reported at once, for the top-up to start.
        await Wait.UntilAsync(() => _keelie["sub-1"] == 0);
        Assert.Equal(1, _keelie.Reports);
    }

    [Theory]
    [InlineData("credits", "There are no credits left. Buy credits, then try again.")]
    [InlineData("spend_limit", "The usage limit of this month is reached. Raise the limit, or wait for the next month.")]
    [InlineData("subscription_inactive", "The subscription is not active.")]
    public async Task The_refusal_says_why_and_where_to_pay(string limitedBy, string detail)
    {
        _keelie["sub-1"] = 0;
        _keelie.LimitedBy = limitedBy;
        var call = await ApiAsync(Reporter(Never));
        await MetAsync(call);

        using var refused = await call(null, null);

        Assert.Equal(HttpStatusCode.PaymentRequired, refused.StatusCode);
        Assert.Equal("application/problem+json", refused.Content.Headers.ContentType!.ToString());
        Assert.Equal("no-store", refused.Headers.CacheControl!.ToString());
        Assert.Equal(
            $$"""{"title":"Payment required","status":402,"detail":"{{detail}}","reason":"{{limitedBy}}","billing_url":"{{Billing}}"}""",
            await refused.Content.ReadAsStringAsync());
        using var head = await call(null, HttpMethod.Head);
        Assert.Equal(HttpStatusCode.PaymentRequired, head.StatusCode);
        Assert.Equal(1, _served);
    }

    [Fact]
    public async Task A_revoked_credential_gets_the_answer_of_a_bad_token()
    {
        _keelie["sub-1"] = 0;
        _keelie.LimitedBy = "credential_revoked";
        var call = await ApiAsync(Reporter(Never));
        await MetAsync(call);

        using var revoked = await call(null, null);
        using var bad = await call("Bearer not-a-token", null);

        Assert.Equal(HttpStatusCode.Unauthorized, revoked.StatusCode);
        Assert.Equal(string.Empty, await revoked.Content.ReadAsStringAsync());
        Assert.Equal(bad.Headers.WwwAuthenticate.ToString(), revoked.Headers.WwwAuthenticate.ToString());
    }

    [Fact]
    public async Task A_top_up_lets_the_caller_back_in()
    {
        _keelie["sub-1"] = 0;
        var call = await ApiAsync(Reporter(0.1));
        await MetAsync(call);
        await Wait.UntilAsync(() => _keelie.Reports == 1);
        Assert.Equal(402, await StatusAsync(call));

        _keelie["sub-1"] = 100;
        var seen = _keelie.Checks.Count;
        // keelie is asked at each interval, with no call in between.
        await Wait.UntilAsync(() => _keelie.Checks.Count > seen);
        await Task.Delay(50);

        Assert.Equal(200, await StatusAsync(call));
    }

    [Fact]
    public async Task An_outage_never_stops_a_caller_that_was_not_stopped()
    {
        _keelie.Down = true;
        var call = await ApiAsync(Reporter(0.02));
        for (var i = 0; i < 10; i++)
        {
            Assert.Equal(200, await StatusAsync(call));
            await Task.Delay(20);
        }
    }

    [Fact]
    public async Task An_older_keelie_stops_nobody_and_still_gets_full_batches()
    {
        _keelie.Old = true;
        var call = await ApiAsync(Reporter(Never));
        await MetAsync(call);

        for (var i = 0; i < 60; i++)
        {
            Assert.Equal(200, await StatusAsync(call));
        }

        // 50 events fill a batch. The failed check does not hold it back until the interval.
        await Wait.UntilAsync(() => _keelie.Reports >= 1);
        var line = Assert.Single(LogCapture.All, line => line.Message.StartsWith("apiable.standings_not_read", StringComparison.Ordinal));
        Assert.Equal("apiable.standings_not_read callers=1 status=404", line.Message);
    }

    [Fact]
    public async Task A_caller_with_no_limit_is_never_stopped()
    {
        _keelie["sub-1"] = null;
        var call = await ApiAsync(Reporter(0.02));
        for (var i = 0; i < 30; i++)
        {
            Assert.Equal(200, await StatusAsync(call));
            await Task.Delay(3);
        }
    }

    [Fact]
    public async Task A_guard_with_no_reporter_stops_nobody()
    {
        _keelie["sub-1"] = 0;
        var call = await ApiAsync(Reporter(Never), guarded: false);
        for (var i = 0; i < 3; i++)
        {
            Assert.Equal(200, await StatusAsync(call));
        }
    }

    [Fact]
    public async Task New_callers_are_asked_about_at_once_and_together()
    {
        _keelie["sub-1"] = null;
        var tokens = Enumerable.Range(0, 40).Select(n => $"client-{n}").ToDictionary(name => name, name => Auth(new() { ["azp"] = name }));
        foreach (var name in tokens.Keys)
        {
            _keelie.Clients[name] = "sub-1";
        }
        var call = await ApiAsync(Reporter(Never));
        foreach (var auth in tokens.Values)
        {
            (await call(auth, null)).Dispose();
        }

        await Wait.UntilAsync(() => _keelie.Checks.Sum(check => check.Count) == 40);
        Assert.InRange(_keelie.Checks.Count, 1, 4);
    }

    [Fact]
    public async Task A_busy_process_still_asks_about_its_stopped_callers()
    {
        _keelie.Clients["busy"] = "sub-2";
        _keelie["sub-1"] = 0;
        _keelie["sub-2"] = null;
        var reporter = Reporter(0.05);
        // Another caller's event comes in during every report, so the buffer is never empty.
        _keelie.OnReport = () => reporter.Record("busy", "GET /moon", credits: 10);
        var call = await ApiAsync(reporter);
        await MetAsync(call);
        await Wait.UntilAsync(() => _keelie.Reports >= 3);
        Assert.Equal(402, await StatusAsync(call));

        _keelie["sub-1"] = 100;
        await Task.Delay(300);

        Assert.Equal(200, await StatusAsync(call));
        // One report for each interval, and not one for each event.
        Assert.InRange(_keelie.Reports, 3, 40);
    }

    [Fact]
    public async Task A_token_for_a_person_asks_with_its_Consumer()
    {
        var consumer = Guid.NewGuid().ToString();
        var call = await ApiAsync(Reporter(Never), claims: new() { ["consumer_id"] = consumer });
        await MetAsync(call);

        var caller = Assert.Single(Assert.Single(_keelie.Checks));
        Assert.Equal(new Dictionary<string, string> { ["client_id"] = "client-1", ["consumer_id"] = consumer }, caller);
    }

    [Fact]
    public async Task Mcp_refuses_a_tool_call_and_passes_the_rest()
    {
        _keelie["sub-1"] = 0;
        var reporter = Reporter(Never);
        var app = await TestApp.StartAsync(app =>
        {
            app.UseKeelieMcpGuard(
                _issuer.Verifier(),
                new ProtectedResourceMetadata(Values.Audience, Values.Issuer),
                new Dictionary<string, string> { ["get_order"] = "orders:read", ["admin"] = "admin" },
                reporter,
                billingUrl: Billing);
            app.Run(context =>
            {
                context.Response.StatusCode = 202;
                return Task.CompletedTask;
            });
        });
        _open.Add(app);
        var auth = Auth();
        Task<HttpResponseMessage> PostAsync(string method, string tool = "get_order") => app.SendAsync(
            HttpMethod.Post,
            "/api",
            auth,
            $$$"""{"jsonrpc":"2.0","id":7,"method":"{{{method}}}","params":{"name":"{{{tool}}}"}}""");

        Assert.Equal(HttpStatusCode.Accepted, (await PostAsync("tools/list")).StatusCode);
        await Wait.UntilAsync(() => _keelie.Checks.Count == 1);
        await Task.Delay(50);

        using var refused = await PostAsync("tools/call");
        Assert.Equal(HttpStatusCode.PaymentRequired, refused.StatusCode);
        Assert.Equal(
            $$$$"""{"jsonrpc":"2.0","id":7,"error":{"code":-31002,"message":"There are no credits left. Buy credits, then try again.","data":{"reason":"credits","billing_url":"{{{{Billing}}}}"}}}""",
            await refused.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.Accepted, (await PostAsync("tools/list")).StatusCode);
        // The scope comes first: credits do not help a caller that may not use the tool.
        Assert.Contains("\"code\":-31001", await (await PostAsync("tools/call", "admin")).Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }
}

/// <summary>The countdown alone.</summary>
public sealed class StandingsTests
{
    private static readonly Caller One = new("client-1", null);
    private static readonly Caller Two = new("client-2", null);

    private readonly Standings _standings = new();

    private static TimeSpan At(int seconds) => TimeSpan.FromSeconds(seconds);

    private static JsonElement Json(string text) => JsonDocument.Parse(text).RootElement;

    private static JsonElement Answer(string left, string client = "client-1", string subscription = "sub-1", string by = "credits") => Json(
        $$"""{"standings":[{"client_id":"{{client}}","consumer_id":null,"subscription_id":"{{subscription}}","credits_left":{{left}},"limited_by":"{{by}}"}]}""");

    private void BothRead()
    {
        foreach (var caller in new[] { One, Two })
        {
            _standings.Stopped(caller, At(0));
            _standings.Read(Answer("\"20\"", caller.ClientId), At(0), [caller]);
        }
    }

    [Fact]
    public void The_answer_does_not_give_back_what_keelie_has_not_seen()
    {
        _standings.Stopped(One, At(0));
        for (var i = 0; i < 3; i++)
        {
            _standings.Spend(One, 10, At(0));
        }

        // keelie has the first event only.
        _standings.Settle(One, 10);
        _standings.Read(Answer("\"20\""), At(1));
        Assert.Equal((StopReason.Credits, false), _standings.Stopped(One, At(1)));

        _standings.Settle(One, 20);
        _standings.Read(Answer("\"0.000001\""), At(2));
        Assert.Equal((null, false), _standings.Stopped(One, At(2)));
    }

    [Fact]
    public void Callers_of_one_subscription_share_its_credits()
    {
        BothRead();
        Assert.False(_standings.Spend(One, 10, At(0)));
        Assert.True(_standings.Spend(Two, 10, At(0)));
        Assert.Equal(StopReason.Credits, _standings.Stopped(One, At(0)).Reason);
        Assert.Equal(StopReason.Credits, _standings.Stopped(Two, At(0)).Reason);
        // A second subscription has its own. keelie does not have the 10 of this caller yet.
        _standings.Read(Answer("\"15\"", "client-2", "sub-2"), At(0));
        Assert.Equal(StopReason.Credits, _standings.Stopped(One, At(0)).Reason);
        Assert.Null(_standings.Stopped(Two, At(0)).Reason);
    }

    [Fact]
    public void A_revoked_credential_does_not_stop_the_others()
    {
        BothRead();
        _standings.Read(Answer("\"0\"", by: "credential_revoked"), At(0));
        Assert.Equal(StopReason.CredentialRevoked, _standings.Stopped(One, At(0)).Reason);
        Assert.Null(_standings.Stopped(Two, At(0)).Reason);
    }

    [Fact]
    public void A_stop_ends_when_keelie_no_longer_answers()
    {
        _standings.Stopped(One, At(0));
        _standings.Read(Answer("\"0\""), At(0), [One]);
        Assert.Equal((StopReason.Credits, false), _standings.Stopped(One, Standings.StopFor));
        // The call passes, and keelie is asked at once.
        Assert.Equal((null, true), _standings.Stopped(One, Standings.StopFor + At(1)));
    }

    [Fact]
    public void Who_is_asked_about()
    {
        Assert.Equal((null, true), _standings.Stopped(One, At(0)));
        Assert.Equal((null, false), _standings.Stopped(One, At(0)));
        Assert.Equal([One], _standings.ToAsk(At(0), stopped: false));

        _standings.Read(Answer("\"5\""), At(0), [One]);
        Assert.Empty(_standings.ToAsk(At(0), stopped: true));
        // An old standing, on a call.
        _standings.Stopped(One, Standings.StaleAfter + At(1));
        Assert.Equal([One], _standings.ToAsk(At(31), stopped: false));

        _standings.Read(Answer("\"0\""), At(40), [One]);
        Assert.Empty(_standings.ToAsk(At(40), stopped: false));
        Assert.Equal([One], _standings.ToAsk(At(40), stopped: true));
        // Nobody calls any more.
        Assert.Empty(_standings.ToAsk(At(40 + 3600), stopped: true));
    }

    [Fact]
    public void A_caller_keelie_does_not_know_passes()
    {
        _standings.Stopped(One, At(0));
        _standings.Read(Answer("\"0\""), At(0), [One]);
        _standings.Read(Json("""{"standings":[]}"""), At(1), [One]);
        Assert.Equal((null, false), _standings.Stopped(One, At(1)));
    }

    [Theory]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("""{"standings":null}""")]
    [InlineData("""{"standings":[null,3,{},{"client_id":3}]}""")]
    [InlineData("""{"standings":[{"client_id":"client-1","consumer_id":null,"credits_left":"NaN"}]}""")]
    [InlineData("""{"standings":[{"client_id":"client-1","consumer_id":null,"credits_left":"many"}]}""")]
    [InlineData("""{"standings":[{"client_id":"client-1","consumer_id":null,"credits_left":0}]}""")]
    public void An_answer_that_is_not_a_standing_stops_nobody(string answer)
    {
        _standings.Stopped(One, At(0));
        _standings.Read(Json(answer), At(0));
        Assert.Null(_standings.Stopped(One, At(0)).Reason);
    }

    [Fact]
    public void The_number_of_callers_held_is_bounded()
    {
        var standings = new Standings(maxCallers: 3);
        for (var n = 0; n < 10; n++)
        {
            var caller = new Caller($"client-{n}", null);
            standings.Stopped(caller, At(n));
            standings.Read(Answer("\"5\"", caller.ClientId, $"sub-{n}"), At(n), [caller]);
        }
        Assert.Equal((3, 3), standings.Size);
        Assert.Equal((null, false), standings.Stopped(new Caller("client-9", null), At(10)));
    }
}
