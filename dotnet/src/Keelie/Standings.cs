using System.Globalization;
using System.Text.Json;

namespace Keelie;

/// <summary>Why a call must be refused.</summary>
public enum StopReason
{
    /// <summary>The balance is used up. Sent as <c>credits</c>.</summary>
    Credits,

    /// <summary>The spend limit of this month is reached. Sent as <c>spend_limit</c>.</summary>
    SpendLimit,

    /// <summary>The subscription is canceled, suspended or not paid. Sent as <c>subscription_inactive</c>.</summary>
    SubscriptionInactive,

    /// <summary>The credential is revoked. The guards answer it as a token that does not verify.</summary>
    CredentialRevoked,
}

/// <summary>A <c>client_id</c>, and the <c>consumer_id</c> of a token for a person.</summary>
internal readonly record struct Caller(string ClientId, Guid? ConsumerId);

/// <summary>
/// How much each caller may still spend, counted down inside your own process.
/// </summary>
/// <remarks>
/// keelie tells the SDK the credits each caller has left. It answers so to every usage report, and
/// to a check of the callers it names. The SDK takes off the cost of each call your app records, and
/// refuses the next call when nothing is left. keelie is never asked while a request waits.
/// <para>Callers of one subscription share its credits.</para>
/// <para>What this does not promise:</para>
/// <list type="bullet">
/// <item>A caller the process has not seen passes until keelie answers the first check. That takes
/// one round trip, and it is so in each process.</item>
/// <item>A call is counted when your app records it, at its end. Calls that start together all
/// pass.</item>
/// <item>Other processes spend the same credits. They are taken off with the next answer of keelie,
/// at most one report interval later.</item>
/// <item>When keelie has not answered for <see cref="StopFor"/>, a stop ends. A lost answer must not
/// refuse a Consumer who has paid. The token's own expiry is then the bound.</item>
/// </list>
/// It is safe to use from any thread, and does no I/O. Times are of any one clock that only goes
/// forward.
/// </remarks>
internal sealed class Standings(int maxCallers = Standings.MaxCallers)
{
    /// <summary>The most callers held. The one that has not called for longest goes first.</summary>
    internal const int MaxCallers = 10_000;

    /// <summary>A stop ends this long after keelie's last answer.</summary>
    internal static readonly TimeSpan StopFor = TimeSpan.FromSeconds(60);

    /// <summary>
    /// A caller whose standing is older is read again when it calls. A caller whose use is reported
    /// never gets there: each report brings its standing.
    /// </summary>
    internal static readonly TimeSpan StaleAfter = TimeSpan.FromSeconds(30);

    /// <summary>
    /// A stopped caller is read at each interval, so a top-up lets it back in within seconds. After
    /// this long without a call, it is not.
    /// </summary>
    internal static readonly TimeSpan ForgetAfter = TimeSpan.FromHours(1);

    private readonly object _gate = new();
    // The caller that called last is at the end.
    private readonly LinkedList<Known> _order = new();
    private readonly Dictionary<Caller, LinkedListNode<Known>> _callers = [];
    private readonly Dictionary<string, Account> _accounts = [];
    private readonly HashSet<Caller> _asks = [];

    /// <summary>The number of callers and of subscriptions held.</summary>
    internal (int Callers, int Subscriptions) Size
    {
        get
        {
            lock (_gate)
            {
                return (_callers.Count, _accounts.Count);
            }
        }
    }

    /// <summary>
    /// Why a call of <paramref name="caller"/> is refused now, or <see langword="null"/>. And whether
    /// to ask keelie at once: for a caller this process sees for the first time, and for a stop that
    /// is too old.
    /// </summary>
    internal (StopReason? Reason, bool AskNow) Stopped(Caller caller, TimeSpan now)
    {
        lock (_gate)
        {
            if (!_callers.TryGetValue(caller, out var node))
            {
                Add(caller, now);
                _asks.Add(caller);
                return (null, true);
            }
            var known = node.Value;
            known.CalledAt = now;
            _order.Remove(node);
            _order.AddLast(node);
            if (known.ReadAt is not { } readAt)
            {
                return (null, _asks.Add(caller));
            }
            var age = now - readAt;
            if (age > StaleAfter)
            {
                _asks.Add(caller);
            }
            var reason = known.Reason;
            // The stop has ended. If it still holds, the caller must not get a whole interval.
            return age > StopFor ? (null, reason is not null) : (reason, false);
        }
    }

    /// <summary>Take the cost of a call off. True when that leaves nothing, for the first time.</summary>
    internal bool Spend(Caller caller, decimal credits, TimeSpan now)
    {
        lock (_gate)
        {
            var known = Find(caller) ?? Add(caller, now);
            known.Unreported += credits;
            if (known.Account.Left is not { } before || credits <= 0)
            {
                return false;
            }
            known.Account.Left = before - credits;
            return before > 0 && before - credits <= 0;
        }
    }

    /// <summary>keelie has the event, or never will. The cost stays taken off until the next answer.</summary>
    internal void Settle(Caller caller, decimal credits)
    {
        lock (_gate)
        {
            if (Find(caller) is { } known)
            {
                known.Unreported = Math.Max(known.Unreported - credits, 0);
            }
        }
    }

    /// <summary>The callers to ask keelie about. With <paramref name="stopped"/>, the ones refused now too.</summary>
    internal List<Caller> ToAsk(TimeSpan now, bool stopped)
    {
        lock (_gate)
        {
            return _order
                .Where(known => _asks.Contains(known.Caller)
                    || (stopped && now - known.CalledAt < ForgetAfter && known.Reason is not null))
                .Select(known => known.Caller)
                .ToList();
        }
    }

    /// <summary>
    /// Take in the <c>standings</c> of an answer. A caller of <paramref name="asked"/> that is not in
    /// it is one keelie does not know: nothing stops it here. What is not a standing is left out.
    /// </summary>
    internal void Read(JsonElement answer, TimeSpan now, IReadOnlyCollection<Caller>? asked = null)
    {
        if (answer.ValueKind != JsonValueKind.Object
            || !answer.TryGetProperty("standings", out var items)
            || items.ValueKind != JsonValueKind.Array)
        {
            return;
        }
        lock (_gate)
        {
            var named = new HashSet<Caller>();
            foreach (var item in items.EnumerateArray())
            {
                if (Take(item, now) is { } caller)
                {
                    named.Add(caller);
                }
            }
            foreach (var caller in asked ?? [])
            {
                _asks.Remove(caller);
                if (!named.Contains(caller) && Find(caller) is { } known)
                {
                    known.ReadAt = now;
                    known.Stopped = null;
                    Move(known, new Account(null));
                }
            }
        }
    }

    /// <summary>Take in one standing. Returns its caller.</summary>
    private Caller? Take(JsonElement item, TimeSpan now)
    {
        if (item.ValueKind != JsonValueKind.Object
            || Text(item, "client_id") is not { } clientId
            || !TryText(item, "consumer_id", out var consumer))
        {
            return null;
        }
        var consumerId = Compat.ParseUuid(consumer);
        if (consumer is not null && consumerId is null)
        {
            return null;
        }
        var caller = new Caller(clientId, consumerId);
        if (Find(caller) is not { } known || !TryCredits(item, out var left))
        {
            return caller;
        }
        known.ReadAt = now;
        _asks.Remove(caller);
        var limitedBy = Text(item, "limited_by");
        known.Stopped = limitedBy switch
        {
            "subscription_inactive" => StopReason.SubscriptionInactive,
            "credential_revoked" => StopReason.CredentialRevoked,
            _ => null,
        };
        if (known.Stopped is not null)
        {
            // The credits stay as they are: another credential of the subscription can still work.
            return caller;
        }
        if (Text(item, "subscription_id") is { } subscription && known.Account.Subscription != subscription)
        {
            var shared = _accounts.GetValueOrDefault(subscription) ?? new Account(subscription);
            Move(known, shared);
            _accounts[subscription] = shared;
        }
        var account = known.Account;
        account.Reason = limitedBy == "spend_limit" ? StopReason.SpendLimit : StopReason.Credits;
        // keelie does not have what is unreported yet, so its number still holds that.
        account.Left = left - account.Callers.Sum(one => one.Unreported);
        return caller;
    }

    private Known? Find(Caller caller) => _callers.TryGetValue(caller, out var node) ? node.Value : null;

    private Known Add(Caller caller, TimeSpan now)
    {
        while (_callers.Count >= maxCallers)
        {
            var gone = _order.First!.Value;
            _order.RemoveFirst();
            _callers.Remove(gone.Caller);
            _asks.Remove(gone.Caller);
            Leave(gone);
        }
        var known = new Known(caller) { CalledAt = now };
        known.Account.Callers.Add(known);
        _callers[caller] = _order.AddLast(known);
        return known;
    }

    private void Move(Known known, Account account)
    {
        Leave(known);
        known.Account = account;
        account.Callers.Add(known);
    }

    private void Leave(Known known)
    {
        var account = known.Account;
        account.Callers.Remove(known);
        if (account.Callers.Count == 0 && account.Subscription is { } subscription)
        {
            _accounts.Remove(subscription);
        }
    }

    private static string? Text(JsonElement item, string name) => TryText(item, name, out var text) ? text : null;

    /// <summary>A member that is a string, or null, or not there. False for any other value.</summary>
    private static bool TryText(JsonElement item, string name, out string? text)
    {
        text = null;
        if (!item.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return true;
        }
        if (value.ValueKind != JsonValueKind.String)
        {
            return false;
        }
        text = value.GetString();
        return true;
    }

    /// <summary>The credits of a standing. Null is no limit. False if it is not a number of credits.</summary>
    private static bool TryCredits(JsonElement item, out decimal? left)
    {
        left = null;
        if (!TryText(item, "credits_left", out var text))
        {
            return false;
        }
        if (text is null)
        {
            return true;
        }
        const NumberStyles Plain = NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint;
        if (!decimal.TryParse(text, Plain, CultureInfo.InvariantCulture, out var number))
        {
            return false;
        }
        left = number;
        return true;
    }

    /// <summary>The credits that the callers of one subscription share.</summary>
    private sealed class Account(string? subscription)
    {
        /// <summary>The id keelie gave. Null until its first answer.</summary>
        internal string? Subscription { get; } = subscription;

        internal HashSet<Known> Callers { get; } = [];

        /// <summary>Null is no limit, or not known yet.</summary>
        internal decimal? Left { get; set; }

        internal StopReason Reason { get; set; } = StopReason.Credits;
    }

    private sealed class Known(Caller caller)
    {
        internal Caller Caller { get; } = caller;

        internal Account Account { get; set; } = new(null);

        internal TimeSpan CalledAt { get; set; }

        /// <summary>When keelie last answered for this caller. Null before the first answer.</summary>
        internal TimeSpan? ReadAt { get; set; }

        internal StopReason? Stopped { get; set; }

        /// <summary>The credits recorded here that keelie has not taken yet.</summary>
        internal decimal Unreported { get; set; }

        internal StopReason? Reason => Stopped ?? (Account.Left <= 0 ? Account.Reason : null);
    }
}
