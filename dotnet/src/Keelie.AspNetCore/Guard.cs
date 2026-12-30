using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace Keelie.AspNetCore;

/// <summary>
/// The one token check, which every adapter goes through, and nothing else.
/// </summary>
/// <remarks>
/// Every adapter refuses a token in the same way: <c>401</c>, an empty body, and
/// <c>WWW-Authenticate: Bearer error="invalid_token", resource_metadata="..."</c>. The answer is the
/// same for every reason. The reason goes to your log only.
/// <para>
/// With the process's <see cref="UsageReporter"/>, it also refuses a caller with nothing left to
/// spend, before your endpoint runs: <c>402</c>, with the reason. Never <c>401</c>, which makes a
/// client fetch a new token and try again. A revoked credential gets the <c>401</c> of a token that
/// does not verify.
/// </para>
/// <para>
/// It also serves the RFC 9728 metadata at <c>metadata.Path</c>, with no token, and refuses a
/// request with no token with <c>401</c> and <c>WWW-Authenticate: Bearer resource_metadata="..."</c>,
/// so an agent can find your issuer. Paths outside <c>resource</c> and a CORS preflight pass
/// untouched. A CORS preflight is an <c>OPTIONS</c> request with an <c>Origin</c> and an
/// <c>Access-Control-Request-Method</c> header and no method-override header. Every other
/// <c>OPTIONS</c> request needs a token, like any other method.
/// </para>
/// <para>
/// The verifier's audience must be the <c>resource</c> of the metadata, or the guard does not
/// start. An agent asks keelie for a token with that <c>resource</c> (RFC 8707), and keelie writes
/// your org's <c>resource</c> into <c>aud</c>. A verifier for another audience would refuse every
/// such token, or accept a token for another server. In the same way, the verifier's issuer must be
/// the authorization server of the metadata: agents get their tokens from the issuer the metadata
/// names.
/// </para>
/// </remarks>
internal sealed class Guard
{
    private readonly TokenVerifier _verifier;
    private const string Category = "Keelie.AspNetCore.Guard";

    private readonly ProtectedResourceMetadata _metadata;
    private readonly UsageReporter? _reporter;
    private readonly string? _billingUrl;
    private readonly string _challenge;
    private readonly string _refusal;
    private readonly byte[] _document;
    private readonly string[] _prefixes;
    private int _warned;

    // A framework can route a request by one of these instead of by its method, such as
    // UseHttpMethodOverride. A request that carries one is never taken for a preflight.
    private static readonly string[] MethodOverrideHeaders = ["X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"];

    internal Guard(TokenVerifier verifier, ProtectedResourceMetadata metadata, UsageReporter? reporter = null, string? billingUrl = null)
    {
        ArgumentNullException.ThrowIfNull(verifier);
        ArgumentNullException.ThrowIfNull(metadata);
        if (verifier.Audience != metadata.Resource)
        {
            throw new ArgumentException(
                $"the verifier's audience {JsonSerializer.Serialize(verifier.Audience)} is not the resource "
                + $"{JsonSerializer.Serialize(metadata.Resource)}: give both the same value",
                nameof(verifier));
        }
        if (verifier.Issuer != metadata.AuthorizationServer)
        {
            throw new ArgumentException(
                $"the verifier's issuer {JsonSerializer.Serialize(verifier.Issuer)} is not the authorization server "
                + $"{JsonSerializer.Serialize(metadata.AuthorizationServer)}: give both the same value",
                nameof(verifier));
        }
        _verifier = verifier;
        _metadata = metadata;
        _reporter = reporter;
        _billingUrl = billingUrl;
        _challenge = metadata.Challenge();
        _refusal = metadata.Challenge("invalid_token");
        _document = Encoding.UTF8.GetBytes(metadata.Document);
        _prefixes = Prefixes(metadata.PathPrefix);
    }

    internal ProtectedResourceMetadata Metadata => _metadata;

    /// <summary>
    /// Answers the metadata and a missing or refused token itself. Calls <paramref name="handle"/>
    /// with the claims of a token that verified and why its caller may not spend, if it may not, and
    /// <paramref name="next"/> for a request it does
    /// not guard.
    /// </summary>
    internal async Task InvokeAsync(HttpContext context, RequestDelegate next, Func<Claims, StopReason?, HttpContext, Task> handle)
    {
        var request = context.Request;
        var path = FullPath(request);
        if (path == _metadata.Path && request.Method is "GET" or "HEAD")
        {
            // Before the token check: with a resource at the root, the metadata is under it, and
            // the agent reads it with no token.
            await Respond(context, StatusCodes.Status200OK, [new("Content-Type", "application/json")], _document).ConfigureAwait(false);
            return;
        }
        if (!Guarded(context, path))
        {
            WarnIfOutside(request, path);
            await next(context).ConfigureAwait(false);
            return;
        }
        var token = ProtectedResourceMetadata.BearerToken(request.Headers.Authorization.FirstOrDefault());
        if (token is null)
        {
            await Respond(context, StatusCodes.Status401Unauthorized, [new("WWW-Authenticate", _challenge)]).ConfigureAwait(false);
            return;
        }
        Claims claims;
        try
        {
            claims = await AuthenticateAsync(_verifier, token).ConfigureAwait(false);
        }
        catch (TokenRejected)
        {
            await Respond(context, StatusCodes.Status401Unauthorized, [new("WWW-Authenticate", _refusal)]).ConfigureAwait(false);
            return;
        }
        context.Features.Set(new KeelieClaimsFeature(claims));
        var stopped = _reporter?.Stopped(claims);
        if (stopped is { } reason)
        {
            Log.Info(Category, "apiable.caller_stopped reason={Reason} client_id={ClientId}", Code(reason), claims.Azp);
        }
        if (stopped == StopReason.CredentialRevoked)
        {
            await Respond(context, StatusCodes.Status401Unauthorized, [new("WWW-Authenticate", _refusal)]).ConfigureAwait(false);
            return;
        }
        await handle(claims, stopped, context).ConfigureAwait(false);
    }

    /// <summary>
    /// Says once that a token for <c>resource</c> came on a path this guard does not check.
    /// </summary>
    /// <remarks>
    /// The caller reached for your API, so the app most likely serves it under another path than
    /// <c>resource</c> names. The request still passes: an app may have public paths. The token is
    /// only read here, never trusted.
    /// </remarks>
    private void WarnIfOutside(HttpRequest request, string path)
    {
        if (Volatile.Read(ref _warned) != 0
            || HttpMethods.IsOptions(request.Method)
            || path.StartsWith("/.well-known/", StringComparison.Ordinal))
        {
            return;
        }
        var token = ProtectedResourceMetadata.BearerToken(request.Headers.Authorization.FirstOrDefault());
        if (token is not null && AudienceIs(token, _metadata.Resource) && Interlocked.Exchange(ref _warned, 1) == 0)
        {
            Log.Warn(
                Category,
                "apiable.token_outside_resource resource={Resource} help=\"a token for it came on a path outside it, "
                + "which is not checked: serve your routes under it\"",
                _metadata.Resource);
        }
    }

    /// <summary>True if the token says it is for <paramref name="resource"/>. Nothing is verified.</summary>
    private static bool AudienceIs(string token, string resource)
    {
        var parts = token.Split('.');
        if (parts.Length != 3)
        {
            return false;
        }
        try
        {
            var payload = parts[1].Replace('-', '+').Replace('_', '/');
            using var document = JsonDocument.Parse(Convert.FromBase64String(payload.PadRight((payload.Length + 3) / 4 * 4, '=')));
            if (document.RootElement.ValueKind != JsonValueKind.Object || !document.RootElement.TryGetProperty("aud", out var audience))
            {
                return false;
            }
            return audience.ValueKind == JsonValueKind.Array
                ? audience.EnumerateArray().Any(one => one.ValueKind == JsonValueKind.String && one.ValueEquals(resource))
                : audience.ValueKind == JsonValueKind.String && audience.ValueEquals(resource);
        }
        catch (Exception error) when (error is FormatException or JsonException or InvalidOperationException)
        {
            return false;
        }
    }

    /// <summary>The refusal of a REST API to a caller that has nothing left to spend.</summary>
    internal Task RefuseAsync(HttpContext context, StopReason reason)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WriteString("title", "Payment required");
            writer.WriteNumber("status", StatusCodes.Status402PaymentRequired);
            writer.WriteString("detail", Detail(reason));
            WriteStop(writer, reason);
            writer.WriteEndObject();
        }
        return Respond(
            context,
            StatusCodes.Status402PaymentRequired,
            [new("Content-Type", "application/problem+json"), new("Cache-Control", "no-store")],
            stream.ToArray());
    }

    /// <summary>What the refusal of a stopped caller tells it, beside the detail.</summary>
    internal void WriteStop(Utf8JsonWriter writer, StopReason reason)
    {
        writer.WriteString("reason", Code(reason));
        if (_billingUrl is not null)
        {
            writer.WriteString("billing_url", _billingUrl);
        }
    }

    /// <summary>What a refused caller reads. It names no number: the Consumer sees those at the Provider.</summary>
    internal static string Detail(StopReason reason) => reason switch
    {
        StopReason.Credits => "There are no credits left. Buy credits, then try again.",
        StopReason.SpendLimit => "The usage limit of this month is reached. Raise the limit, or wait for the next month.",
        StopReason.SubscriptionInactive => "The subscription is not active.",
        _ => "The credential is revoked.",
    };

    private static string Code(StopReason reason) => reason switch
    {
        StopReason.Credits => "credits",
        StopReason.SpendLimit => "spend_limit",
        StopReason.SubscriptionInactive => "subscription_inactive",
        _ => "credential_revoked",
    };

    /// <summary>The claims of the request's Bearer token, or <see cref="TokenRejected"/>.</summary>
    internal static Task<Claims> AuthenticateAsync(TokenVerifier verifier, string token) => verifier.VerifyAsync(token);

    /// <summary>
    /// True for a request under <c>resource</c> that must carry a token.
    /// </summary>
    /// <remarks>
    /// A CORS preflight (see <see cref="IsPreflight"/>) and every path outside <c>resource</c> pass. So does a GET
    /// or a HEAD of the metadata, and of the AI Catalog at either of its paths when the catalog
    /// serves it. Any other method on those paths needs a token.
    /// <para>
    /// The path is compared in every form ASP.NET Core could route it by: with and without the path
    /// base, as Kestrel gives it, as the client sent it, with escapes read, dot segments resolved and
    /// doubled slashes folded, and without case, because ASP.NET Core routes without case. It is
    /// compared with the path of <c>resource</c> and with each tail of it, for a base the app routes
    /// without, or a prefix a proxy strips. A request that is under
    /// <c>resource</c> in any of these forms is guarded. It can only guard more than the router
    /// serves, never less.
    /// </para>
    /// </remarks>
    private bool Guarded(HttpContext context, string path)
    {
        var method = context.Request.Method;
        if (IsPreflight(context.Request))
        {
            return false;
        }
        if (method is "GET" or "HEAD"
            && (path == _metadata.Path || (_metadata.ServesAiCatalog && AiCatalog.MediaTypes.ContainsKey(path))))
        {
            return false;
        }
        if (_metadata.PathPrefix.Length == 0)
        {
            return true;
        }
        var rawTarget = context.Features.Get<IHttpRequestFeature>()?.RawTarget;
        var forms = PathForms(path, rawTarget).Concat(PathForms(context.Request.Path.Value ?? string.Empty, null));
        foreach (var form in forms)
        {
            foreach (var prefix in _prefixes)
            {
                if (form.Equals(prefix, StringComparison.OrdinalIgnoreCase)
                    || form.StartsWith(prefix + "/", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }
        return false;
    }

    /// <summary>
    /// True for a CORS preflight: an <c>OPTIONS</c> request with an <c>Origin</c> and an
    /// <c>Access-Control-Request-Method</c> header, and none of the method-override headers. Your
    /// CORS middleware answers it. ASP.NET Core's CORS middleware passes on an <c>OPTIONS</c> with no
    /// <c>Origin</c>, so such a request is not taken for a preflight. Any other <c>OPTIONS</c> request is guarded: an endpoint mapped
    /// for every method, or an MVC action with only <c>[Route]</c>, would serve it.
    /// </summary>
    internal static bool IsPreflight(HttpRequest request)
    {
        if (request.Method != HttpMethods.Options
            || !request.Headers.ContainsKey("Origin")
            || !request.Headers.ContainsKey("Access-Control-Request-Method"))
        {
            return false;
        }
        foreach (var name in MethodOverrideHeaders)
        {
            if (request.Headers.ContainsKey(name))
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>
    /// The path of <c>resource</c>, and each tail of it at a segment boundary: for <c>/api/v1</c>,
    /// <c>/api/v1</c> and <c>/v1</c>. An app behind <c>UsePathBase("/api")</c> routes <c>/v1/...</c>
    /// with no base as well, and an app behind a proxy that strips <c>/api</c> sees only
    /// <c>/v1/...</c>. A request under any tail is guarded, so the guard never sees less of the
    /// resource than the router does.
    /// </summary>
    private static string[] Prefixes(string prefix)
    {
        var prefixes = new List<string> { prefix };
        if (prefix.Length < 2)
        {
            return prefixes.ToArray(); // a resource at the root guards every path already
        }
        for (var at = prefix.IndexOf('/', 1); at > 0; at = prefix.IndexOf('/', at + 1))
        {
            if (at < prefix.Length - 1)
            {
                prefixes.Add(prefix[at..]);
            }
        }
        return prefixes.ToArray();
    }

    /// <summary>The path of the request, with the path base the app was mounted at.</summary>
    internal static string FullPath(HttpRequest request) =>
        request.PathBase.Add(request.Path).Value ?? string.Empty;

    internal static IEnumerable<string> PathForms(string path, string? rawTarget)
    {
        var forms = new HashSet<string>(StringComparer.Ordinal) { path };
        if (rawTarget is { Length: > 0 } && rawTarget[0] == '/')
        {
            var end = rawTarget.IndexOfAny(['?', '#']);
            forms.Add(end < 0 ? rawTarget : rawTarget[..end]);
        }
        // Each pass reads escapes, resolves dot segments and folds slashes. Two passes reach a form
        // that an escape of an escape, or a dot segment made by an escape, would hide.
        for (var pass = 0; pass < 2; pass++)
        {
            foreach (var form in forms.ToArray())
            {
                string decoded;
                try
                {
                    decoded = Uri.UnescapeDataString(form);
                }
                catch (UriFormatException)
                {
                    decoded = form;
                }
                forms.Add(decoded);
                forms.Add(RemoveDotSegments(form));
                forms.Add(RemoveDotSegments(decoded));
                forms.Add(FoldSlashes(form));
                forms.Add(FoldSlashes(decoded));
                forms.Add(RemoveDotSegments(FoldSlashes(decoded)));
            }
        }
        return forms;
    }

    private static string FoldSlashes(string path)
    {
        var builder = new StringBuilder(path.Length);
        foreach (var c in path)
        {
            if (c == '/' && builder.Length > 0 && builder[^1] == '/')
            {
                continue;
            }
            builder.Append(c);
        }
        return builder.ToString();
    }

    /// <summary>RFC 3986, section 5.2.4.</summary>
    private static string RemoveDotSegments(string path)
    {
        var output = new List<string>();
        var segments = path.Split('/');
        for (var i = 0; i < segments.Length; i++)
        {
            var segment = segments[i];
            if (segment == ".")
            {
                if (i == segments.Length - 1)
                {
                    output.Add(string.Empty);
                }
                continue;
            }
            if (segment == "..")
            {
                if (output.Count > 1)
                {
                    output.RemoveAt(output.Count - 1);
                }
                if (i == segments.Length - 1)
                {
                    output.Add(string.Empty);
                }
                continue;
            }
            output.Add(segment);
        }
        return string.Join('/', output);
    }

    internal static async Task Respond(HttpContext context, int status, KeyValuePair<string, string>[] headers, byte[]? body = null)
    {
        var response = context.Response;
        response.StatusCode = status;
        foreach (var (name, value) in headers)
        {
            response.Headers[name] = value;
        }
        body ??= [];
        response.ContentLength = body.Length;
        if (body.Length > 0 && !HttpMethods.IsHead(context.Request.Method))
        {
            await response.Body.WriteAsync(body, context.RequestAborted).ConfigureAwait(false);
        }
    }
}

/// <summary>The claims of the request's token, set by a Keelie guard.</summary>
internal sealed class KeelieClaimsFeature(Claims claims)
{
    internal Claims Claims { get; } = claims;
}
