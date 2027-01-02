// An external Rante app on ASP.NET Core: the page gets an access token from Rante and calls /api/me, which checks it
// with the Rante Apps server SDK. POST /rante/events receives the app's lifecycle events: register
// https://<your server>/rante/events in your listing's Events tab.
//   RANTE_CLIENT_ID=<your app's client ID> dotnet run
using System.Text;
using Rante.Apps;

var builder = WebApplication.CreateBuilder(args);
var clientId = builder.Configuration["RANTE_CLIENT_ID"]
    ?? throw new InvalidOperationException("Set RANTE_CLIENT_ID to your app's Application (client) ID.");
var tenants = builder.Configuration["RANTE_TENANTS"]?.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);

// One verifier for the whole process: it caches Rante Login's signing keys and is thread-safe.
builder.Services.AddSingleton(new RanteAppTokenVerifier(new RanteAppTokenVerifierOptions { ClientId = clientId, Tenants = tenants }));

// The same for lifecycle events: it caches Rante's event signing keys.
builder.Services.AddSingleton(new RanteEventVerifier(new RanteEventVerifierOptions { AppId = clientId }));
builder.Services.AddSingleton<SeenEvents>();

var app = builder.Build();
var indexTemplate = await File.ReadAllTextAsync(Path.Combine(app.Environment.ContentRootPath, "content", "index.html"));

app.Use(async (context, next) =>
{
    context.Response.Headers.XContentTypeOptions = "nosniff";
    context.Response.Headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
    await next(context);
});

app.MapGet("/", (HttpContext context, RanteAppTokenVerifier verifier) =>
{
    // Only Rante may frame the app; everything else loads from this server.
    context.Response.Headers.ContentSecurityPolicy = $"{RanteApps.FrameAncestors}; default-src 'self'; object-src 'none'; base-uri 'none'";
    return Results.Content(indexTemplate.Replace("__RANTE_CLIENT_ID__", verifier.ClientId), "text/html; charset=utf-8");
});

app.UseStaticFiles(); // wwwroot: app.js, style.css, rante-sdk.js

app.MapGet("/api/me", async (HttpContext context, RanteAppTokenVerifier verifier) =>
{
    context.Response.Headers.CacheControl = "no-store";
    try
    {
        var token = BearerToken.FromAuthorizationHeader(context.Request.Headers.Authorization.ToString()) ?? string.Empty;
        var p = await verifier.VerifyAsync(token, context.RequestAborted);
        return Results.Json(new { p.UserId, p.TenantId, p.Name, p.Username, p.Scopes, p.ExpiresAt });
    }
    catch (RanteAppsException error)
    {
        if (error.WwwAuthenticate is { } challenge)
        {
            context.Response.Headers.WWWAuthenticate = challenge;
        }

        return Results.Json(new { error = error.Code, message = error.Message }, statusCode: error.Status);
    }
});

app.MapPost("/rante/events", async (HttpContext context, RanteEventVerifier events, SeenEvents seen) =>
{
    context.Response.Headers.CacheControl = "no-store";
    var body = await ReadBodyAsync(context.Request, 64 * 1024, context.RequestAborted);
    if (body is null)
    {
        context.Response.Headers.Connection = "close";
        return Results.Json(new Dictionary<string, string> { ["err"] = "invalid_request", ["description"] = "The body is larger than 64 KiB." }, statusCode: 400);
    }

    try
    {
        var evt = await events.VerifyAsync(body, context.RequestAborted);
        if (evt.Type == "app.events.verify")
        {
            // Rante checks the endpoint when you register it: answer with the same challenge.
            return Results.Json(RanteEventVerifier.ChallengeResponse(evt));
        }

        if (seen.FirstDelivery(evt.Id))
        {
            app.Logger.LogInformation("Rante event {Type} {Id}: tenant {TenantId}, seq {Sequence}", evt.Type, evt.Id, evt.TenantId, evt.Sequence);
            // Act on the event here, for example forget the tenant's data after app.data.purge_scheduled. Answer quickly:
            // do slow work after answering.
        }

        return Results.StatusCode(StatusCodes.Status202Accepted);
    }
    catch (RanteEventException error)
    {
        // invalid_request, invalid_key, authentication_failed, invalid_issuer or invalid_audience (RFC 8935).
        return Results.Json(RanteEventVerifier.ErrorBody(error), statusCode: error.Status);
    }
});

app.Logger.LogInformation("Rante opens external apps from an https address: put this server behind one and register it in manifest.json.");
app.Run();

// Reads a request body of at most `limit` bytes as text; null when it is larger (the rest is not read).
static async Task<string?> ReadBodyAsync(HttpRequest request, int limit, CancellationToken cancellationToken)
{
    if (request.ContentLength > limit)
    {
        return null;
    }

    var buffer = new byte[limit + 1];
    var length = 0;
    int read;
    while (length < buffer.Length && (read = await request.Body.ReadAsync(buffer.AsMemory(length), cancellationToken)) > 0)
    {
        length += read;
    }

    return length > limit ? null : Encoding.UTF8.GetString(buffer, 0, length);
}

/// <summary>
/// Event IDs (jti) seen in the last 7 days. Rante may deliver an event more than once; a real app keeps these where it
/// keeps its data, so that a restart does not forget them.
/// </summary>
internal sealed class SeenEvents
{
    private static readonly TimeSpan Keep = TimeSpan.FromDays(7);
    private readonly Dictionary<string, DateTimeOffset> _seen = new(StringComparer.Ordinal);
    private readonly Queue<(string Id, DateTimeOffset At)> _order = new();

    /// <summary>True the first time an event ID is seen in 7 days.</summary>
    public bool FirstDelivery(string id)
    {
        lock (_seen)
        {
            var now = DateTimeOffset.UtcNow;
            while (_order.Count > 0 && now - _order.Peek().At > Keep)
            {
                _seen.Remove(_order.Dequeue().Id);
            }

            if (_seen.ContainsKey(id))
            {
                return false;
            }

            _seen[id] = now;
            _order.Enqueue((id, now));
            return true;
        }
    }
}
