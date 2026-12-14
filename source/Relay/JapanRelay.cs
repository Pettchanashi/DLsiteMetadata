using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace DLsiteMetadata.Relay;

/// <summary>Thrown by relay work when DLsite still treats the relay as outside Japan.</summary>
public class RelayNotInJapanException : Exception
{
    public RelayNotInJapanException(string message) : base(message) { }
}

/// <summary>No relay could be used.</summary>
public class JapanRelayException : Exception
{
    public JapanRelayException(string message) : base(message) { }
    public JapanRelayException(string message, Exception inner) : base(message, inner) { }
}

public sealed class JapanRelayOptions
{
    /// <summary>Folder for the relay list cache, the last good relay and <c>last-attempt.log</c>.</summary>
    public string DataDirectory;

    /// <summary>How long one relay may take to connect.</summary>
    public int RelayTimeoutSeconds = 30;

    /// <summary>Relays tried per session (the last good one first, then the fastest).</summary>
    public int MaxRelays = 8;

    /// <summary>Relays tried at the same time: dead relays are common and each would cost a whole timeout.</summary>
    public int Parallel = 3;

    /// <summary>An open relay is kept this long after its last use, so the next work does not reconnect.</summary>
    public TimeSpan IdleClose = TimeSpan.FromMinutes(5);

    // Test hooks.
    internal Func<string, Task<IPAddress>> Resolve;
    internal Func<string, bool> AllowHost;
    internal Func<IWebProxy, HttpClientHandler> CreateHandler;
    internal Func<CancellationToken, Task<string>> DownloadList;
}

/// <summary>One open, working relay: requests through <see cref="Client" /> leave from Japan.</summary>
public sealed class RelaySession : IDisposable
{
    private readonly Func<IWebProxy, HttpClientHandler> _createHandler;
    internal readonly LocalConnectProxy Proxy;
    internal readonly RelayTunnel Tunnel;

    internal RelaySession(RelayTunnel tunnel, LocalConnectProxy proxy, string relayIp,
        Func<IWebProxy, HttpClientHandler> createHandler)
    {
        Tunnel = tunnel;
        Proxy = proxy;
        RelayIp = relayIp;
        WebProxy = new WebProxy(proxy.Address);
        _createHandler = createHandler;
        try
        {
            // .NET Framework allows 2 connections per proxy by default; requests run in parallel.
            ServicePointManager.FindServicePoint(proxy.Address).ConnectionLimit = 8;
        }
        catch
        {
            // Not on .NET Framework.
        }

        Client = new HttpClient(CreateHandler(false)) { Timeout = TimeSpan.FromSeconds(30) };
    }

    public string RelayIp { get; }
    public bool Verified { get; internal set; }
    public bool Alive => Tunnel.Alive;
    public IWebProxy WebProxy { get; }

    /// <summary>Shared client: no cookies, gzip (the relay is the slow part), 30 s timeout.</summary>
    public HttpClient Client { get; }

    /// <summary>A handler that goes through this relay, for callers that need their own (cookies).</summary>
    public HttpClientHandler CreateHandler(bool useCookies)
    {
        var handler = _createHandler?.Invoke(WebProxy) ?? new HttpClientHandler();
        handler.Proxy = WebProxy;
        handler.UseProxy = true;
        handler.UseCookies = useCookies;
        handler.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
        return handler;
    }

    public void Dispose()
    {
        Client.Dispose();
        Proxy.Dispose();
        Tunnel.Dispose();
    }
}

/// <summary>
///     Requests from a Japanese IP through a VPN Gate relay, for works DLsite hides outside Japan. Same design as the
///     DLsite Backlogger's built-in Japan relay: relays are raced three at a time, a relay counts only once DLsite
///     answers through it as it does in Japan, the working relay stays open for the next works (bulk metadata
///     downloads) and is tried first next time, and the relay list is cached so nothing waits on vpngate.net.
/// </summary>
public sealed class JapanRelay : IDisposable
{
    private readonly JapanRelayOptions _options;
    private readonly Action<string> _log;
    private readonly VpnGateList _list;
    private readonly SemaphoreSlim _acquire = new(1, 1);
    private readonly object _lock = new();
    private readonly List<string> _attemptLines = [];
    private readonly Timer _idleTimer;
    private RelaySession _session;
    private int _inUse;
    private DateTime _lastUse = DateTime.UtcNow;

    public JapanRelay(JapanRelayOptions options, Action<string> log)
    {
        _options = options;
        _log = log ?? (_ => { });
        _list = new VpnGateList(options.DataDirectory, _log, options.DownloadList);
        _idleTimer = new Timer(_ => CloseIfIdle(), null, 15000, 15000);
    }

    public static JapanRelay Shared { get; set; }

    public string AttemptLogPath => Path.Combine(_options.DataDirectory, "last-attempt.log");

    /// <summary>Refreshes the relay list in the background when it is not fresh.</summary>
    public void Prefetch()
    {
        try
        {
            _list.Prefetch();
        }
        catch (Exception ex)
        {
            _log($"VPN Gate list prefetch failed: {ex.Message}");
        }
    }

    /// <summary>
    ///     Runs <paramref name="work" /> through a Japanese relay, opening one if none is open. The first work on a
    ///     new relay also checks it: work that throws <see cref="RelayNotInJapanException" /> or fails on the network
    ///     (or by <paramref name="isRelayProblem" />) moves on to the next relay. Any other exception means the site
    ///     answered through the relay, which therefore works.
    /// </summary>
    /// <param name="verifies">Whether a successful answer proves DLsite sees the relay as Japanese.</param>
    public async Task<T> RunAsync<T>(Func<RelaySession, Task<T>> work, bool verifies = true,
        Func<Exception, bool> isRelayProblem = null, CancellationToken cancel = default)
    {
        bool RelayProblem(Exception ex) => IsNetworkFailure(ex, cancel) || (isRelayProblem?.Invoke(ex) ?? false);

        for (var drops = 0; drops < 3;)
        {
            var session = Current();
            if (session != null)
            {
                Interlocked.Increment(ref _inUse);
                try
                {
                    var result = await work(session).ConfigureAwait(false);
                    if (verifies) session.Verified = true;
                    return result;
                }
                catch (RelayNotInJapanException) when (!session.Verified)
                {
                    Drop(session, "DLsite does not see this relay as Japan");
                    drops++;
                    continue;
                }
                catch (Exception ex) when (RelayProblem(ex) && !session.Alive)
                {
                    Drop(session, $"connection lost: {ex.Message}");
                    drops++;
                    continue;
                }
                finally
                {
                    _lastUse = DateTime.UtcNow;
                    Interlocked.Decrement(ref _inUse);
                }
            }

            await _acquire.WaitAsync(cancel).ConfigureAwait(false);
            try
            {
                if (Current() != null) continue;
                Interlocked.Increment(ref _inUse);
                try
                {
                    return await OpenAndRun(work, verifies, RelayProblem, cancel).ConfigureAwait(false);
                }
                finally
                {
                    _lastUse = DateTime.UtcNow;
                    Interlocked.Decrement(ref _inUse);
                }
            }
            finally
            {
                _acquire.Release();
            }
        }

        throw new JapanRelayException("The Japan relay kept dropping the connection. Try again later.");
    }

    private RelaySession Current()
    {
        lock (_lock)
        {
            if (_session != null && !_session.Alive)
            {
                Note($"[{_session.RelayIp}] relay connection lost: {_session.Tunnel.DownReason}");
                _session.Dispose();
                _session = null;
            }

            return _session;
        }
    }

    private void Drop(RelaySession session, string why)
    {
        lock (_lock)
        {
            if (_session == session) _session = null;
        }

        Note($"[{session.RelayIp}] closing: {why}");
        session.Dispose();
    }

    private void CloseIfIdle()
    {
        RelaySession idle = null;
        lock (_lock)
        {
            if (_session != null && Volatile.Read(ref _inUse) == 0 &&
                DateTime.UtcNow - _lastUse > _options.IdleClose)
            {
                idle = _session;
                _session = null;
            }
        }

        if (idle == null) return;
        Note($"[{idle.RelayIp}] idle for {_options.IdleClose.TotalMinutes:0} min; closing");
        idle.Dispose();
    }

    private static bool IsNetworkFailure(Exception ex, CancellationToken cancel)
    {
        if (ex is AggregateException agg && agg.InnerExceptions.Count == 1) ex = agg.InnerException;
        return ex is HttpRequestException or IOException or SocketException or WebException ||
               (ex is OperationCanceledException && !cancel.IsCancellationRequested);
    }

    // ---------------- opening a relay ----------------

    private sealed class Attempt
    {
        public VpnGateRelay Relay;
        public RelayTunnel Tunnel;
        public Exception Error;
    }

    private async Task<T> OpenAndRun<T>(Func<RelaySession, Task<T>> work, bool verifies,
        Func<Exception, bool> relayProblem, CancellationToken cancel)
    {
        lock (_lock) _attemptLines.Clear();
        var preferred = _list.ReadLastGoodIp();
        var (text, update) = _list.ListNow();
        var relays = new List<VpnGateRelay>();
        if (text != null)
        {
            try
            {
                relays = VpnGateList.Order(VpnGateList.Parse(text), preferred, _options.MaxRelays);
            }
            catch (InvalidDataException ex)
            {
                Note($"cached relay list unreadable: {ex.Message}");
            }
        }

        if (relays.Count == 0)
        {
            var lastGood = _list.ReadLastGood();
            if (lastGood != null) relays.Add(lastGood);
        }

        if (relays.Count == 0)
        {
            if (update == null) throw new JapanRelayException("No VPN Gate relay list is available.");
            Note("waiting for the VPN Gate relay list…");
            try
            {
                relays = VpnGateList.Order(VpnGateList.Parse(await update.ConfigureAwait(false)), preferred,
                    _options.MaxRelays);
            }
            catch (Exception ex)
            {
                throw new JapanRelayException($"Could not fetch the VPN Gate relay list: {ex.Message}", ex);
            }

            update = null;
            if (relays.Count == 0) throw new JapanRelayException("VPN Gate lists no usable Japanese relays right now.");
        }

        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        var pending = new List<Task<Attempt>>();
        var failures = new List<string>();
        var next = 0;
        var width = Math.Max(1, _options.Parallel);

        try
        {
            while (true)
            {
                cancel.ThrowIfCancellationRequested();
                while (pending.Count < width && next < relays.Count) pending.Add(Launch(relays[next++], stop.Token));
                if (pending.Count == 0 && update == null) break;
                if (pending.Count > 0)
                    Note($"connecting to {next - pending.Count + 1}–{next} of {relays.Count} relay(s)");
                else
                    Note("the relays on file did not work: waiting for the fresh VPN Gate list");

                var waitOn = pending.Cast<Task>().ToList();
                if (update != null) waitOn.Add(update);
                var done = await Task.WhenAny(waitOn).ConfigureAwait(false);

                if (done == update)
                {
                    var tried = new HashSet<string>(relays.Take(next).Select(r => r.Ip));
                    try
                    {
                        var fresh = VpnGateList.Order(VpnGateList.Parse(update.Result), preferred, int.MaxValue)
                            .Where(r => !tried.Contains(r.Ip)).Take(_options.MaxRelays).ToList();
                        relays = relays.Take(next).Concat(fresh).ToList();
                        Note($"fresh VPN Gate list: {fresh.Count} relay(s) queued");
                    }
                    catch (Exception ex)
                    {
                        Note($"VPN Gate list download failed, keeping the cached one: {ex.GetBaseException().Message}");
                    }

                    update = null;
                    continue;
                }

                var attemptTask = (Task<Attempt>)done;
                pending.Remove(attemptTask);
                var attempt = attemptTask.Result;
                var ip = attempt.Relay.Ip;
                if (attempt.Error != null)
                {
                    failures.Add($"{ip}: {attempt.Error.Message}");
                    continue;
                }

                RelaySession session;
                try
                {
                    var proxy = new LocalConnectProxy(attempt.Tunnel, m => Note($"[{ip}] {m}"), _options.Resolve,
                        _options.AllowHost);
                    session = new RelaySession(attempt.Tunnel, proxy, ip, _options.CreateHandler);
                }
                catch (Exception ex)
                {
                    attempt.Tunnel.Dispose();
                    throw new JapanRelayException($"Could not start the local relay proxy: {ex.Message}", ex);
                }

                var t0 = DateTime.UtcNow;
                T result;
                try
                {
                    result = await work(session).ConfigureAwait(false);
                }
                catch (RelayNotInJapanException)
                {
                    failures.Add($"{ip}: DLsite did not answer like it does in Japan");
                    Note($"[{ip}] DLsite does not see this relay as Japan; next relay");
                    session.Dispose();
                    continue;
                }
                catch (Exception ex) when (relayProblem(ex))
                {
                    failures.Add($"{ip}: {ex.GetBaseException().Message}");
                    Note($"[{ip}] request through the relay failed: {ex.GetBaseException().Message}");
                    session.Dispose();
                    continue;
                }
                catch
                {
                    // DLsite answered (for example "not found"): the relay itself works.
                    Keep(session, attempt.Relay, verifies, stop);
                    throw;
                }

                Note($"[{ip}] first answer in {(DateTime.UtcNow - t0).TotalSeconds:0.0} s; relay works");
                Keep(session, attempt.Relay, verifies, stop);
                return result;
            }
        }
        finally
        {
            // Losers: stop their handshakes, close any that still manage to connect.
            stop.Cancel();
            foreach (var p in pending)
                _ = p.ContinueWith(t => t.Result.Tunnel?.Dispose(), TaskScheduler.Default);
        }

        var message = $"No Japan relay worked (tried {next}). Try again later.";
        if (failures.Count > 0) message += "\n" + string.Join("\n", failures.Skip(Math.Max(0, failures.Count - 5)));
        Note(message);
        throw new JapanRelayException(message);
    }

    private void Keep(RelaySession session, VpnGateRelay relay, bool verifies, CancellationTokenSource stop)
    {
        stop.Cancel();
        session.Verified = verifies;
        lock (_lock)
        {
            _session?.Dispose();
            _session = session;
        }

        if (verifies) _list.WriteLastGood(relay);
    }

    private async Task<Attempt> Launch(VpnGateRelay relay, CancellationToken stop)
    {
        var tag = $"[{relay.Ip}]";
        var t0 = DateTime.UtcNow;
        Note($"{tag} connecting ({relay.Protocol}, {relay.SpeedMbps:0} Mbps)");
        try
        {
            var tunnel = await RelayTunnel.OpenAsync(relay.Config, m => Note($"{tag} {m}"),
                TimeSpan.FromSeconds(Math.Max(5, _options.RelayTimeoutSeconds)), stop).ConfigureAwait(false);
            Note($"{tag} handshake done in {(DateTime.UtcNow - t0).TotalSeconds:0.0} s");
            if (stop.IsCancellationRequested)
            {
                tunnel.Dispose();
                return new Attempt { Relay = relay, Error = new IOException("Stopped: another relay answered first") };
            }

            return new Attempt { Relay = relay, Tunnel = tunnel };
        }
        catch (Exception ex)
        {
            Note($"{tag} failed after {(DateTime.UtcNow - t0).TotalSeconds:0.0} s: {ex.Message}");
            return new Attempt { Relay = relay, Error = ex };
        }
    }

    // ---------------- log ----------------

    private void Note(string line)
    {
        line = $"[{DateTime.Now:HH:mm:ss}] {line}";
        _log("Japan relay: " + line);
        lock (_lock)
        {
            _attemptLines.Add(line);
            if (_attemptLines.Count > 500) _attemptLines.RemoveAt(0);
            try
            {
                Directory.CreateDirectory(_options.DataDirectory);
                File.WriteAllLines(AttemptLogPath, _attemptLines);
            }
            catch
            {
                // Best effort.
            }
        }
    }

    public void Dispose()
    {
        _idleTimer.Dispose();
        lock (_lock)
        {
            _session?.Dispose();
            _session = null;
        }
    }
}
