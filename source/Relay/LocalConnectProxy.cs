using System;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace DLsiteMetadata.Relay;

/// <summary>
///     An HTTP CONNECT proxy on 127.0.0.1 whose connections go out through a relay tunnel, so an ordinary
///     <see cref="System.Net.Http.HttpClient" /> (keep-alive, decompression, TLS checked end to end against the real
///     site) can use the tunnel. Only HTTPS to DLsite's hosts is let through.
/// </summary>
internal sealed class LocalConnectProxy : IDisposable
{
    private readonly RelayTunnel _tunnel;
    private readonly Action<string> _log;
    private readonly Func<string, Task<IPAddress>> _resolve;
    private readonly Func<string, bool> _allowHost;
    private readonly TcpListener _listener;
    private readonly ConcurrentDictionary<string, Task<IPAddress>> _addresses = new();
    private readonly CancellationTokenSource _stop = new();

    public LocalConnectProxy(RelayTunnel tunnel, Action<string> log, Func<string, Task<IPAddress>> resolve = null,
        Func<string, bool> allowHost = null)
    {
        _tunnel = tunnel;
        _log = log ?? (_ => { });
        _resolve = resolve ?? RelayDns.ResolveAsync;
        _allowHost = allowHost ?? IsDlsiteHost;
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start(64);
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _ = AcceptLoop();
    }

    public int Port { get; }
    public Uri Address => new($"http://127.0.0.1:{Port}/");

    public static bool IsDlsiteHost(string host)
    {
        host = host.ToLowerInvariant();
        return host == "dlsite.com" || host.EndsWith(".dlsite.com") || host == "dlsite.jp" || host.EndsWith(".dlsite.jp");
    }

    private async Task AcceptLoop()
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync().ConfigureAwait(false);
            }
            catch
            {
                return;
            }

            _ = Task.Run(() => Serve(client));
        }
    }

    private async Task Serve(TcpClient client)
    {
        using (client)
        {
            client.NoDelay = true;
            var local = client.GetStream();
            string host;
            int port;
            try
            {
                var head = await ReadHead(local).ConfigureAwait(false);
                var line = head.Split(new[] { "\r\n" }, StringSplitOptions.None)[0].Split(' ');
                if (line.Length < 2 || line[0] != "CONNECT") throw new InvalidDataException("Only CONNECT is supported");
                var colon = line[1].LastIndexOf(':');
                host = colon > 0 ? line[1].Substring(0, colon) : line[1];
                port = colon > 0 ? int.Parse(line[1].Substring(colon + 1)) : 443;
                if (port != 443 || !_allowHost(host)) throw new InvalidDataException($"Not allowed: {line[1]}");
            }
            catch (Exception ex)
            {
                await Reply(local, "403 Forbidden").ConfigureAwait(false);
                _log($"proxy refused a request: {ex.Message}");
                return;
            }

            Stream remote;
            try
            {
                var ip = await _addresses.GetOrAdd(host, _resolve).ConfigureAwait(false);
                remote = await _tunnel.OpenStreamAsync(ip, port, _stop.Token).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _addresses.TryRemove(host, out _);
                _log($"connect to {host} through the relay failed: {ex.Message}");
                await Reply(local, "502 Bad Gateway").ConfigureAwait(false);
                return;
            }

            using (remote)
            {
                await Reply(local, "200 Connection established").ConfigureAwait(false);
                var up = Pump(local, remote);
                var down = Pump(remote, local);
                await Task.WhenAny(up, down).ConfigureAwait(false);
            }
        }
    }

    private static async Task Pump(Stream from, Stream to)
    {
        var buf = new byte[65536];
        try
        {
            int n;
            while ((n = await from.ReadAsync(buf, 0, buf.Length).ConfigureAwait(false)) > 0)
                await to.WriteAsync(buf, 0, n).ConfigureAwait(false);
        }
        catch
        {
            // Either side closing ends both.
        }
    }

    private static async Task<string> ReadHead(Stream s)
    {
        var bytes = new MemoryStream();
        var one = new byte[1];
        while (bytes.Length < 8192)
        {
            if (await s.ReadAsync(one, 0, 1).ConfigureAwait(false) <= 0) throw new IOException("Client went away");
            bytes.WriteByte(one[0]);
            var b = bytes.GetBuffer();
            var l = (int)bytes.Length;
            if (l >= 4 && b[l - 4] == '\r' && b[l - 3] == '\n' && b[l - 2] == '\r' && b[l - 1] == '\n')
                return Encoding.ASCII.GetString(b, 0, l);
        }

        throw new InvalidDataException("Request head too long");
    }

    private static async Task Reply(Stream s, string status)
    {
        try
        {
            var bytes = Encoding.ASCII.GetBytes($"HTTP/1.1 {status}\r\n\r\n");
            await s.WriteAsync(bytes, 0, bytes.Length).ConfigureAwait(false);
        }
        catch
        {
            // Client gone.
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        try { _listener.Stop(); } catch { /* ignore */ }
    }
}
