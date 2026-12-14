using System;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;

namespace DLsiteMetadata.Relay;

/// <summary>
///     An open VPN Gate relay: OpenVPN client + userspace TCP. <see cref="OpenStreamAsync" /> gives a TCP stream whose
///     bytes travel through the relay; nothing else on the machine is affected.
/// </summary>
internal sealed class RelayTunnel : IDisposable
{
    private readonly OpenVpnClient _client;
    private readonly UserTcpStack _stack;

    private RelayTunnel(OpenVpnClient client, UserTcpStack stack)
    {
        _client = client;
        _stack = stack;
    }

    public bool Alive => !_client.IsClosed;
    public string Proto => _client.Proto;
    public string DownReason => _client.DownReason;

    public static async Task<RelayTunnel> OpenAsync(string configText, Action<string> log, TimeSpan timeout,
        CancellationToken cancel)
    {
        var client = new OpenVpnClient(OpenVpnConfig.Parse(configText), log);
        if (cancel.IsCancellationRequested) throw new IOException("Stopped: another relay answered first");
        string ip;
        try
        {
            ip = await client.ConnectAsync(timeout, cancel).ConfigureAwait(false);
        }
        catch
        {
            client.Dispose();
            throw;
        }

        // Segments small enough that packet + OpenVPN overhead (+ a WireGuard VPN like Mullvad under it) fit.
        var mss = client.Proto == "udp" ? 1200 : 1360;
        var stack = new UserTcpStack(IPAddress.Parse(ip), mss, packet => client.SendIp(packet, 0, packet.Length));
        client.IpPacketReceived += stack.Deliver;
        client.Closed += () => stack.Shutdown(client.DownReason);
        if (client.IsClosed) stack.Shutdown(client.DownReason);
        log?.Invoke($"relay connected over {client.Proto.ToUpperInvariant()}, tunnel address {ip}");
        return new RelayTunnel(client, stack);
    }

    public Task<Stream> OpenStreamAsync(IPAddress ip, int port, CancellationToken cancel)
    {
        if (!Alive) throw new IOException($"Relay connection is down: {DownReason}");
        return _stack.ConnectAsync(ip, port, TimeSpan.FromSeconds(15), cancel);
    }

    public void Dispose()
    {
        _stack.Dispose();
        _client.Dispose();
    }
}
