using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace DLsiteMetadata.Relay;

/// <summary>The parts of a VPN Gate .ovpn file the built-in client uses.</summary>
internal sealed class OpenVpnConfig
{
    public readonly List<(string Host, int Port, string Proto)> Remotes = [];
    public string Auth = "SHA1";
    public string Cipher = "AES-128-CBC";
    public string Dev = "tun";
    public string Proto = "udp";
    public string Unsupported;

    public static OpenVpnConfig Parse(string text)
    {
        var cfg = new OpenVpnConfig();
        var inline = Regex.Matches(text ?? string.Empty, @"<(ca|cert|key|tls-auth|tls-crypt|tls-crypt-v2)>[\s\S]*?</\1>",
            RegexOptions.IgnoreCase);
        var plain = text ?? string.Empty;
        foreach (Match m in inline)
        {
            var tag = m.Groups[1].Value.ToLowerInvariant();
            if (tag.StartsWith("tls-")) cfg.Unsupported = "tls-auth/tls-crypt";
            plain = plain.Replace(m.Value, string.Empty);
        }

        int? defaultPort = null;
        foreach (var raw in plain.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#' || line[0] == ';') continue;
            var parts = Regex.Split(line, @"\s+");
            var args = parts.Skip(1).ToArray();
            switch (parts[0].ToLowerInvariant())
            {
                case "remote" when args.Length > 0:
                    cfg.Remotes.Add((args[0], args.Length > 1 && int.TryParse(args[1], out var p) ? p : 0,
                        args.Length > 2 ? args[2] : null));
                    break;
                case "proto" when args.Length > 0:
                    cfg.Proto = args[0].ToLowerInvariant().StartsWith("tcp") ? "tcp" : "udp";
                    break;
                case "port" when args.Length > 0 && int.TryParse(args[0], out var port):
                    defaultPort = port;
                    break;
                case "cipher" when args.Length > 0:
                    cfg.Cipher = args[0].ToUpperInvariant();
                    break;
                case "auth" when args.Length > 0:
                    cfg.Auth = args[0].ToUpperInvariant();
                    break;
                case "dev" when args.Length > 0:
                    cfg.Dev = args[0].ToLowerInvariant();
                    break;
                case "tls-auth":
                case "tls-crypt":
                case "tls-crypt-v2":
                    cfg.Unsupported = parts[0];
                    break;
            }
        }

        for (var i = 0; i < cfg.Remotes.Count; i++)
        {
            var (host, port, proto) = cfg.Remotes[i];
            if (port == 0) port = defaultPort ?? 1194;
            proto = proto == null ? cfg.Proto : proto.ToLowerInvariant().StartsWith("tcp") ? "tcp" : "udp";
            cfg.Remotes[i] = (host, port, proto);
        }

        return cfg;
    }
}

/// <summary>
///     Minimal userspace OpenVPN client for VPN Gate (SoftEther) relays. No network adapter, no admin rights:
///     its only real connection is one UDP or TCP socket to the relay, routed like any other traffic (so it goes
///     through Mullvad or any other VPN when one is on). Decrypted IP packets go to <see cref="IpPacketReceived" />.
/// </summary>
/// <remarks>
///     Supported: tls-client, dev tun, proto tcp/udp, key-method 2 without tls-auth, CBC ciphers + HMAC (VPN Gate
///     configs use AES-128-CBC / SHA1), no compression. SoftEther quirks handled: one-byte ACK ids, control packets
///     dropped when they arrive out of order (UDP sends one at a time), PUSH_REQUEST ignored until its session is up.
/// </remarks>
internal sealed class OpenVpnClient : IDisposable
{
    private const int TlsChunk = 1000;
    private static readonly Stopwatch Clock = Stopwatch.StartNew();

    private readonly OpenVpnConfig _cfg;
    private readonly string _host;
    private readonly int _port;
    private readonly Action<string> _log;
    private readonly string _username, _password;
    private readonly object _lock = new();
    private readonly byte[] _sid = OpenVpnProtocol.RandomBytes(8);
    private readonly Queue<(byte Opcode, byte[] Payload)> _sendQueue = new();
    private readonly SortedDictionary<uint, (byte[] Packet, long At)> _unacked = new();
    private readonly List<uint> _toAck = [];
    private readonly Dictionary<uint, OpenVpnProtocol.ControlPacket> _outOfOrder = new();
    private readonly List<Timer> _timers = [];
    private readonly TaskCompletionSource<string> _ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly SemaphoreSlim _tlsWrite = new(1, 1);
    private readonly object _sendLock = new();

    private byte[] _remoteSid;
    private uint _nextId, _expected;
    private Socket _udp;
    private TcpClient _tcp;
    private NetworkStream _tcpStream;
    private ControlStream _controlStream;
    private SslStream _tls;
    private OpenVpnDataChannel _data;
    private byte[] _preMaster, _random1, _random2;
    private readonly List<string> _pushReply = [];
    private volatile bool _pushed;
    private volatile bool _closed;
    private volatile string _state = "idle";

    public OpenVpnClient(OpenVpnConfig cfg, Action<string> log, string username = "vpn", string password = "vpn")
    {
        if (cfg.Unsupported != null)
            throw new NotSupportedException($"Relay config needs {cfg.Unsupported}, which the built-in client does not support");
        if (cfg.Dev != "tun") throw new NotSupportedException("Only dev tun relays are supported");
        if (OpenVpnDataChannel.CipherKeyLength(cfg.Cipher) == 0) throw new NotSupportedException($"Unsupported cipher {cfg.Cipher}");
        if (OpenVpnDataChannel.DigestLength(cfg.Auth) == 0) throw new NotSupportedException($"Unsupported auth {cfg.Auth}");
        if (cfg.Remotes.Count == 0) throw new InvalidDataException("Relay config has no remote");
        _cfg = cfg;
        (_host, _port, Proto) = cfg.Remotes[0];
        _log = log ?? (_ => { });
        _username = username;
        _password = password;
    }

    public string Proto { get; }
    public bool IsClosed => _closed;
    public string DownReason { get; private set; }
    public string TunnelIp { get; private set; }

    /// <summary>Raised on the receive thread with each decrypted IPv4 packet.</summary>
    public event Action<byte[]> IpPacketReceived;

    public event Action Closed;

    /// <summary>Completes with the tunnel address once the relay has pushed one.</summary>
    public async Task<string> ConnectAsync(TimeSpan timeout, CancellationToken cancel)
    {
        using var timeoutCts = new CancellationTokenSource(timeout);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(timeoutCts.Token, cancel);
        using var _ = linked.Token.Register(() =>
        {
            var reason = cancel.IsCancellationRequested
                ? "Stopped: another relay answered first"
                : $"Relay did not finish the handshake within {timeout.TotalSeconds:0} s (stuck at: {_state})";
            Fail(new IOException(reason));
        });

        try
        {
            await OpenTransportAsync().ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Fail(ex is SocketException se ? new IOException($"Could not reach the relay: {se.Message}", se) : ex);
        }

        return await _ready.Task.ConfigureAwait(false);
    }

    private void Fail(Exception ex)
    {
        // Before the handshake is done this is the reason ConnectAsync reports; afterwards the tunnel goes down.
        _ready.TrySetException(ex);
        Close(ex.Message);
    }

    private static long Now => Clock.ElapsedMilliseconds;

    // ---------------- transport ----------------

    private async Task OpenTransportAsync()
    {
        _state = $"connecting to {_host}:{_port}/{Proto}";
        if (Proto == "tcp")
        {
            _tcp = new TcpClient { NoDelay = true };
            await _tcp.ConnectAsync(_host, _port).ConfigureAwait(false);
            if (_closed) return;
            _tcpStream = _tcp.GetStream();
            _ = Task.Run(TcpReceiveLoop);
        }
        else
        {
            var address = await RelayDns.ResolveAsync(_host).ConfigureAwait(false);
            _udp = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            _udp.Connect(address, _port);
            _ = Task.Run(UdpReceiveLoop);
            // UDP: resend the oldest unacknowledged control packet.
            AddTimer(_ =>
            {
                byte[] resend = null;
                lock (_lock)
                {
                    if (_unacked.Count > 0)
                    {
                        var first = _unacked.First();
                        if (Now - first.Value.At > 1000)
                        {
                            _unacked[first.Key] = (first.Value.Packet, Now);
                            resend = first.Value.Packet;
                        }
                    }
                }

                if (resend != null) RawSend(resend);
            }, 250);
        }

        Start();
    }

    private void AddTimer(TimerCallback callback, int periodMs)
    {
        lock (_timers)
        {
            if (_closed) return;
            _timers.Add(new Timer(callback, null, periodMs, periodMs));
        }
    }

    private void UdpReceiveLoop()
    {
        var buf = new byte[65536];
        try
        {
            while (!_closed)
            {
                var n = _udp.Receive(buf);
                if (n > 0) OnPacket(buf, n);
            }
        }
        catch (Exception ex)
        {
            if (!_closed)
                Fail(ex is SocketException { SocketErrorCode: SocketError.ConnectionReset }
                    ? new IOException("The relay refused the connection (nothing listens on its port)")
                    : new IOException($"Relay connection failed: {ex.Message}", ex));
        }
    }

    private void TcpReceiveLoop()
    {
        var buf = new byte[65536];
        var frame = new byte[65538];
        var have = 0;
        try
        {
            while (!_closed)
            {
                var n = _tcpStream.Read(buf, 0, buf.Length);
                if (n <= 0) throw new IOException("Relay closed the connection");
                var o = 0;
                while (o < n)
                {
                    var take = Math.Min(n - o, frame.Length - have);
                    Buffer.BlockCopy(buf, o, frame, have, take);
                    have += take;
                    o += take;
                    while (have >= 2)
                    {
                        var len = (frame[0] << 8) | frame[1];
                        if (have < 2 + len) break;
                        var packet = OpenVpnProtocol.Slice(frame, 2, len);
                        Buffer.BlockCopy(frame, 2 + len, frame, 0, have - 2 - len);
                        have -= 2 + len;
                        OnPacket(packet, packet.Length);
                    }
                }
            }
        }
        catch (Exception ex)
        {
            if (!_closed) Fail(ex is IOException ? ex : new IOException($"Relay connection failed: {ex.Message}", ex));
        }
    }

    private void RawSend(byte[] packet)
    {
        if (_closed) return;
        try
        {
            if (Proto == "tcp")
            {
                var framed = new byte[packet.Length + 2];
                framed[0] = (byte)(packet.Length >> 8);
                framed[1] = (byte)packet.Length;
                Buffer.BlockCopy(packet, 0, framed, 2, packet.Length);
                lock (_sendLock) _tcpStream.Write(framed, 0, framed.Length);
            }
            else
            {
                _udp.Send(packet);
            }
        }
        catch (Exception ex)
        {
            if (!_closed) Fail(new IOException($"Sending to the relay failed: {ex.Message}", ex));
        }
    }

    private void Start()
    {
        _state = "reset";
        SendControl(OpenVpnProtocol.OpHardResetClientV2, null);
    }

    // ---------------- control channel ----------------

    private void SendControl(byte opcode, byte[] payload)
    {
        lock (_lock) _sendQueue.Enqueue((opcode, payload));
        PumpControl();
    }

    private void PumpControl()
    {
        var packets = new List<byte[]>();
        lock (_lock)
        {
            // SoftEther drops control packets that arrive out of order, so on UDP send one at a time.
            var window = Proto == "udp" ? 1 : 64;
            while (_sendQueue.Count > 0 && _unacked.Count < window)
            {
                var (opcode, payload) = _sendQueue.Dequeue();
                var id = _nextId++;
                var acks = TakeAcks();
                var packet = OpenVpnProtocol.BuildControl(opcode, _sid, acks, _remoteSid, id, payload, 0,
                    payload?.Length ?? 0);
                _unacked[id] = (packet, Now);
                packets.Add(packet);
            }
        }

        foreach (var p in packets) RawSend(p);
    }

    private List<uint> TakeAcks()
    {
        if (_remoteSid == null) return [];
        var n = Math.Min(OpenVpnProtocol.MaxAcks, _toAck.Count);
        var acks = _toAck.GetRange(0, n);
        _toAck.RemoveRange(0, n);
        return acks;
    }

    private void FlushAcks()
    {
        var packets = new List<byte[]>();
        lock (_lock)
        {
            while (_toAck.Count > 0 && _remoteSid != null)
                packets.Add(OpenVpnProtocol.BuildControl(OpenVpnProtocol.OpAckV1, _sid, TakeAcks(), _remoteSid, 0,
                    null));
        }

        foreach (var p in packets) RawSend(p);
    }

    private void OnPacket(byte[] buf, int length)
    {
        if (_closed || length < 1) return;
        try
        {
            HandlePacket(buf, length);
        }
        catch (Exception ex)
        {
            Fail(ex);
        }
    }

    private void HandlePacket(byte[] buf, int length)
    {
        var opcode = (byte)((buf[0] >> 3) & 0x1f);
        if (opcode is OpenVpnProtocol.OpDataV1 or OpenVpnProtocol.OpDataV2)
        {
            var data = _data;
            if (data == null) return;
            var payload = data.Decrypt(buf, opcode == OpenVpnProtocol.OpDataV2 ? 4 : 1, length);
            if (payload == null) return;
            if (payload.Length == OpenVpnProtocol.Ping.Length &&
                OpenVpnProtocol.BytesEqual(payload, 0, OpenVpnProtocol.Ping, 0, payload.Length)) return;
            IpPacketReceived?.Invoke(payload);
            return;
        }

        var p = OpenVpnProtocol.ParseControl(buf, length);
        if (p == null) return;
        var deliver = new List<OpenVpnProtocol.ControlPacket>();
        lock (_lock)
        {
            if (p.Opcode == OpenVpnProtocol.OpHardResetServerV2 && _remoteSid == null) _remoteSid = p.SessionId;
            if (_remoteSid == null || !OpenVpnProtocol.BytesEqual(p.SessionId, 0, _remoteSid, 0, 8)) return;
            // SoftEther writes ACK ids as a single byte, so also match on the low byte.
            foreach (var ack in p.Acks)
            foreach (var id in _unacked.Keys.ToList())
                if (id == ack || (id & 0xff) == ack)
                    _unacked.Remove(id);

            if (p.Opcode != OpenVpnProtocol.OpAckV1)
            {
                _toAck.Add(p.PacketId);
                if (p.PacketId == _expected)
                {
                    deliver.Add(p);
                    _expected++;
                    while (_outOfOrder.TryGetValue(_expected, out var q))
                    {
                        _outOfOrder.Remove(_expected);
                        deliver.Add(q);
                        _expected++;
                    }
                }
                else if (p.PacketId > _expected)
                {
                    _outOfOrder[p.PacketId] = p;
                }
            }
        }

        foreach (var d in deliver) Deliver(d);
        if (p.Opcode != OpenVpnProtocol.OpAckV1) FlushAcks();
        PumpControl();
    }

    private void Deliver(OpenVpnProtocol.ControlPacket p)
    {
        if (p.Opcode == OpenVpnProtocol.OpHardResetServerV2)
        {
            if (_controlStream != null) return;
            _controlStream = new ControlStream(chunk => SendControl(OpenVpnProtocol.OpControlV1, chunk), TlsChunk);
            _ = Task.Run(RunTlsAsync);
            return;
        }

        if (p.Opcode == OpenVpnProtocol.OpControlV1 && p.Payload.Length > 0) _controlStream?.Push(p.Payload);
    }

    // ---------------- TLS + key exchange ----------------

    private async Task RunTlsAsync()
    {
        _state = "TLS handshake";
        // The relay's certificate is not checked (VPN Gate relays use self-signed ones): what matters is the HTTPS
        // inside the tunnel, which is verified end to end against DLsite's real certificate.
        _tls = new SslStream(_controlStream, false, (_, _, _, _) => true);
        try
        {
            await _tls.AuthenticateAsClientAsync("vpngate", null,
                SslProtocols.Tls12 | SslProtocols.Tls11 | SslProtocols.Tls, false).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            if (!_closed) Fail(new IOException($"TLS with the relay failed: {ex.Message}", ex));
            return;
        }

        try
        {
            await SendKeysAsync().ConfigureAwait(false);
            await ReadControlMessagesAsync().ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            if (!_closed) Fail(ex is IOException ? ex : new IOException($"Relay key exchange failed: {ex.Message}", ex));
        }
    }

    private async Task WriteTlsAsync(byte[] bytes)
    {
        await _tlsWrite.WaitAsync().ConfigureAwait(false);
        try
        {
            await _tls.WriteAsync(bytes, 0, bytes.Length).ConfigureAwait(false);
            await _tls.FlushAsync().ConfigureAwait(false);
        }
        finally
        {
            _tlsWrite.Release();
        }
    }

    private Task SendKeysAsync()
    {
        _state = "key exchange";
        _preMaster = OpenVpnProtocol.RandomBytes(48);
        _random1 = OpenVpnProtocol.RandomBytes(32);
        _random2 = OpenVpnProtocol.RandomBytes(32);
        var keyBits = OpenVpnDataChannel.CipherKeyLength(_cfg.Cipher) * 8;
        var options =
            $"V4,dev-type tun,link-mtu {(Proto == "tcp" ? 1543 : 1541)},tun-mtu 1500,proto {(Proto == "tcp" ? "TCPv4_CLIENT" : "UDPv4")}," +
            $"cipher {_cfg.Cipher},auth {_cfg.Auth},keysize {keyBits},key-method 2,tls-client";
        return WriteTlsAsync(OpenVpnProtocol.BuildKeyMethod2(_preMaster, _random1, _random2, options, _username,
            _password, "IV_VER=2.4.12\nIV_PLAT=win\n"));
    }

    private async Task ReadControlMessagesAsync()
    {
        var buf = new byte[16384];
        var pending = new MemoryStream();
        while (!_closed)
        {
            var n = await _tls.ReadAsync(buf, 0, buf.Length).ConfigureAwait(false);
            if (n <= 0) throw new IOException("Relay closed the control channel");
            pending.Write(buf, 0, n);
            var bytes = pending.ToArray();
            var o = 0;
            if (_data == null)
            {
                var server = OpenVpnProtocol.ParseKeyMethod2(bytes, bytes.Length, false);
                if (server == null) continue;
                o = server.Length;
                var cipher = Regex.Match(server.Options ?? "", "cipher ([^,]+)").Groups[1].Value;
                var auth = Regex.Match(server.Options ?? "", "auth ([^,]+)").Groups[1].Value;
                if (string.IsNullOrEmpty(cipher)) cipher = _cfg.Cipher;
                if (string.IsNullOrEmpty(auth)) auth = _cfg.Auth;
                var keys = OpenVpnProtocol.DeriveKeys(_preMaster, _random1, server.Random1, _random2, server.Random2,
                    _sid, _remoteSid);
                _data = new OpenVpnDataChannel(keys, cipher, auth, true);
                _log($"relay options: {server.Options}");
                _state = "waiting for PUSH_REPLY";
                // SoftEther answers only once its session is up and ignores earlier requests: ask every second.
                var push = Encoding.ASCII.GetBytes("PUSH_REQUEST\0");
                _ = WriteTlsAsync(push);
                AddTimer(_ =>
                {
                    if (!_pushed && !_closed) _ = WriteTlsAsync(push).ContinueWith(t => _ = t.Exception);
                }, 1000);
            }

            // Control messages are NUL-terminated strings.
            int nul;
            while ((nul = Array.IndexOf(bytes, (byte)0, o)) >= 0)
            {
                var msg = Encoding.UTF8.GetString(bytes, o, nul - o);
                o = nul + 1;
                OnControlMessage(msg);
            }

            pending = new MemoryStream();
            pending.Write(bytes, o, bytes.Length - o);
        }
    }

    private void OnControlMessage(string msg)
    {
        if (msg.StartsWith("AUTH_FAILED"))
        {
            Fail(new IOException($"Relay refused the login: {msg}"));
            return;
        }

        if (!msg.StartsWith("PUSH_REPLY") || _pushed) return;
        var opts = msg.Split(',').Skip(1).ToList();
        _pushReply.AddRange(opts);
        if (opts.Any(o => o.Trim() == "push-continuation 2")) return;
        _pushed = true;
        string ip = null;
        var ping = 10;
        foreach (var o in _pushReply)
        {
            var parts = Regex.Split(o.Trim(), @"\s+");
            if (parts[0] == "ifconfig" && parts.Length > 1) ip = parts[1];
            if (parts[0] == "ping" && parts.Length > 1 && int.TryParse(parts[1], out var p)) ping = Math.Max(2, p);
        }

        _log($"relay pushed: {string.Join(",", _pushReply)}");
        if (ip == null)
        {
            Fail(new IOException("Relay sent no address"));
            return;
        }

        _state = "connected";
        TunnelIp = ip;
        AddTimer(_ => SendIp(OpenVpnProtocol.Ping, 0, OpenVpnProtocol.Ping.Length), ping * 1000);
        _ready.TrySetResult(ip);
    }

    // ---------------- data channel ----------------

    public void SendIp(byte[] packet, int offset, int count)
    {
        var data = _data;
        if (data == null || _closed) return;
        RawSend(data.Encrypt(packet, offset, count));
    }

    public void Close(string reason = null)
    {
        if (_closed) return;
        _closed = true;
        DownReason ??= reason;
        lock (_timers)
        {
            foreach (var t in _timers) t.Dispose();
            _timers.Clear();
        }

        _controlStream?.Complete();
        try { _tls?.Dispose(); } catch { /* ignore */ }
        try { _udp?.Dispose(); } catch { /* ignore */ }
        try { _tcp?.Close(); } catch { /* ignore */ }
        _ready.TrySetException(new IOException(reason ?? "Relay connection closed"));
        try { Closed?.Invoke(); } catch { /* ignore */ }
    }

    public void Dispose()
    {
        Close("closed");
    }

    /// <summary>The TLS session's transport: writes become P_CONTROL_V1 packets, reads come from received ones.</summary>
    private sealed class ControlStream : Stream
    {
        private readonly Action<byte[]> _send;
        private readonly int _chunk;
        private readonly BlockingCollection<byte[]> _incoming = new();
        private byte[] _current;
        private int _currentOffset;

        public ControlStream(Action<byte[]> send, int chunk)
        {
            _send = send;
            _chunk = chunk;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public void Push(byte[] payload)
        {
            try { _incoming.Add(payload); } catch (InvalidOperationException) { /* completed */ }
        }

        public void Complete()
        {
            _incoming.CompleteAdding();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_current == null || _currentOffset >= _current.Length)
            {
                try
                {
                    _current = _incoming.Take();
                }
                catch (InvalidOperationException)
                {
                    return 0;
                }

                _currentOffset = 0;
            }

            var n = Math.Min(count, _current.Length - _currentOffset);
            Buffer.BlockCopy(_current, _currentOffset, buffer, offset, n);
            _currentOffset += n;
            return n;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            return Task.Run(() => Read(buffer, offset, count), cancellationToken);
        }

        public override IAsyncResult BeginRead(byte[] buffer, int offset, int count, AsyncCallback callback, object state)
        {
            return Apm.Begin(ReadAsync(buffer, offset, count, CancellationToken.None), callback, state);
        }

        public override int EndRead(IAsyncResult asyncResult)
        {
            return Apm.End<int>(asyncResult);
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            for (var o = 0; o < count; o += _chunk)
                _send(OpenVpnProtocol.Slice(buffer, offset + o, Math.Min(_chunk, count - o)));
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            Write(buffer, offset, count);
            return Task.CompletedTask;
        }

        public override IAsyncResult BeginWrite(byte[] buffer, int offset, int count, AsyncCallback callback, object state)
        {
            return Apm.Begin(WriteAsync(buffer, offset, count, CancellationToken.None), callback, state);
        }

        public override void EndWrite(IAsyncResult asyncResult)
        {
            Apm.End(asyncResult);
        }

        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
