using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;

namespace DLsiteMetadata.Relay;

/// <summary>
///     A small userspace TCP/IPv4 stack for client connections through the relay tunnel. It only needs to be good
///     at one thing: downloading through a lossy, high-latency link. So the receive side is the careful part: a 1 MB
///     window with window scaling, out-of-order reassembly and SACK blocks in every duplicate ACK, so the server
///     (a normal Linux/CDN TCP) can repair losses without stalling. The send side carries small requests: Reno-style
///     congestion control, RFC 6298 retransmission timer with Karn's rule, fast retransmit after 3 duplicate ACKs.
/// </summary>
internal sealed class UserTcpStack : IDisposable
{
    public const int ReceiveBufferSize = 1 << 20;
    private const int RcvWscale = 5;
    private const int SendBufferLimit = 256 * 1024;
    private const int TickMs = 10;
    private const int DelayedAckMs = 20;
    private const int MinRtoMs = 300;
    private const int MaxRtoMs = 30000;
    private const int MaxRetries = 8;

    private const byte Fin = 0x01, Syn = 0x02, Rst = 0x04, Psh = 0x08, AckFlag = 0x10;

    private static readonly Stopwatch Clock = Stopwatch.StartNew();
    private static readonly Random Rand = new();

    private readonly object _lock = new();
    private readonly byte[] _localIp;
    private readonly Action<byte[]> _output;
    private readonly int _mss;
    private readonly Dictionary<(int, uint, int), Connection> _conns = new();
    private readonly Timer _timer;
    private ushort _ipId;
    private int _nextPort;
    private string _downReason;

    /// <param name="localIp">The tunnel address the relay pushed.</param>
    /// <param name="mss">Largest segment payload to receive and send (keeps packets plus tunnel overhead under the path MTU).</param>
    /// <param name="output">Sends one IPv4 packet into the tunnel.</param>
    public UserTcpStack(IPAddress localIp, int mss, Action<byte[]> output)
    {
        _localIp = localIp.GetAddressBytes();
        _mss = mss;
        _output = output;
        lock (Rand)
        {
            _nextPort = 49152 + Rand.Next(16000);
            _ipId = (ushort)Rand.Next(65536);
        }

        _timer = new Timer(_ => Tick(), null, TickMs, TickMs);
    }

    private static long Now => Clock.ElapsedMilliseconds;

    private static bool Lt(uint a, uint b) => (int)(a - b) < 0;
    private static bool Le(uint a, uint b) => (int)(a - b) <= 0;

    // ======================= public API =======================

    public async Task<Stream> ConnectAsync(IPAddress ip, int port, TimeSpan timeout, CancellationToken cancel)
    {
        Connection c;
        lock (_lock)
        {
            if (_downReason != null) throw new IOException($"Relay connection is down: {_downReason}");
            var remote = ToUInt(ip.GetAddressBytes());
            int localPort;
            do
            {
                localPort = _nextPort++;
                if (_nextPort > 65535) _nextPort = 49152;
            } while (_conns.ContainsKey((localPort, remote, port)));

            uint iss;
            lock (Rand) iss = (uint)Rand.Next() ^ ((uint)Rand.Next() << 1);
            c = new Connection(this, localPort, remote, ip.GetAddressBytes(), port, iss, _mss);
            _conns[(localPort, remote, port)] = c;
            SendSyn(c);
        }

        using var timeoutCts = new CancellationTokenSource(timeout);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(timeoutCts.Token, cancel);
        using (linked.Token.Register(() =>
               {
                   lock (_lock)
                       if (c.State == State.SynSent)
                           Abort(c, timeoutCts.IsCancellationRequested
                           ? $"TCP connect to {ip}:{port} through the relay timed out"
                           : "Connect cancelled", false);
               }))
        {
            await c.Connected.Task.ConfigureAwait(false);
        }

        return new TcpStream(this, c);
    }

    /// <summary>Delivers an IP packet received from the tunnel.</summary>
    public void Deliver(byte[] pkt)
    {
        if (pkt.Length < 40 || pkt[0] >> 4 != 4 || pkt[9] != 6) return;
        var ihl = (pkt[0] & 0x0f) * 4;
        var total = (pkt[2] << 8) | pkt[3];
        if (total > pkt.Length || total < ihl + 20) return;
        // Fragments are not reassembled (the MSS keeps the server's packets whole).
        if ((pkt[6] & 0x3f) != 0 || pkt[7] != 0) return;
        if (pkt[16] != _localIp[0] || pkt[17] != _localIp[1] || pkt[18] != _localIp[2] || pkt[19] != _localIp[3]) return;
        var t = ihl;
        var tcpLen = total - ihl;
        if (Checksum(pkt, t, tcpLen, PseudoSum(pkt, 12, 16, tcpLen)) != 0) return;

        var seg = new Segment
        {
            SrcPort = (pkt[t] << 8) | pkt[t + 1],
            DstPort = (pkt[t + 2] << 8) | pkt[t + 3],
            Seq = OpenVpnProtocol.ReadUInt32(pkt, t + 4),
            Ack = OpenVpnProtocol.ReadUInt32(pkt, t + 8),
            Flags = pkt[t + 13],
            Window = (pkt[t + 14] << 8) | pkt[t + 15]
        };
        var dataOff = (pkt[t + 12] >> 4) * 4;
        if (dataOff < 20 || dataOff > tcpLen) return;
        if ((seg.Flags & Syn) != 0) ParseSynOptions(pkt, t + 20, t + dataOff, seg);
        seg.Data = pkt;
        seg.DataOffset = t + dataOff;
        seg.DataLength = tcpLen - dataOff;
        var remote = ToUInt(pkt, 12);

        lock (_lock)
        {
            if (!_conns.TryGetValue((seg.DstPort, remote, seg.SrcPort), out var c))
            {
                if ((seg.Flags & Rst) == 0) SendRstFor(pkt, seg, remote);
                return;
            }

            Input(c, seg);
        }
    }

    /// <summary>The tunnel went down: every connection fails.</summary>
    public void Shutdown(string reason)
    {
        lock (_lock)
        {
            _downReason ??= reason ?? "closed";
            foreach (var c in _conns.Values.ToList()) Abort(c, $"Relay connection lost: {_downReason}", false);
        }
    }

    public void Dispose()
    {
        _timer.Dispose();
        Shutdown("closed");
    }

    // ======================= connection state =======================

    private enum State
    {
        SynSent,
        Established,
        Closed
    }

    private sealed class Segment
    {
        public int SrcPort, DstPort, Window, DataOffset, DataLength;
        public uint Seq, Ack;
        public byte Flags;
        public byte[] Data;
        public int Mss = 536, Wscale = -1;
        public bool SackOk;
    }

    private sealed class Connection
    {
        public readonly UserTcpStack Stack;
        public readonly int LocalPort, RemotePort;
        public readonly uint RemoteIp;
        public readonly byte[] RemoteIpBytes;
        public readonly TaskCompletionSource<bool> Connected = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public State State = State.SynSent;
        public string Error;

        // send side
        public readonly uint Iss;
        public uint SndUna, SndNxt, SndMax, SndWl1, SndWl2;
        public long SndWnd;
        public int SndWscale;
        public int Mss;
        public readonly ByteQueue SendBuf = new();
        public bool FinQueued, FinSent, FinAcked;
        public uint FinSeq;
        public long Cwnd, Ssthresh = long.MaxValue / 4;
        public int DupAcks;
        public double Srtt = -1, RttVar;
        public int Rto = 1000;
        public int Backoff;
        public long RtoDeadline;
        public bool RttTiming;
        public uint RttSeq;
        public long RttStart;

        // receive side
        public uint Irs, RcvNxt, RcvAdvRight;
        public int RcvWscaleUsed;
        public bool SackOk;
        public readonly ByteQueue RecvBuf = new();
        public readonly List<(uint Seq, byte[] Data, bool Fin)> OutOfOrder = [];
        public uint LastOooSeq;
        public bool FinReceived;
        public int UnackedSegs;
        public long DelayedAckDeadline;

        public bool AppClosed;
        public long LingerDeadline;

        public TaskCompletionSource<bool> ReadSignal, WriteSignal;

        public Connection(UserTcpStack stack, int localPort, uint remoteIp, byte[] remoteBytes, int remotePort,
            uint iss, int mss)
        {
            Stack = stack;
            LocalPort = localPort;
            RemoteIp = remoteIp;
            RemoteIpBytes = remoteBytes;
            RemotePort = remotePort;
            Iss = iss;
            SndUna = iss;
            SndNxt = iss + 1;
            SndMax = iss + 1;
            Mss = mss;
            Cwnd = 10L * mss;
        }

        public void WakeReader()
        {
            var s = ReadSignal;
            ReadSignal = null;
            s?.TrySetResult(true);
        }

        public void WakeWriter()
        {
            var s = WriteSignal;
            WriteSignal = null;
            s?.TrySetResult(true);
        }
    }

    // ======================= input =======================

    private static void ParseSynOptions(byte[] p, int o, int end, Segment seg)
    {
        while (o < end)
        {
            var kind = p[o];
            if (kind == 0) break;
            if (kind == 1)
            {
                o++;
                continue;
            }

            if (o + 1 >= end) break;
            var len = p[o + 1];
            if (len < 2 || o + len > end) break;
            if (kind == 2 && len == 4) seg.Mss = (p[o + 2] << 8) | p[o + 3];
            else if (kind == 3 && len == 3) seg.Wscale = Math.Min((int)p[o + 2], 14);
            else if (kind == 4 && len == 2) seg.SackOk = true;
            o += len;
        }
    }

    private void Input(Connection c, Segment seg)
    {
        if (c.State == State.Closed) return;

        if (c.State == State.SynSent)
        {
            if ((seg.Flags & AckFlag) != 0 && seg.Ack != c.Iss + 1) return;
            if ((seg.Flags & Rst) != 0)
            {
                if ((seg.Flags & AckFlag) != 0) Abort(c, "Connection refused through the relay", false);
                return;
            }

            if ((seg.Flags & (Syn | AckFlag)) != (Syn | AckFlag)) return;
            c.Irs = seg.Seq;
            c.RcvNxt = seg.Seq + 1;
            c.SndUna = seg.Ack;
            c.Mss = Math.Max(64, Math.Min(_mss, seg.Mss));
            c.Cwnd = 10L * c.Mss;
            if (seg.Wscale >= 0)
            {
                c.SndWscale = seg.Wscale;
                c.RcvWscaleUsed = RcvWscale;
            }

            c.SackOk = seg.SackOk;
            c.SndWnd = seg.Window;
            c.SndWl1 = seg.Seq;
            c.SndWl2 = seg.Ack;
            c.State = State.Established;
            c.Backoff = 0;
            c.RtoDeadline = 0;
            SendAck(c);
            c.Connected.TrySetResult(true);
            TrySend(c);
            return;
        }

        // ---- synchronized states ----
        if ((seg.Flags & Rst) != 0)
        {
            var window = (uint)Math.Max(1, (long)c.RcvAdvRight - c.RcvNxt);
            if (Le(c.RcvNxt, seg.Seq) && Lt(seg.Seq, c.RcvNxt + window) || seg.Seq == c.RcvNxt)
                Abort(c, "Connection reset by the server", false);
            return;
        }

        if ((seg.Flags & Syn) != 0)
        {
            // Our ACK of the SYN-ACK got lost: acknowledge again.
            SendAck(c);
            return;
        }

        if ((seg.Flags & AckFlag) == 0) return;
        ProcessAck(c, seg);
        if (c.State == State.Closed) return;
        ProcessData(c, seg);
        TrySend(c);
        MaybeFinish(c);
    }

    private void ProcessAck(Connection c, Segment seg)
    {
        var ack = seg.Ack;
        if (Lt(c.SndMax, ack))
        {
            // Acknowledges something never sent.
            SendAck(c);
            return;
        }

        // After a timeout rewound SndNxt, an ACK can cover data that was sent before.
        if (Lt(c.SndNxt, ack)) c.SndNxt = ack;

        var window = (long)seg.Window << c.SndWscale;
        var windowChanged = window != c.SndWnd;
        if (Lt(c.SndWl1, seg.Seq) || (c.SndWl1 == seg.Seq && Le(c.SndWl2, ack)))
        {
            c.SndWnd = window;
            c.SndWl1 = seg.Seq;
            c.SndWl2 = ack;
        }

        if (Lt(c.SndUna, ack))
        {
            var acked = ack - c.SndUna;
            var dataAcked = (int)Math.Min(acked, (uint)c.SendBuf.Count);
            c.SendBuf.Discard(dataAcked);
            if (c.FinSent && Lt(c.FinSeq, ack)) c.FinAcked = true;
            c.SndUna = ack;
            if (c.RttTiming && Le(c.RttSeq, ack))
            {
                UpdateRtt(c, Now - c.RttStart);
                c.RttTiming = false;
            }

            c.Backoff = 0;
            c.DupAcks = 0;
            if (c.Cwnd < c.Ssthresh) c.Cwnd += Math.Min(acked, (uint)c.Mss);
            else c.Cwnd += Math.Max(1, (long)c.Mss * c.Mss / c.Cwnd);
            c.RtoDeadline = c.SndUna == c.SndNxt ? 0 : Now + c.Rto;
            if (dataAcked > 0) c.WakeWriter();
        }
        else if (ack == c.SndUna && seg.DataLength == 0 && (seg.Flags & Fin) == 0 && !windowChanged &&
                 c.SndNxt != c.SndUna)
        {
            if (++c.DupAcks == 3)
            {
                var flight = (long)(c.SndNxt - c.SndUna);
                c.Ssthresh = Math.Max(flight / 2, 2L * c.Mss);
                c.Cwnd = c.Ssthresh;
                c.RttTiming = false;
                RetransmitFirst(c);
            }
        }
    }

    private void UpdateRtt(Connection c, long sample)
    {
        if (c.Srtt < 0)
        {
            c.Srtt = sample;
            c.RttVar = sample / 2.0;
        }
        else
        {
            c.RttVar = 0.75 * c.RttVar + 0.25 * Math.Abs(c.Srtt - sample);
            c.Srtt = 0.875 * c.Srtt + 0.125 * sample;
        }

        c.Rto = (int)Math.Max(MinRtoMs, Math.Min(MaxRtoMs, c.Srtt + Math.Max(TickMs * 2, 4 * c.RttVar)));
    }

    private void ProcessData(Connection c, Segment seg)
    {
        var len = seg.DataLength;
        var fin = (seg.Flags & Fin) != 0;
        if (len == 0 && !fin) return;

        if (c.AppClosed && len > 0 && !c.FinReceived)
        {
            // Nobody will read this any more.
            SendRst(c);
            Abort(c, "closed", false);
            return;
        }

        var seq = seg.Seq;
        if (Le(seq, c.RcvNxt))
        {
            var skip = (int)(c.RcvNxt - seq);
            var hadHoles = c.OutOfOrder.Count > 0;
            if (skip < len)
            {
                c.RecvBuf.Write(seg.Data, seg.DataOffset + skip, len - skip);
                c.RcvNxt += (uint)(len - skip);
                c.UnackedSegs++;
            }

            if (fin && !c.FinReceived && seq + (uint)len == c.RcvNxt)
            {
                c.FinReceived = true;
                c.RcvNxt++;
            }

            DrainOutOfOrder(c);
            if (skip >= len && !fin)
            {
                // Pure duplicate: our ACK was lost or the server retransmitted early.
                SendAck(c);
                return;
            }

            c.WakeReader();
            if (hadHoles || c.FinReceived || c.UnackedSegs >= 2 || skip >= len) SendAck(c);
            else if (c.DelayedAckDeadline == 0) c.DelayedAckDeadline = Now + DelayedAckMs;
            return;
        }

        // Ahead of what we expect: keep it (inside a generous window) and say what we have.
        if (Lt(seq, c.RcvNxt + (uint)(ReceiveBufferSize * 2)) && !c.OutOfOrder.Any(o => o.Seq == seq && o.Data.Length >= len))
        {
            var data = OpenVpnProtocol.Slice(seg.Data, seg.DataOffset, len);
            c.OutOfOrder.RemoveAll(o => o.Seq == seq);
            c.OutOfOrder.Add((seq, data, fin));
            c.LastOooSeq = seq;
        }

        SendAck(c);
    }

    private static void DrainOutOfOrder(Connection c)
    {
        var progress = true;
        while (progress && c.OutOfOrder.Count > 0)
        {
            progress = false;
            for (var i = 0; i < c.OutOfOrder.Count; i++)
            {
                var (seq, data, fin) = c.OutOfOrder[i];
                var end = seq + (uint)data.Length;
                if (Lt(c.RcvNxt, seq)) continue;
                if (Lt(c.RcvNxt, end))
                {
                    var skip = (int)(c.RcvNxt - seq);
                    c.RecvBuf.Write(data, skip, data.Length - skip);
                    c.RcvNxt = end;
                }

                if (fin && !c.FinReceived && end == c.RcvNxt)
                {
                    c.FinReceived = true;
                    c.RcvNxt++;
                }

                c.OutOfOrder.RemoveAt(i);
                progress = true;
                break;
            }
        }
    }

    private void MaybeFinish(Connection c)
    {
        if (c.AppClosed && c.FinReceived && c.FinAcked) Remove(c);
    }

    // ======================= output =======================

    private void TrySend(Connection c)
    {
        if (c.State != State.Established) return;
        while (true)
        {
            var flight = (long)(c.SndNxt - c.SndUna);
            var dataSent = (int)Math.Min(flight, c.SendBuf.Count);
            var unsent = c.FinSent ? 0 : c.SendBuf.Count - dataSent;
            if (unsent > 0)
            {
                var wnd = Math.Min(c.Cwnd, c.SndWnd);
                var avail = wnd - flight;
                if (avail <= 0)
                {
                    // Zero window: the retransmission timer doubles as the persist timer.
                    if (c.RtoDeadline == 0) c.RtoDeadline = Now + c.Rto;
                    return;
                }

                var n = (int)Math.Min(Math.Min(c.Mss, unsent), avail);
                if (n < c.Mss && n < unsent && flight > 0) return;
                var data = new byte[n];
                c.SendBuf.Peek(dataSent, data, 0, n);
                SendSegment(c, c.SndNxt, AckFlag | Psh, data, 0, n);
                if (!c.RttTiming)
                {
                    c.RttTiming = true;
                    c.RttSeq = c.SndNxt + (uint)n;
                    c.RttStart = Now;
                }

                c.SndNxt += (uint)n;
                if (Lt(c.SndMax, c.SndNxt)) c.SndMax = c.SndNxt;
                if (c.RtoDeadline == 0) c.RtoDeadline = Now + c.Rto;
                continue;
            }

            if (c.FinQueued && !c.FinSent)
            {
                c.FinSeq = c.SndNxt;
                SendSegment(c, c.SndNxt, AckFlag | Fin, null, 0, 0);
                c.SndNxt++;
                if (Lt(c.SndMax, c.SndNxt)) c.SndMax = c.SndNxt;
                c.FinSent = true;
                if (c.RtoDeadline == 0) c.RtoDeadline = Now + c.Rto;
            }

            return;
        }
    }

    /// <summary>Sends the oldest unacknowledged segment again (also the zero-window probe).</summary>
    private void RetransmitFirst(Connection c)
    {
        var n = Math.Min(c.Mss, c.SendBuf.Count);
        if (n > 0)
        {
            var data = new byte[n];
            c.SendBuf.Peek(0, data, 0, n);
            SendSegment(c, c.SndUna, AckFlag | Psh, data, 0, n);
            if (Lt(c.SndNxt, c.SndUna + (uint)n)) c.SndNxt = c.SndUna + (uint)n;
            if (Lt(c.SndMax, c.SndNxt)) c.SndMax = c.SndNxt;
        }
        else if (c.FinSent && !c.FinAcked)
        {
            SendSegment(c, c.FinSeq, AckFlag | Fin, null, 0, 0);
        }

        c.RtoDeadline = Now + c.Rto;
    }

    private void OnRetransmitTimeout(Connection c)
    {
        if (++c.Backoff > MaxRetries)
        {
            SendRst(c);
            Abort(c, "The server stopped answering through the relay", false);
            return;
        }

        c.Rto = Math.Min(MaxRtoMs, c.Rto * 2);
        if (c.State == State.SynSent)
        {
            SendSyn(c);
            return;
        }

        var flight = (long)(c.SndNxt - c.SndUna);
        c.Ssthresh = Math.Max(flight / 2, 2L * c.Mss);
        c.Cwnd = c.Mss;
        c.RttTiming = false;
        c.DupAcks = 0;
        // Go back: everything after the first segment is sent again as ACKs come back.
        c.SndNxt = c.SndUna;
        if (c.FinSent && !c.FinAcked)
        {
            if (c.SendBuf.Count > 0) c.FinSent = false;
            else c.SndNxt = c.FinSeq + 1;
        }

        RetransmitFirst(c);
    }

    private void SendSyn(Connection c)
    {
        SendSegment(c, c.Iss, Syn, null, 0, 0, true);
        c.RtoDeadline = Now + c.Rto;
    }

    private void SendAck(Connection c)
    {
        if (c.State == State.Closed) return;
        SendSegment(c, c.SndNxt, AckFlag, null, 0, 0);
    }

    private void SendRst(Connection c)
    {
        SendSegment(c, c.SndNxt, Rst | AckFlag, null, 0, 0);
    }

    private void SendRstFor(byte[] pkt, Segment seg, uint remote)
    {
        var fake = new Connection(this, seg.DstPort, remote, OpenVpnProtocol.Slice(pkt, 12, 4), seg.SrcPort, 0, _mss)
        {
            State = State.Established,
            RcvNxt = seg.Seq + (uint)seg.DataLength + ((seg.Flags & (Syn | Fin)) != 0 ? 1u : 0u)
        };
        var flags = (seg.Flags & AckFlag) != 0 ? Rst : (byte)(Rst | AckFlag);
        SendSegment(fake, (seg.Flags & AckFlag) != 0 ? seg.Ack : 0, flags, null, 0, 0);
    }

    private int AdvertisedWindow(Connection c, bool syn)
    {
        var free = (long)ReceiveBufferSize - c.RecvBuf.Count;
        if (syn) return (int)Math.Min(65535, free);
        // Never move the right edge of the window back.
        var keep = (long)(uint)(c.RcvAdvRight - c.RcvNxt);
        if (keep > ReceiveBufferSize * 2L) keep = 0;
        var wnd = Math.Max(0, Math.Max(free, keep));
        var scaled = (wnd + (1 << c.RcvWscaleUsed) - 1) >> c.RcvWscaleUsed;
        scaled = Math.Min(65535, scaled);
        c.RcvAdvRight = c.RcvNxt + (uint)(scaled << c.RcvWscaleUsed);
        return (int)scaled;
    }

    private void SendSegment(Connection c, uint seq, byte flags, byte[] data, int off, int len, bool synOptions = false)
    {
        byte[] options = null;
        if (synOptions)
        {
            options =
            [
                2, 4, (byte)(_mss >> 8), (byte)_mss, // MSS
                1, 3, 3, RcvWscale, // NOP, window scale
                1, 1, 4, 2 // NOP NOP SACK permitted
            ];
        }
        else if ((flags & AckFlag) != 0 && c.SackOk && c.OutOfOrder.Count > 0)
        {
            options = SackOption(c);
        }

        var optLen = options?.Length ?? 0;
        var tcpLen = 20 + optLen + len;
        var total = 20 + tcpLen;
        var p = new byte[total];
        p[0] = 0x45;
        p[2] = (byte)(total >> 8);
        p[3] = (byte)total;
        var id = _ipId++;
        p[4] = (byte)(id >> 8);
        p[5] = (byte)id;
        p[6] = 0x40; // don't fragment
        p[8] = 64;
        p[9] = 6;
        Buffer.BlockCopy(_localIp, 0, p, 12, 4);
        Buffer.BlockCopy(c.RemoteIpBytes, 0, p, 16, 4);
        var ipSum = Checksum(p, 0, 20, 0);
        p[10] = (byte)(ipSum >> 8);
        p[11] = (byte)ipSum;

        const int t = 20;
        p[t] = (byte)(c.LocalPort >> 8);
        p[t + 1] = (byte)c.LocalPort;
        p[t + 2] = (byte)(c.RemotePort >> 8);
        p[t + 3] = (byte)c.RemotePort;
        OpenVpnProtocol.WriteUInt32(p, t + 4, seq);
        if ((flags & AckFlag) != 0) OpenVpnProtocol.WriteUInt32(p, t + 8, c.RcvNxt);
        p[t + 12] = (byte)(((20 + optLen) / 4) << 4);
        p[t + 13] = flags;
        var win = AdvertisedWindow(c, synOptions);
        p[t + 14] = (byte)(win >> 8);
        p[t + 15] = (byte)win;
        if (options != null) Buffer.BlockCopy(options, 0, p, t + 20, optLen);
        if (len > 0) Buffer.BlockCopy(data, off, p, t + 20 + optLen, len);
        var sum = Checksum(p, t, tcpLen, PseudoSum(p, 12, 16, tcpLen));
        p[t + 16] = (byte)(sum >> 8);
        p[t + 17] = (byte)sum;

        if ((flags & AckFlag) != 0)
        {
            c.UnackedSegs = 0;
            c.DelayedAckDeadline = 0;
        }

        try
        {
            _output(p);
        }
        catch
        {
            // The tunnel reports its own failures.
        }
    }

    /// <summary>SACK blocks for what we hold beyond a hole, the block with the latest arrival first (RFC 2018).</summary>
    private static byte[] SackOption(Connection c)
    {
        var ranges = new List<(uint Start, uint End)>();
        foreach (var (seq, data, _) in c.OutOfOrder.OrderBy(o => o.Seq - c.RcvNxt))
        {
            var end = seq + (uint)data.Length;
            if (ranges.Count > 0 && Le(seq, ranges[ranges.Count - 1].End))
            {
                var last = ranges[ranges.Count - 1];
                if (Lt(last.End, end)) ranges[ranges.Count - 1] = (last.Start, end);
            }
            else
            {
                ranges.Add((seq, end));
            }
        }

        var first = ranges.FindIndex(r => Le(r.Start, c.LastOooSeq) && Lt(c.LastOooSeq, r.End));
        if (first > 0)
        {
            var r = ranges[first];
            ranges.RemoveAt(first);
            ranges.Insert(0, r);
        }

        var count = Math.Min(4, ranges.Count);
        var opt = new byte[2 + 2 + count * 8];
        opt[0] = 1;
        opt[1] = 1;
        opt[2] = 5;
        opt[3] = (byte)(2 + count * 8);
        for (var i = 0; i < count; i++)
        {
            OpenVpnProtocol.WriteUInt32(opt, 4 + i * 8, ranges[i].Start);
            OpenVpnProtocol.WriteUInt32(opt, 8 + i * 8, ranges[i].End);
        }

        return opt;
    }

    // ======================= timers, teardown =======================

    private void Tick()
    {
        lock (_lock)
        {
            var now = Now;
            foreach (var c in _conns.Values.ToList())
            {
                if (c.State == State.Closed) continue;
                if (c.LingerDeadline != 0 && now >= c.LingerDeadline)
                {
                    if (!(c.FinReceived && c.FinAcked)) SendRst(c);
                    Remove(c);
                    continue;
                }

                if (c.DelayedAckDeadline != 0 && now >= c.DelayedAckDeadline) SendAck(c);
                if (c.RtoDeadline != 0 && now >= c.RtoDeadline) OnRetransmitTimeout(c);
            }
        }
    }

    private void Abort(Connection c, string reason, bool _)
    {
        if (c.State == State.Closed) return;
        c.Error ??= reason;
        c.State = State.Closed;
        _conns.Remove((c.LocalPort, c.RemoteIp, c.RemotePort));
        c.Connected.TrySetException(new IOException(reason));
        c.WakeReader();
        c.WakeWriter();
    }

    private void Remove(Connection c)
    {
        c.State = State.Closed;
        c.Error ??= "closed";
        _conns.Remove((c.LocalPort, c.RemoteIp, c.RemotePort));
        c.WakeReader();
        c.WakeWriter();
    }

    // ======================= stream operations =======================

    private async Task<int> ReadAsync(Connection c, byte[] buffer, int offset, int count, CancellationToken cancel)
    {
        while (true)
        {
            Task wait;
            lock (_lock)
            {
                if (c.RecvBuf.Count > 0)
                {
                    var n = c.RecvBuf.Read(buffer, offset, count);
                    // Window update once the reader has freed a good part of the buffer beyond what was offered.
                    var offered = (long)(uint)(c.RcvAdvRight - c.RcvNxt);
                    var free = (long)ReceiveBufferSize - c.RecvBuf.Count;
                    if (c.State == State.Established && free - offered >= Math.Max(ReceiveBufferSize / 4, 2L * c.Mss))
                        SendAck(c);
                    return n;
                }

                if (c.FinReceived) return 0;
                if (c.State == State.Closed) throw new IOException(c.Error ?? "Connection closed");
                c.ReadSignal ??= new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                wait = c.ReadSignal.Task;
            }

            if (cancel.CanBeCanceled)
            {
                var cancelled = new TaskCompletionSource<bool>();
                using (cancel.Register(() => cancelled.TrySetResult(true)))
                {
                    if (await Task.WhenAny(wait, cancelled.Task).ConfigureAwait(false) != wait)
                        throw new OperationCanceledException(cancel);
                }
            }
            else
            {
                await wait.ConfigureAwait(false);
            }
        }
    }

    private async Task WriteAsync(Connection c, byte[] buffer, int offset, int count, CancellationToken cancel)
    {
        while (count > 0)
        {
            Task wait = null;
            lock (_lock)
            {
                if (c.State == State.Closed || c.FinQueued) throw new IOException(c.Error ?? "Connection closed");
                var space = SendBufferLimit - c.SendBuf.Count;
                if (space > 0)
                {
                    var n = Math.Min(space, count);
                    c.SendBuf.Write(buffer, offset, n);
                    offset += n;
                    count -= n;
                    TrySend(c);
                }
                else
                {
                    c.WriteSignal ??= new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    wait = c.WriteSignal.Task;
                }
            }

            if (wait != null)
            {
                cancel.ThrowIfCancellationRequested();
                await wait.ConfigureAwait(false);
            }
        }
    }

    private void CloseFromApp(Connection c)
    {
        lock (_lock)
        {
            if (c.State == State.Closed || c.AppClosed) return;
            c.AppClosed = true;
            if (c.State == State.SynSent || !c.FinReceived)
            {
                // Abortive close: the server may still be sending (keep-alive connection, unread data).
                SendRst(c);
                Abort(c, "closed", false);
                return;
            }

            c.FinQueued = true;
            c.LingerDeadline = Now + 5000;
            TrySend(c);
            MaybeFinish(c);
        }
    }

    // ======================= checksums =======================

    private static uint ToUInt(byte[] b, int o = 0) => OpenVpnProtocol.ReadUInt32(b, o);

    private static uint PseudoSum(byte[] p, int src, int dst, int tcpLen)
    {
        uint sum = 0;
        for (var i = 0; i < 4; i += 2)
        {
            sum += (uint)((p[src + i] << 8) | p[src + i + 1]);
            sum += (uint)((p[dst + i] << 8) | p[dst + i + 1]);
        }

        return sum + 6 + (uint)tcpLen;
    }

    private static ushort Checksum(byte[] p, int start, int length, uint initial)
    {
        var sum = initial;
        var end = start + length;
        var i = start;
        for (; i + 1 < end; i += 2) sum += (uint)((p[i] << 8) | p[i + 1]);
        if (i < end) sum += (uint)(p[i] << 8);
        while (sum >> 16 != 0) sum = (sum & 0xffff) + (sum >> 16);
        return (ushort)~sum;
    }

    // ======================= stream =======================

    private sealed class TcpStream : Stream
    {
        private readonly Connection _c;
        private readonly UserTcpStack _stack;
        private int _disposed;

        public TcpStream(UserTcpStack stack, Connection c)
        {
            _stack = stack;
            _c = c;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            return _stack.ReadAsync(_c, buffer, offset, count, cancellationToken);
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            return _stack.WriteAsync(_c, buffer, offset, count, cancellationToken);
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            return ReadAsync(buffer, offset, count, CancellationToken.None).GetAwaiter().GetResult();
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            WriteAsync(buffer, offset, count, CancellationToken.None).GetAwaiter().GetResult();
        }

        public override IAsyncResult BeginRead(byte[] buffer, int offset, int count, AsyncCallback callback, object state)
        {
            return Apm.Begin(ReadAsync(buffer, offset, count, CancellationToken.None), callback, state);
        }

        public override int EndRead(IAsyncResult asyncResult) => Apm.End<int>(asyncResult);

        public override IAsyncResult BeginWrite(byte[] buffer, int offset, int count, AsyncCallback callback, object state)
        {
            return Apm.Begin(WriteAsync(buffer, offset, count, CancellationToken.None), callback, state);
        }

        public override void EndWrite(IAsyncResult asyncResult) => Apm.End(asyncResult);

        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0) _stack.CloseFromApp(_c);
            base.Dispose(disposing);
        }
    }
}

/// <summary>Growable ring buffer of bytes.</summary>
internal sealed class ByteQueue
{
    private byte[] _buf = new byte[4096];
    private int _head;

    public int Count { get; private set; }

    public void Write(byte[] src, int offset, int count)
    {
        if (count <= 0) return;
        Ensure(Count + count);
        var tail = (_head + Count) % _buf.Length;
        var first = Math.Min(count, _buf.Length - tail);
        Buffer.BlockCopy(src, offset, _buf, tail, first);
        if (first < count) Buffer.BlockCopy(src, offset + first, _buf, 0, count - first);
        Count += count;
    }

    public void Peek(int start, byte[] dst, int offset, int count)
    {
        var pos = (_head + start) % _buf.Length;
        var first = Math.Min(count, _buf.Length - pos);
        Buffer.BlockCopy(_buf, pos, dst, offset, first);
        if (first < count) Buffer.BlockCopy(_buf, 0, dst, offset + first, count - first);
    }

    public int Read(byte[] dst, int offset, int count)
    {
        count = Math.Min(count, Count);
        if (count <= 0) return 0;
        Peek(0, dst, offset, count);
        Discard(count);
        return count;
    }

    public void Discard(int count)
    {
        count = Math.Min(count, Count);
        _head = (_head + count) % _buf.Length;
        Count -= count;
        if (Count == 0) _head = 0;
    }

    private void Ensure(int capacity)
    {
        if (capacity <= _buf.Length) return;
        var size = _buf.Length;
        while (size < capacity) size *= 2;
        var next = new byte[size];
        Peek(0, next, 0, Count);
        _buf = next;
        _head = 0;
    }
}
