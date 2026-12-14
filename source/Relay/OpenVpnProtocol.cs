using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace DLsiteMetadata.Relay;

/// <summary>
///     OpenVPN 2 wire format, as SoftEther's <c>Proto_OpenVPN.c</c> (what every VPN Gate relay runs) speaks it:
///     control packets, the TLS 1.0 PRF used by key-method 2, and the CBC + HMAC data channel.
/// </summary>
internal static class OpenVpnProtocol
{
    public const byte OpControlV1 = 4;
    public const byte OpAckV1 = 5;
    public const byte OpDataV1 = 6;
    public const byte OpHardResetClientV2 = 7;
    public const byte OpHardResetServerV2 = 8;
    public const byte OpDataV2 = 9;

    public const int MaxAcks = 4;

    /// <summary>OpenVPN's keepalive ping, sent inside the data channel.</summary>
    public static readonly byte[] Ping =
        [0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48];

    private static readonly RandomNumberGenerator Rng = RandomNumberGenerator.Create();

    public static byte[] RandomBytes(int count)
    {
        var bytes = new byte[count];
        lock (Rng) Rng.GetBytes(bytes);
        return bytes;
    }

    public static byte[] BuildControl(byte opcode, byte[] sessionId, IList<uint> acks, byte[] remoteSessionId,
        uint packetId, byte[] payload, int payloadOffset = 0, int payloadCount = 0)
    {
        var ms = new MemoryStream(32 + payloadCount);
        ms.WriteByte((byte)((opcode << 3) & 0xf8));
        ms.Write(sessionId, 0, 8);
        ms.WriteByte((byte)acks.Count);
        if (acks.Count > 0)
        {
            foreach (var ack in acks) WriteUInt32(ms, ack);
            ms.Write(remoteSessionId, 0, 8);
        }

        if (opcode != OpAckV1)
        {
            WriteUInt32(ms, packetId);
            if (payload != null && payloadCount > 0) ms.Write(payload, payloadOffset, payloadCount);
        }

        return ms.ToArray();
    }

    public sealed class ControlPacket
    {
        public byte Opcode;
        public byte[] SessionId;
        public List<uint> Acks = [];
        public byte[] RemoteSessionId;
        public uint PacketId;
        public byte[] Payload = [];
    }

    /// <returns><c>null</c> for packets too short to be control packets.</returns>
    public static ControlPacket ParseControl(byte[] buf, int length)
    {
        var p = new ControlPacket { Opcode = (byte)((buf[0] >> 3) & 0x1f) };
        var o = 1;
        if (length < o + 9) return null;
        p.SessionId = Slice(buf, o, 8);
        o += 8;
        int n = buf[o++];
        if (n > 0)
        {
            if (length < o + n * 4 + 8) return null;
            for (var i = 0; i < n; i++, o += 4) p.Acks.Add(ReadUInt32(buf, o));
            p.RemoteSessionId = Slice(buf, o, 8);
            o += 8;
        }

        if (p.Opcode == OpAckV1) return p;
        if (length < o + 4) return null;
        p.PacketId = ReadUInt32(buf, o);
        o += 4;
        p.Payload = Slice(buf, o, length - o);
        return p;
    }

    // ---------------- key-method 2 ----------------

    private static byte[] PHash(HMAC hmac, byte[] seed, int length)
    {
        var output = new byte[length];
        var a = seed;
        var size = 0;
        while (size < length)
        {
            a = hmac.ComputeHash(a);
            var chunk = hmac.ComputeHash(Concat(a, seed));
            var take = Math.Min(chunk.Length, length - size);
            Buffer.BlockCopy(chunk, 0, output, size, take);
            size += take;
        }

        return output;
    }

    /// <summary>TLS 1.0 PRF (P_MD5 xor P_SHA1), which OpenVPN's key-method 2 uses without EKM.</summary>
    public static byte[] Prf(byte[] secret, string label, byte[] seed, int length)
    {
        var half = (secret.Length + 1) / 2;
        var s1 = Slice(secret, 0, half);
        var s2 = Slice(secret, secret.Length - half, half);
        var full = Concat(Encoding.ASCII.GetBytes(label), seed);
        byte[] md5, sha;
        using (var h = new HMACMD5(s1)) md5 = PHash(h, full, length);
        using (var h = new HMACSHA1(s2)) sha = PHash(h, full, length);
        var output = new byte[length];
        for (var i = 0; i < length; i++) output[i] = (byte)(md5[i] ^ sha[i]);
        return output;
    }

    /// <summary>256-byte key block: [0..127] client to server (cipher key at 0, HMAC key at 64), [128..255] server to client.</summary>
    public static byte[] DeriveKeys(byte[] preMaster, byte[] clientRandom1, byte[] serverRandom1, byte[] clientRandom2,
        byte[] serverRandom2, byte[] clientSessionId, byte[] serverSessionId)
    {
        var master = Prf(preMaster, "OpenVPN master secret", Concat(clientRandom1, serverRandom1), 48);
        return Prf(master, "OpenVPN key expansion",
            Concat(clientRandom2, serverRandom2, clientSessionId, serverSessionId), 256);
    }

    private static void WriteString(Stream s, string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            s.WriteByte(0);
            s.WriteByte(0);
            return;
        }

        var bytes = Encoding.UTF8.GetBytes(value);
        var len = bytes.Length + 1;
        s.WriteByte((byte)(len >> 8));
        s.WriteByte((byte)len);
        s.Write(bytes, 0, bytes.Length);
        s.WriteByte(0);
    }

    public static byte[] BuildKeyMethod2(byte[] preMaster, byte[] random1, byte[] random2, string options,
        string username, string password, string peerInfo)
    {
        var ms = new MemoryStream();
        ms.Write(new byte[4], 0, 4);
        ms.WriteByte(2);
        if (preMaster != null) ms.Write(preMaster, 0, preMaster.Length);
        ms.Write(random1, 0, 32);
        ms.Write(random2, 0, 32);
        WriteString(ms, options);
        WriteString(ms, username);
        WriteString(ms, password);
        WriteString(ms, peerInfo);
        return ms.ToArray();
    }

    public sealed class KeyMethod2
    {
        public byte[] PreMaster;
        public byte[] Random1;
        public byte[] Random2;
        public string Options;
        public string Username;
        public string Password;
        public int Length;
    }

    /// <summary>Parses the server's (or, with <paramref name="withPreMaster" />, a client's) key-method-2 message.</summary>
    /// <returns><c>null</c> while incomplete.</returns>
    public static KeyMethod2 ParseKeyMethod2(byte[] buf, int length, bool withPreMaster)
    {
        if (length < 5) return null;
        if (buf[4] != 2) throw new InvalidDataException("Relay uses an unsupported key method");
        var o = 5;
        var need = (withPreMaster ? 48 : 0) + 64;
        if (length < o + need) return null;
        var km = new KeyMethod2();
        if (withPreMaster)
        {
            km.PreMaster = Slice(buf, o, 48);
            o += 48;
        }

        km.Random1 = Slice(buf, o, 32);
        km.Random2 = Slice(buf, o + 32, 32);
        o += 64;
        var fields = new string[3];
        for (var i = 0; i < 3; i++)
            if (!TryReadString(buf, length, ref o, out fields[i]))
                return null;
        km.Options = fields[0];
        km.Username = fields[1];
        km.Password = fields[2];
        // Optional peer info.
        var p = o;
        if (TryReadString(buf, length, ref p, out _)) o = p;
        km.Length = o;
        return km;
    }

    private static bool TryReadString(byte[] buf, int length, ref int o, out string value)
    {
        value = null;
        if (length < o + 2) return false;
        var len = (buf[o] << 8) | buf[o + 1];
        if (len == 0)
        {
            value = string.Empty;
            o += 2;
            return true;
        }

        if (length < o + 2 + len) return false;
        value = Encoding.UTF8.GetString(buf, o + 2, len - 1);
        o += 2 + len;
        return true;
    }

    // ---------------- helpers ----------------

    public static uint ReadUInt32(byte[] b, int o)
    {
        return (uint)((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]);
    }

    public static void WriteUInt32(byte[] b, int o, uint v)
    {
        b[o] = (byte)(v >> 24);
        b[o + 1] = (byte)(v >> 16);
        b[o + 2] = (byte)(v >> 8);
        b[o + 3] = (byte)v;
    }

    private static void WriteUInt32(Stream s, uint v)
    {
        s.WriteByte((byte)(v >> 24));
        s.WriteByte((byte)(v >> 16));
        s.WriteByte((byte)(v >> 8));
        s.WriteByte((byte)v);
    }

    public static byte[] Slice(byte[] b, int offset, int count)
    {
        var r = new byte[Math.Max(0, count)];
        if (count > 0) Buffer.BlockCopy(b, offset, r, 0, count);
        return r;
    }

    public static byte[] Concat(params byte[][] parts)
    {
        var total = 0;
        foreach (var p in parts) total += p.Length;
        var r = new byte[total];
        var o = 0;
        foreach (var p in parts)
        {
            Buffer.BlockCopy(p, 0, r, o, p.Length);
            o += p.Length;
        }

        return r;
    }

    public static bool BytesEqual(byte[] a, int aOffset, byte[] b, int bOffset, int count)
    {
        var diff = 0;
        for (var i = 0; i < count; i++) diff |= a[aOffset + i] ^ b[bOffset + i];
        return diff == 0;
    }
}

/// <summary>CBC + HMAC data channel (P_DATA_V1): <c>[opcode][HMAC][IV][E(packet id | payload)]</c>.</summary>
internal sealed class OpenVpnDataChannel : IDisposable
{
    private readonly Aes _aes;
    private readonly byte[] _encKey, _decKey;
    private readonly HMAC _encHmac, _decHmac;
    private readonly int _macLen;
    private readonly object _encLock = new(), _decLock = new();
    private uint _packetId;

    public OpenVpnDataChannel(byte[] keyBlock, string cipherName, string authName, bool isClient)
    {
        var keyLen = CipherKeyLength(cipherName);
        if (keyLen == 0) throw new NotSupportedException($"Unsupported data cipher {cipherName}");
        var send = isClient ? 0 : 128;
        var recv = isClient ? 128 : 0;
        _encKey = OpenVpnProtocol.Slice(keyBlock, send, keyLen);
        _decKey = OpenVpnProtocol.Slice(keyBlock, recv, keyLen);
        _macLen = DigestLength(authName);
        if (_macLen == 0) throw new NotSupportedException($"Unsupported HMAC {authName}");
        _encHmac = CreateHmac(authName, OpenVpnProtocol.Slice(keyBlock, send + 64, _macLen));
        _decHmac = CreateHmac(authName, OpenVpnProtocol.Slice(keyBlock, recv + 64, _macLen));
        _aes = Aes.Create();
        _aes.Mode = CipherMode.CBC;
        _aes.Padding = PaddingMode.PKCS7;
    }

    public static int CipherKeyLength(string name)
    {
        return (name ?? string.Empty).ToUpperInvariant() switch
        {
            "AES-128-CBC" => 16,
            "AES-192-CBC" => 24,
            "AES-256-CBC" => 32,
            _ => 0
        };
    }

    public static int DigestLength(string name)
    {
        return (name ?? string.Empty).ToUpperInvariant() switch
        {
            "SHA1" or "SHA" => 20,
            "SHA256" => 32,
            "SHA512" => 64,
            "MD5" => 16,
            _ => 0
        };
    }

    private static HMAC CreateHmac(string name, byte[] key)
    {
        return name.ToUpperInvariant() switch
        {
            "SHA256" => new HMACSHA256(key),
            "SHA512" => new HMACSHA512(key),
            "MD5" => new HMACMD5(key),
            _ => new HMACSHA1(key)
        };
    }

    public byte[] Encrypt(byte[] payload, int offset, int count)
    {
        lock (_encLock)
        {
            _packetId++;
            var plain = new byte[4 + count];
            OpenVpnProtocol.WriteUInt32(plain, 0, _packetId);
            Buffer.BlockCopy(payload, offset, plain, 4, count);
            var iv = OpenVpnProtocol.RandomBytes(16);
            byte[] cipher;
            using (var enc = _aes.CreateEncryptor(_encKey, iv)) cipher = enc.TransformFinalBlock(plain, 0, plain.Length);
            var packet = new byte[1 + _macLen + 16 + cipher.Length];
            packet[0] = OpenVpnProtocol.OpDataV1 << 3;
            Buffer.BlockCopy(iv, 0, packet, 1 + _macLen, 16);
            Buffer.BlockCopy(cipher, 0, packet, 1 + _macLen + 16, cipher.Length);
            var mac = _encHmac.ComputeHash(packet, 1 + _macLen, 16 + cipher.Length);
            Buffer.BlockCopy(mac, 0, packet, 1, _macLen);
            return packet;
        }
    }

    /// <param name="offset">Start of the HMAC (after the opcode, and after the peer id for P_DATA_V2).</param>
    /// <returns>The payload, or <c>null</c> when the packet does not authenticate.</returns>
    public byte[] Decrypt(byte[] packet, int offset, int length)
    {
        var count = length - offset;
        if (count < _macLen + 32) return null;
        lock (_decLock)
        {
            var expect = _decHmac.ComputeHash(packet, offset + _macLen, count - _macLen);
            if (!OpenVpnProtocol.BytesEqual(expect, 0, packet, offset, _macLen)) return null;
            var iv = OpenVpnProtocol.Slice(packet, offset + _macLen, 16);
            var bodyOffset = offset + _macLen + 16;
            var bodyCount = length - bodyOffset;
            if (bodyCount % 16 != 0) return null;
            byte[] plain;
            try
            {
                using var dec = _aes.CreateDecryptor(_decKey, iv);
                plain = dec.TransformFinalBlock(packet, bodyOffset, bodyCount);
            }
            catch (CryptographicException)
            {
                return null;
            }

            return plain.Length >= 4 ? OpenVpnProtocol.Slice(plain, 4, plain.Length - 4) : null;
        }
    }

    public void Dispose()
    {
        _aes.Dispose();
        _encHmac.Dispose();
        _decHmac.Dispose();
    }
}
