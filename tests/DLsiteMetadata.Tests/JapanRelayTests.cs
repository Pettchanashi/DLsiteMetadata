using System;
using System.IO;
using System.Linq;
using System.Text;
using DLsiteMetadata.Relay;
using Xunit;

namespace DLsiteMetadata.Tests;

/// <summary>
///     Offline checks of the Japan relay's building blocks. The relay as a whole (OpenVPN handshake against a
///     SoftEther stand-in, userspace TCP under loss and reordering, relay racing) was tested on Linux with a mock relay
///     and the kernel's TCP behind a TUN device; these keep the wire formats and the list handling from regressing.
/// </summary>
public class JapanRelayTests
{
    private static byte[] Pattern(int length, int step)
    {
        return Enumerable.Range(0, length).Select(i => (byte)((i * step + 1) & 0xff)).ToArray();
    }

    private static string Hex(byte[] bytes)
    {
        return BitConverter.ToString(bytes).Replace("-", string.Empty).ToLowerInvariant();
    }

    [Fact]
    public void Key_derivation_matches_the_reference_implementation()
    {
        // Vectors from the DLsite Backlogger's JavaScript client (written from SoftEther's Proto_OpenVPN.c).
        var keys = OpenVpnProtocol.DeriveKeys(Pattern(48, 3), Pattern(32, 5), Pattern(32, 7), Pattern(32, 11),
            Pattern(32, 13), Pattern(8, 17), Pattern(8, 19));

        Assert.Equal(
            "38cbda6b4b9eff78847c6f91b76a2415aa2be922ea6991c078ad5c1073743cfdd17d973e1333067cd3f7cb638e9ec803" +
            "f6509f07cb1ac7dd23ec655c5ffbdb5085f63874435eae252163a21aa10f6000a50889b9949a7db3e48952f1f5820754" +
            "79bbd3e821bdc0a9150637ef3553fedc4f1714bf4d7c65fd5fba651b75b428160391cdbacd9df54a3b28c031e6166d6f" +
            "55e393bd5eb0af8dc93a7a9f90fb803f35a40f030c0b2a68400e360f5a7feba13ddc272ea21af3a72f02f42cfe00c70b" +
            "2ce062e589179c28015bdcf5293773f22da0bd789ddd0cd2d0677c9ff9055ca2e471a2bb5ec1c98d18b74f5f80757d8e" +
            "a604e839060baadcc63c2206d52177c2", Hex(keys));
        Assert.Equal("6b81bf2beb9ac0e89ae539c2050ead4882c0742b36f7a04d1d0599ecebdb3f20cb96d9b1b75212a4",
            Hex(OpenVpnProtocol.Prf(Pattern(48, 3), "test label", Pattern(20, 9), 40)));
    }

    [Fact]
    public void Data_channel_round_trips_and_rejects_tampering()
    {
        var keys = Pattern(256, 31);
        using var client = new OpenVpnDataChannel(keys, "AES-128-CBC", "SHA1", true);
        using var server = new OpenVpnDataChannel(keys, "AES-128-CBC", "SHA1", false);
        var payload = Pattern(1300, 7);

        var packet = client.Encrypt(payload, 0, payload.Length);
        Assert.Equal(OpenVpnProtocol.OpDataV1 << 3, packet[0]);
        Assert.Equal(payload, server.Decrypt(packet, 1, packet.Length));

        packet[packet.Length - 1] ^= 1;
        Assert.Null(server.Decrypt(packet, 1, packet.Length));
        // The client must not accept its own packets (different direction keys).
        var again = client.Encrypt(payload, 0, payload.Length);
        Assert.Null(client.Decrypt(again, 1, again.Length));
    }

    [Fact]
    public void Control_packets_and_key_method_2_round_trip()
    {
        var sid = Pattern(8, 3);
        var remote = Pattern(8, 5);
        var packet = OpenVpnProtocol.BuildControl(OpenVpnProtocol.OpControlV1, sid, [7, 300], remote, 42,
            Pattern(10, 1), 0, 10);
        var parsed = OpenVpnProtocol.ParseControl(packet, packet.Length);
        Assert.Equal(OpenVpnProtocol.OpControlV1, parsed.Opcode);
        Assert.Equal(sid, parsed.SessionId);
        Assert.Equal(new uint[] { 7, 300 }, parsed.Acks);
        Assert.Equal(remote, parsed.RemoteSessionId);
        Assert.Equal(42u, parsed.PacketId);
        Assert.Equal(Pattern(10, 1), parsed.Payload);

        var km = OpenVpnProtocol.BuildKeyMethod2(Pattern(48, 1), Pattern(32, 2), Pattern(32, 3),
            "V4,dev-type tun,cipher AES-128-CBC", "vpn", "vpn", "IV_VER=2.4.12\n");
        // Cut inside the options string: not complete yet.
        Assert.Null(OpenVpnProtocol.ParseKeyMethod2(km, 5 + 48 + 64 + 10, true));
        var back = OpenVpnProtocol.ParseKeyMethod2(km, km.Length, true);
        Assert.Equal(Pattern(48, 1), back.PreMaster);
        Assert.Equal(Pattern(32, 3), back.Random2);
        Assert.Equal("V4,dev-type tun,cipher AES-128-CBC", back.Options);
        Assert.Equal("vpn", back.Password);
        Assert.Equal(km.Length, back.Length);
    }

    [Fact]
    public void Config_parser_reads_vpn_gate_configs_and_refuses_tls_auth()
    {
        var cfg = OpenVpnConfig.Parse(
            "client\r\ndev tun\r\nproto udp\r\nremote 203.0.113.5 1195\r\ncipher aes-128-cbc\r\nauth SHA1\r\n" +
            "<ca>\r\n-----BEGIN CERTIFICATE-----\r\nproto tcp\r\n-----END CERTIFICATE-----\r\n</ca>\r\n");
        Assert.Equal(("203.0.113.5", 1195, "udp"), cfg.Remotes.Single());
        Assert.Equal("AES-128-CBC", cfg.Cipher);
        Assert.Null(cfg.Unsupported);

        Assert.NotNull(OpenVpnConfig.Parse("remote 1.2.3.4 443\nproto tcp\n<tls-auth>\nx\n</tls-auth>").Unsupported);
        Assert.Equal("tcp", OpenVpnConfig.Parse("proto tcp-client\nremote 1.2.3.4\n").Remotes[0].Proto);
        Assert.Equal(1194, OpenVpnConfig.Parse("remote 1.2.3.4\n").Remotes[0].Port);
    }

    private static string Csv(params (string Ip, string Country, long Speed, string Config)[] rows)
    {
        var sb = new StringBuilder("﻿*vpn_servers\r\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort," +
                                   "NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message," +
                                   "OpenVPN_ConfigData_Base64\r\n");
        foreach (var r in rows)
            sb.Append($"h,{r.Ip},1,9,{r.Speed},X,{r.Country},1,1,1,1,2weeks,\"Op, \"\"quoted\"\"\",msg," +
                      Convert.ToBase64String(Encoding.UTF8.GetBytes(r.Config)) + "\r\n");
        return sb.Append("*\r\n").ToString();
    }

    [Fact]
    public void Relay_list_keeps_safe_japanese_relays_fastest_first()
    {
        const string ok = "client\ndev tun\nproto udp\nremote 198.51.100.1 1194\n";
        var relays = VpnGateList.Parse(Csv(
            ("198.51.100.1", "JP", 10_000_000, ok),
            ("198.51.100.2", "KR", 90_000_000, ok),
            ("198.51.100.3", "JP", 50_000_000, ok + "up /bin/evil\n"),
            ("198.51.100.4", "JP", 40_000_000, ok.Replace("proto udp", "proto tcp")),
            ("198.51.100.5", "JP", 30_000_000, "client\ndev tun\n")));

        Assert.Equal(new[] { "198.51.100.4", "198.51.100.1" }, relays.Select(r => r.Ip));
        Assert.Equal("TCP", relays[0].Protocol);
        Assert.Equal(40, relays[0].SpeedMbps, 3);

        var ordered = VpnGateList.Order(relays, "198.51.100.1", 8);
        Assert.Equal("198.51.100.1", ordered[0].Ip);
    }

    [Fact]
    public void Relay_list_cache_and_last_good_relay()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dlsite-relay-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            var list = new VpnGateList(dir, null, _ => throw new InvalidOperationException("no network in tests"));
            var (text, update) = list.ListNow();
            Assert.Null(text);
            Assert.NotNull(update);

            Directory.CreateDirectory(dir);
            File.WriteAllText(Path.Combine(dir, "servers.csv"), "fresh");
            (text, update) = list.ListNow();
            Assert.Equal("fresh", text);
            Assert.Null(update);

            Assert.Null(list.ReadLastGood());
            var relay = new VpnGateRelay
            {
                Ip = "198.51.100.7", Host = "h", Protocol = "UDP", SpeedMbps = 12.5,
                Config = "client\ndev tun\nremote 198.51.100.7 1194\n"
            };
            list.WriteLastGood(relay);
            var back = list.ReadLastGood();
            Assert.Equal("198.51.100.7", back.Ip);
            Assert.Equal(relay.Config, back.Config);
            Assert.Equal(12.5, back.SpeedMbps, 3);

            relay.Config += "script-security 2\n";
            list.WriteLastGood(relay);
            Assert.Null(list.ReadLastGood());
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { /* ignore */ }
        }
    }

    [Fact]
    public void Local_proxy_only_lets_dlsite_hosts_through()
    {
        Assert.True(LocalConnectProxy.IsDlsiteHost("www.dlsite.com"));
        Assert.True(LocalConnectProxy.IsDlsiteHost("img.dlsite.jp"));
        Assert.False(LocalConnectProxy.IsDlsiteHost("dlsite.com.evil.example"));
        Assert.False(LocalConnectProxy.IsDlsiteHost("example.com"));
    }
}
