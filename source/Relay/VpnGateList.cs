using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace DLsiteMetadata.Relay;

internal sealed class VpnGateRelay
{
    public string Ip;
    public string Host;
    public double SpeedMbps;
    public int Ping;
    public string Protocol;
    public string Config;
}

/// <summary>
///     The VPN Gate relay list (<c>https://www.vpngate.net/api/iphone/</c>), cached so that a relay session never
///     waits for vpngate.net (which is often slow): a list younger than 30 min is used as is; up to 7 days old it is
///     used at once while a fresh one downloads in the background; with nothing on disk, the last relay that worked
///     (stored with its config) is tried while the list downloads.
/// </summary>
internal sealed class VpnGateList
{
    public const string ApiUrl = "https://www.vpngate.net/api/iphone/";
    private const long MaxListBytes = 12_000_000;
    private static readonly TimeSpan Fresh = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan Stale = TimeSpan.FromDays(7);

    /// <summary>Directives that run programs or touch files: configs come from strangers.</summary>
    public static readonly Regex Blocked = new(
        @"^\s*(?:up|down|route-up|route-pre-down|ipchange|client-connect|client-disconnect|learn-address|tls-verify|plugin|script-security|management|config|askpass|auth-user-pass-verify|cd|log|log-append|writepid|status|daemon|service)\b",
        RegexOptions.IgnoreCase | RegexOptions.Multiline);

    private static readonly Regex HasRemote = new(@"^\s*remote\s", RegexOptions.IgnoreCase | RegexOptions.Multiline);

    private static readonly Dictionary<string, Task<string>> Downloads = new();

    private readonly string _dir;
    private readonly Action<string> _log;
    private readonly Func<CancellationToken, Task<string>> _download;

    public VpnGateList(string dir, Action<string> log, Func<CancellationToken, Task<string>> download = null)
    {
        _dir = dir;
        _log = log ?? (_ => { });
        _download = download ?? DownloadAsync;
    }

    private string CachePath => Path.Combine(_dir, "servers.csv");
    private string LastGoodPath => Path.Combine(_dir, "last-good.txt");

    // ---------------- parsing ----------------

    private static List<string> ParseCsvLine(string line)
    {
        var output = new List<string>();
        var field = new StringBuilder();
        var quoted = false;
        for (var i = 0; i < line.Length; i++)
        {
            var ch = line[i];
            if (quoted)
            {
                if (ch == '"' && i + 1 < line.Length && line[i + 1] == '"')
                {
                    field.Append('"');
                    i++;
                }
                else if (ch == '"') quoted = false;
                else field.Append(ch);
            }
            else if (ch == '"') quoted = true;
            else if (ch == ',')
            {
                output.Add(field.ToString());
                field.Clear();
            }
            else field.Append(ch);
        }

        output.Add(field.ToString());
        return output;
    }

    /// <summary>Relays of one country, fastest first, without configs that ask for scripts or files.</summary>
    public static List<VpnGateRelay> Parse(string data, string country = "JP")
    {
        var lines = (data ?? string.Empty).TrimStart('﻿').Split('\n')
            .Select(l => l.TrimEnd('\r'))
            .Where(l => l.Trim().Length > 0 && !l.StartsWith("*"))
            .ToList();
        var headerIndex = lines.FindIndex(l => l.TrimStart('#').StartsWith("HostName,"));
        if (headerIndex < 0) throw new InvalidDataException("VPN Gate CSV header missing");
        var header = ParseCsvLine(lines[headerIndex].TrimStart('#'));
        int Col(string name) => header.IndexOf(name);
        var cCountry = Col("CountryShort");
        var cIp = Col("IP");
        var cHost = Col("HostName");
        var cSpeed = Col("Speed");
        var cPing = Col("Ping");
        var cConfig = Col("OpenVPN_ConfigData_Base64");
        var relays = new List<VpnGateRelay>();
        foreach (var line in lines.Skip(headerIndex + 1))
        {
            var cells = ParseCsvLine(line);
            string Cell(int i) => i >= 0 && i < cells.Count ? cells[i] : string.Empty;
            if (Cell(cCountry) != country) continue;
            var ip = Cell(cIp).Trim();
            if (!Regex.IsMatch(ip, @"^[0-9.]+$")) continue;
            string config;
            try
            {
                var raw = Cell(cConfig).Trim();
                if (raw.Length == 0) continue;
                config = Encoding.UTF8.GetString(Convert.FromBase64String(raw));
            }
            catch (FormatException)
            {
                continue;
            }

            if (!IsSafe(config)) continue;
            var proto = Regex.Match(config, @"^\s*proto\s+(\S+)", RegexOptions.IgnoreCase | RegexOptions.Multiline);
            relays.Add(new VpnGateRelay
            {
                Ip = ip,
                Host = Cell(cHost),
                SpeedMbps = (long.TryParse(Cell(cSpeed), out var speed) ? speed : 0) / 1_000_000.0,
                Ping = int.TryParse(Cell(cPing), out var ping) ? ping : 0,
                Protocol = proto.Success && proto.Groups[1].Value.ToLowerInvariant().StartsWith("udp") ? "UDP" : "TCP",
                Config = config
            });
        }

        return relays.OrderByDescending(r => r.SpeedMbps).ToList();
    }

    public static bool IsSafe(string config)
    {
        return config != null && HasRemote.IsMatch(config) && !Blocked.IsMatch(config);
    }

    /// <summary>The last relay that worked first, then the fastest.</summary>
    public static List<VpnGateRelay> Order(IEnumerable<VpnGateRelay> relays, string preferredIp, int max)
    {
        return relays.OrderBy(r => r.Ip == preferredIp ? 0 : 1).Take(max).ToList();
    }

    // ---------------- cache ----------------

    private (string Text, TimeSpan Age)? ReadCache()
    {
        try
        {
            var info = new FileInfo(CachePath);
            if (!info.Exists) return null;
            return (File.ReadAllText(CachePath, Encoding.UTF8), DateTime.UtcNow - info.LastWriteTimeUtc);
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
    }

    private async Task<string> DownloadAsync(CancellationToken cancel)
    {
        using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(90) };
        using var response = await client.GetAsync(ApiUrl, HttpCompletionOption.ResponseHeadersRead, cancel)
            .ConfigureAwait(false);
        using var body = await response.Content.ReadAsStreamAsync().ConfigureAwait(false);
        var ms = new MemoryStream();
        var buf = new byte[81920];
        int n;
        while ((n = await body.ReadAsync(buf, 0, buf.Length, cancel).ConfigureAwait(false)) > 0)
        {
            ms.Write(buf, 0, n);
            if (ms.Length > MaxListBytes) throw new IOException("VPN Gate list is unexpectedly large");
        }

        var text = Encoding.UTF8.GetString(ms.ToArray());
        if ((int)response.StatusCode != 200 || !text.Contains("OpenVPN_ConfigData_Base64"))
            throw new IOException($"VPN Gate answered without a relay list (HTTP {(int)response.StatusCode})");
        return text;
    }

    /// <summary>One download at a time per folder: a prefetch and a relay session share it.</summary>
    private Task<string> Download()
    {
        lock (Downloads)
        {
            if (Downloads.TryGetValue(_dir, out var running)) return running;
            var task = Task.Run(async () =>
            {
                var started = DateTime.UtcNow;
                try
                {
                    var text = await _download(CancellationToken.None).ConfigureAwait(false);
                    Directory.CreateDirectory(_dir);
                    var tmp = CachePath + ".tmp";
                    File.WriteAllText(tmp, text, new UTF8Encoding(false));
                    if (File.Exists(CachePath)) File.Delete(CachePath);
                    File.Move(tmp, CachePath);
                    _log($"VPN Gate list downloaded in {(DateTime.UtcNow - started).TotalSeconds:0.0} s ({text.Length / 1024} KB)");
                    return text;
                }
                finally
                {
                    lock (Downloads) Downloads.Remove(_dir);
                }
            });
            Downloads[_dir] = task;
            return task;
        }
    }

    /// <summary>
    ///     What to start with right now: the cached list (null when nothing usable is cached) and the download in
    ///     progress (null when the cache is fresh).
    /// </summary>
    public (string Text, Task<string> Update) ListNow()
    {
        var cache = ReadCache();
        if (cache != null && cache.Value.Age < Fresh) return (cache.Value.Text, null);
        var update = Download();
        if (cache != null && cache.Value.Age < Stale)
        {
            _log($"Using the VPN Gate list from {cache.Value.Age.TotalMinutes:0} min ago while a fresh one downloads");
            return (cache.Value.Text, update);
        }

        return (null, update);
    }

    /// <summary>Background refresh (Playnite start): only when the cached list is not fresh.</summary>
    public void Prefetch()
    {
        var cache = ReadCache();
        if (cache != null && cache.Value.Age < Fresh) return;
        Download().ContinueWith(t => _log($"VPN Gate list prefetch failed: {t.Exception?.InnerException?.Message}"),
            TaskContinuationOptions.OnlyOnFaulted);
    }

    // ---------------- last good relay ----------------

    public string ReadLastGoodIp()
    {
        return ReadLastGood()?.Ip;
    }

    /// <summary>The last relay that worked (at most 7 days ago), with its config.</summary>
    public VpnGateRelay ReadLastGood()
    {
        try
        {
            if (!File.Exists(LastGoodPath)) return null;
            var values = File.ReadAllLines(LastGoodPath)
                .Select(l => l.Split(new[] { '=' }, 2))
                .Where(p => p.Length == 2)
                .ToDictionary(p => p[0], p => p[1]);
            string Get(string key) => values.TryGetValue(key, out var v) ? v : null;
            var tested = long.TryParse(Get("testedAt"), out var t) ? t : 0;
            if (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - tested > (long)Stale.TotalMilliseconds) return null;
            var config = Encoding.UTF8.GetString(Convert.FromBase64String(Get("config") ?? string.Empty));
            if (string.IsNullOrEmpty(Get("ip")) || !IsSafe(config)) return null;
            return new VpnGateRelay
            {
                Ip = Get("ip"),
                Host = Get("host") ?? string.Empty,
                Protocol = Get("protocol") ?? "TCP",
                SpeedMbps = double.TryParse(Get("speed"), NumberStyles.Float, CultureInfo.InvariantCulture, out var s)
                    ? s
                    : 0,
                Config = config
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException)
        {
            return null;
        }
    }

    public void WriteLastGood(VpnGateRelay relay)
    {
        try
        {
            Directory.CreateDirectory(_dir);
            File.WriteAllLines(LastGoodPath,
            [
                "ip=" + relay.Ip,
                "host=" + relay.Host,
                "protocol=" + relay.Protocol,
                "speed=" + relay.SpeedMbps.ToString(CultureInfo.InvariantCulture),
                "testedAt=" + DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                "config=" + Convert.ToBase64String(Encoding.UTF8.GetBytes(relay.Config))
            ]);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _log($"Could not save the last good relay: {ex.Message}");
        }
    }
}
