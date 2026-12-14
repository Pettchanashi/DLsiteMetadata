using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Threading.Tasks;
using DLsiteMetadata.Relay;
using Playnite.SDK;
using Playnite.SDK.Models;

namespace DLsiteMetadata;

/// <summary>
///     Images of a work fetched through the Japan relay (a region-locked work's images may be locked too). Downloads
///     start as soon as the metadata is in, six at a time over the already open relay, so they are usually ready when
///     Playnite asks for them. Any image the relay cannot get falls back to its normal URL.
/// </summary>
internal sealed class RelayImages
{
    private static readonly ILogger Logger = LogManager.GetLogger();

    private readonly JapanRelay _relay;
    private readonly string _cacheDirectory;
    private readonly ConcurrentDictionary<string, Task<byte[]>> _downloads = new();

    public RelayImages(JapanRelay relay, string cacheDirectory)
    {
        _relay = relay;
        _cacheDirectory = cacheDirectory;
    }

    public void Prefetch(IEnumerable<string> urls)
    {
        foreach (var url in urls.Where(u => !string.IsNullOrEmpty(u)).Distinct()) Get(url);
    }

    private Task<byte[]> Get(string url)
    {
        return _downloads.GetOrAdd(url, u => Task.Run(() => DownloadAsync(u)));
    }

    private async Task<byte[]> DownloadAsync(string url)
    {
        try
        {
            return await _relay.RunAsync(async session =>
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, url);
                request.Headers.Referrer = new Uri(DLsiteProductApi.SiteBaseUrl);
                using var response = await session.Client.SendAsync(request).ConfigureAwait(false);
                if (!response.IsSuccessStatusCode)
                    throw new HttpRequestException($"HTTP {(int)response.StatusCode}");
                var bytes = await response.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
                return bytes.Length > 0 ? bytes : null;
            }, false).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Logger.Warn($"Image through the Japan relay failed, using its normal URL: {url}: {ex.Message}");
            return null;
        }
    }

    private byte[] Wait(string url)
    {
        var task = Get(url);
        return task.Wait(TimeSpan.FromSeconds(90)) ? task.Result : null;
    }

    private static string FileName(string url)
    {
        var name = Path.GetFileName(new Uri(url).AbsolutePath);
        return string.IsNullOrEmpty(name) ? "image.jpg" : name;
    }

    public MetadataFile File(string url)
    {
        var bytes = Wait(url);
        return bytes != null ? new MetadataFile(FileName(url), bytes) : new MetadataFile(url);
    }

    /// <summary>A local copy for Playnite's image picker, or the URL when the relay could not get it.</summary>
    public string LocalPathOrUrl(string url)
    {
        var bytes = Wait(url);
        if (bytes == null) return url;
        try
        {
            Directory.CreateDirectory(_cacheDirectory);
            var path = Path.Combine(_cacheDirectory, Guid.NewGuid().ToString("N") + "-" + FileName(url));
            System.IO.File.WriteAllBytes(path, bytes);
            return path;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return url;
        }
    }

    public static MetadataFile FromPicked(string pathOrUrl)
    {
        if (!System.IO.File.Exists(pathOrUrl)) return new MetadataFile(pathOrUrl);
        var name = Path.GetFileName(pathOrUrl);
        var dash = name.IndexOf('-');
        return new MetadataFile(dash > 0 ? name.Substring(dash + 1) : name, System.IO.File.ReadAllBytes(pathOrUrl));
    }

    /// <summary>Removes picker copies older than a day.</summary>
    public static void CleanUp(string cacheDirectory)
    {
        try
        {
            if (!Directory.Exists(cacheDirectory)) return;
            foreach (var file in Directory.GetFiles(cacheDirectory))
                if (DateTime.UtcNow - System.IO.File.GetLastWriteTimeUtc(file) > TimeSpan.FromDays(1))
                    System.IO.File.Delete(file);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Next time.
        }
    }
}
