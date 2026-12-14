using System;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;

namespace DLsiteMetadata.Relay;

/// <summary>Begin/End wrappers over tasks: .NET Framework's SslStream drives its inner stream with BeginRead/BeginWrite.</summary>
internal static class Apm
{
    public static IAsyncResult Begin<T>(Task<T> task, AsyncCallback callback, object state)
    {
        var tcs = new TaskCompletionSource<T>(state);
        task.ContinueWith(t =>
        {
            if (t.IsFaulted) tcs.TrySetException(t.Exception!.InnerExceptions);
            else if (t.IsCanceled) tcs.TrySetCanceled();
            else tcs.TrySetResult(t.Result);
            callback?.Invoke(tcs.Task);
        }, TaskScheduler.Default);
        return tcs.Task;
    }

    public static IAsyncResult Begin(Task task, AsyncCallback callback, object state)
    {
        return Begin(task.ContinueWith(t =>
        {
            t.GetAwaiter().GetResult();
            return true;
        }, TaskScheduler.Default), callback, state);
    }

    public static T End<T>(IAsyncResult result)
    {
        return ((Task<T>)result).GetAwaiter().GetResult();
    }

    public static void End(IAsyncResult result)
    {
        ((Task<bool>)result).GetAwaiter().GetResult();
    }
}

internal static class RelayDns
{
    /// <summary>An IPv4 address for a host name (the tunnel only carries IPv4).</summary>
    public static async Task<IPAddress> ResolveAsync(string host)
    {
        if (IPAddress.TryParse(host, out var ip)) return ip;
        var addresses = await Dns.GetHostAddressesAsync(host).ConfigureAwait(false);
        foreach (var a in addresses)
            if (a.AddressFamily == AddressFamily.InterNetwork)
                return a;
        throw new SocketException((int)SocketError.HostNotFound);
    }
}
