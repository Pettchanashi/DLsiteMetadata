using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using System.Windows.Controls;
using DLsiteMetadata.Relay;
using JetBrains.Annotations;
using Playnite.SDK;
using Playnite.SDK.Events;
using Playnite.SDK.Plugins;

namespace DLsiteMetadata;

[UsedImplicitly]
public class DLsiteMetadataPlugin : MetadataPlugin
{
    private static readonly ILogger Logger = LogManager.GetLogger();

    private readonly IPlayniteAPI _playniteApi;
    private readonly JapanRelayOptions _relayOptions;
    private readonly string _relayImageDirectory;

    public DLsiteMetadataPlugin(IPlayniteAPI api) : base(api)
    {
        _playniteApi = api;
        Settings = new DLsiteMetadataSettingsViewModel(this);
        Properties = new MetadataPluginProperties
        {
            HasSettings = true
        };

        var relayDirectory = Path.Combine(GetPluginUserDataPath(), "JapanRelay");
        _relayImageDirectory = Path.Combine(relayDirectory, "images");
        _relayOptions = new JapanRelayOptions { DataDirectory = relayDirectory };
        ApplyRelaySettings();
        JapanRelay.Shared ??= new JapanRelay(_relayOptions, message => Logger.Info(message));
    }

    internal void ApplyRelaySettings()
    {
        _relayOptions.RelayTimeoutSeconds = Settings.Settings.RelayTimeoutSeconds;
    }

    public override void OnApplicationStarted(OnApplicationStartedEventArgs args)
    {
        if (!Settings.Settings.UseJapanRelay) return;
        // Refresh the relay list in the background so a region-locked work never waits for vpngate.net.
        Task.Delay(TimeSpan.FromSeconds(4)).ContinueWith(_ =>
        {
            RelayImages.CleanUp(_relayImageDirectory);
            JapanRelay.Shared?.Prefetch();
        });
    }

    public override void OnApplicationStopped(OnApplicationStoppedEventArgs args)
    {
        JapanRelay.Shared?.Dispose();
    }

    private DLsiteMetadataSettingsViewModel Settings { get; }

    public override Guid Id { get; } = Guid.Parse("db03c8d9-645a-4359-aafb-01cda945f301");

    public override List<MetadataField> SupportedFields { get; } =
    [
        MetadataField.AgeRating,
        MetadataField.BackgroundImage,
        MetadataField.CommunityScore,
        MetadataField.CoverImage,
        MetadataField.Description,
        MetadataField.Developers,
        MetadataField.Features,
        MetadataField.Genres,
        MetadataField.Icon,
        MetadataField.Links,
        MetadataField.Name,
        MetadataField.Publishers,
        MetadataField.ReleaseDate,
        MetadataField.Series,
        MetadataField.Tags
    ];

    public override string Name => "DLsite";

    public override OnDemandMetadataProvider GetMetadataProvider(MetadataRequestOptions options)
    {
        return new DLsiteMetadataProvider(_playniteApi, options, Settings.Settings, JapanRelay.Shared,
            _relayImageDirectory);
    }

    public override ISettings GetSettings(bool firstRunSettings)
    {
        return Settings;
    }

    public override UserControl GetSettingsView(bool firstRunSettings)
    {
        return new DLsiteMetadataSettingsView();
    }
}