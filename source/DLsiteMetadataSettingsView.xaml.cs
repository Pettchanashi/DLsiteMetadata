using System;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using DLsiteMetadata.Relay;

namespace DLsiteMetadata;

public partial class DLsiteMetadataSettingsView : UserControl
{
    public DLsiteMetadataSettingsView()
    {
        InitializeComponent();
    }

    private void OpenRelayLog_Click(object sender, RoutedEventArgs e)
    {
        var log = JapanRelay.Shared?.AttemptLogPath;
        try
        {
            if (log != null && File.Exists(log)) Process.Start(log);
            else if (log != null && Directory.Exists(Path.GetDirectoryName(log))) Process.Start(Path.GetDirectoryName(log));
            else MessageBox.Show("The Japan relay has not been used yet.", "DLsite");
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Could not open {log}: {ex.Message}", "DLsite");
        }
    }
}