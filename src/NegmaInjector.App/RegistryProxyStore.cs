using System.Runtime.InteropServices;
using Microsoft.Win32;
using NegmaInjector.Core;

namespace NegmaInjector.App;

/// <summary>
/// HKCU Internet Settings proxy values + WinINet change notification, so
/// browsers/apps pick up the proxy on/off without a restart.
/// </summary>
public sealed class RegistryProxyStore : IProxySettingsStore
{
    private const string KeyPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    public object? GetValue(string name)
    {
        using var key = Registry.CurrentUser.OpenSubKey(KeyPath, writable: false);
        return key?.GetValue(name);
    }

    public void SetValue(string name, object value)
    {
        using var key = Registry.CurrentUser.CreateSubKey(KeyPath, writable: true);
        key.SetValue(name, value,
            value is int ? RegistryValueKind.DWord : RegistryValueKind.String);
    }

    public void DeleteValue(string name)
    {
        using var key = Registry.CurrentUser.OpenSubKey(KeyPath, writable: true);
        key?.DeleteValue(name, throwOnMissingValue: false);
    }

    public void NotifyChanged()
    {
        // INTERNET_OPTION_SETTINGS_CHANGED (39) + INTERNET_OPTION_REFRESH (37)
        InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0);
        InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0);
    }

    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
}
