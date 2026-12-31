namespace NegmaInjector.Core;

/// <summary>
/// Abstraction over the HKCU Internet Settings values so the save/restore
/// logic is unit-testable off Windows. Values are int (ProxyEnable DWORD)
/// or string; null means the value does not exist.
/// </summary>
public interface IProxySettingsStore
{
    object? GetValue(string name);
    void SetValue(string name, object value);
    void DeleteValue(string name);
    /// <summary>Tell WinINet/apps the proxy settings changed.</summary>
    void NotifyChanged();
}

/// <summary>
/// Ziyad's request (v1.4): when system-wide TUN mode starts, the Windows
/// system proxy must be turned OFF automatically (browser traffic was
/// going to the local HTTP proxy AND into the TUN, and system-wide
/// "was not working at all"). The previous state is saved first and
/// restored exactly when system-wide stops, the tunnel stops, or the
/// app exits. Only ProxyEnable is flipped while system-wide runs;
/// ProxyServer/ProxyOverride/AutoConfigURL are left untouched but are
/// part of the snapshot so restore is exact even if something else
/// changed them meanwhile.
/// </summary>
public sealed class WindowsProxyManager
{
    public static readonly string[] ValueNames =
        { "ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL" };

    private readonly IProxySettingsStore _store;
    private readonly Action<string> _log;
    private readonly Action<IReadOnlyDictionary<string, object?>?>? _persist;
    private Dictionary<string, object?>? _saved;

    public WindowsProxyManager(IProxySettingsStore store, Action<string> log,
        Action<IReadOnlyDictionary<string, object?>?>? persistSnapshot = null)
    {
        _store = store;
        _log = log;
        _persist = persistSnapshot;
    }

    public bool HasSavedState => _saved is not null;

    /// <summary>Save current state once, then disable the Windows proxy.</summary>
    public void DisableForSystemWide()
    {
        if (_saved is not null) return; // already off by us; keep first snapshot
        _saved = ValueNames.ToDictionary(n => n, n => _store.GetValue(n));
        // Persist BEFORE changing anything: if the app/PC dies while
        // system-wide runs, startup restores the leftover snapshot.
        _persist?.Invoke(_saved);
        bool wasEnabled = _saved["ProxyEnable"] is int e && e != 0;
        _store.SetValue("ProxyEnable", 0);
        // ProxyEnable=0 does NOT disable a PAC script; remove
        // AutoConfigURL while system-wide runs (restored after).
        if (_saved["AutoConfigURL"] is not null) _store.DeleteValue("AutoConfigURL");
        _store.NotifyChanged();
        _log(wasEnabled
            ? "Windows system proxy was ON, turned it OFF for system-wide mode. " +
              "It will come back exactly as it was when system-wide stops."
            : "Windows system proxy is OFF for system-wide mode (it was already off).");
    }

    /// <summary>Restore the exact saved state, if we disabled it.</summary>
    public void Restore()
    {
        if (_saved is null) return;
        foreach (var (name, value) in _saved)
        {
            if (value is null) _store.DeleteValue(name);
            else _store.SetValue(name, value);
        }
        bool backOn = _saved["ProxyEnable"] is int e && e != 0;
        _saved = null;
        _persist?.Invoke(null);
        _store.NotifyChanged();
        _log(backOn
            ? "Windows system proxy restored to how it was before system-wide mode (ON)."
            : "Windows system proxy restored to how it was before system-wide mode (OFF).");
    }
}
