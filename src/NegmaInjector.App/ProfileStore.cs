using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using NegmaInjector.Core;

namespace NegmaInjector.App;

public static class ProfileStore
{
    private static readonly string Dir =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "NegmaInjector");
    private static readonly string FilePath = Path.Combine(Dir, "profiles.json");
    public static string SingBoxConfigPath => Path.Combine(Dir, "sing-box.json");

    public static List<Profile> Load()
    {
        try
        {
            if (File.Exists(FilePath))
                return JsonSerializer.Deserialize<List<Profile>>(File.ReadAllText(FilePath)) ?? new();
        }
        catch { }
        return new List<Profile> { new Profile() };
    }

    public static void Save(List<Profile> profiles)
    {
        Directory.CreateDirectory(Dir);
        File.WriteAllText(FilePath,
            JsonSerializer.Serialize(profiles, new JsonSerializerOptions { WriteIndented = true }));
    }

    private static string ProxySnapshotPath => Path.Combine(Dir, "proxy-snapshot.json");

    /// <summary>Persist/clear the Windows proxy snapshot so a crash
    /// while system-wide runs can be undone on next startup.</summary>
    public static void PersistProxySnapshot(IReadOnlyDictionary<string, object?>? snapshot)
    {
        try
        {
            if (snapshot is null) { File.Delete(ProxySnapshotPath); return; }
            Directory.CreateDirectory(Dir);
            var plain = snapshot.ToDictionary(kv => kv.Key, kv => kv.Value?.ToString());
            File.WriteAllText(ProxySnapshotPath, JsonSerializer.Serialize(plain));
        }
        catch { }
    }

    public static bool RestoreLeftoverProxySnapshot(IProxySettingsStore store)
    {
        try
        {
            if (!File.Exists(ProxySnapshotPath)) return false;
            var plain = JsonSerializer.Deserialize<Dictionary<string, string?>>(
                File.ReadAllText(ProxySnapshotPath));
            File.Delete(ProxySnapshotPath);
            if (plain is null) return false;
            foreach (var (name, value) in plain)
            {
                if (value is null) store.DeleteValue(name);
                else if (name == "ProxyEnable" && int.TryParse(value, out var e)) store.SetValue(name, e);
                else store.SetValue(name, value);
            }
            store.NotifyChanged();
            return true;
        }
        catch { return false; }
    }

    public static void WriteSingBoxConfig(string json)
    {
        Directory.CreateDirectory(Dir);
        File.WriteAllText(SingBoxConfigPath, json);
    }

    /// <summary>DPAPI: encrypted for this Windows user only. Never plaintext on disk.</summary>
    public static string ProtectPassword(string password)
    {
        if (string.IsNullOrEmpty(password)) return "";
        var bytes = ProtectedData.Protect(Encoding.UTF8.GetBytes(password), null, DataProtectionScope.CurrentUser);
        return Convert.ToBase64String(bytes);
    }

    public static string UnprotectPassword(string protectedBase64)
    {
        if (string.IsNullOrEmpty(protectedBase64)) return "";
        try
        {
            var bytes = ProtectedData.Unprotect(Convert.FromBase64String(protectedBase64), null, DataProtectionScope.CurrentUser);
            return Encoding.UTF8.GetString(bytes);
        }
        catch { return ""; }
    }
}
