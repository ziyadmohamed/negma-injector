using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Principal;
using Microsoft.Win32;
using NegmaInjector.Core;

namespace NegmaInjector.App;

public sealed class MainForm : Form
{
    private readonly TunnelEngine _engine;
    private List<Profile> _profiles = ProfileStore.Load();
    private Process? _singBox;
    private readonly WindowsProxyManager _proxyManager;

    private readonly ComboBox _profileBox = new() { DropDownStyle = ComboBoxStyle.DropDownList, AccessibleName = "Profile" };
    private readonly TextBox _profileName = new() { AccessibleName = "Profile name" };
    private readonly ComboBox _mode = new() { DropDownStyle = ComboBoxStyle.DropDownList, AccessibleName = "Mode" };
    private readonly TextBox _serverHost = new() { AccessibleName = "Server host or IP" };
    private readonly NumericUpDown _serverPort = new() { Minimum = 1, Maximum = 65535, Value = 444, AccessibleName = "Stunnel port" };
    private readonly TextBox _sni = new() { AccessibleName = "SNI host, bug host" };
    private readonly CheckBox _verifyCert = new() { Text = "Verify TLS certificate (off for self-signed stunnel)", AccessibleName = "Verify TLS certificate" };
    private readonly TextBox _proxyHost = new() { AccessibleName = "Proxy host" };
    private readonly NumericUpDown _proxyPort = new() { Minimum = 1, Maximum = 65535, Value = 8080, AccessibleName = "Proxy port" };
    private readonly TextBox _payload = new() { Multiline = true, Height = 60, AccessibleName = "Payload" };
    private readonly TextBox _username = new() { AccessibleName = "SSH username" };
    private readonly TextBox _password = new() { UseSystemPasswordChar = true, AccessibleName = "SSH password" };
    private readonly CheckBox _remember = new() { Text = "&Remember password (encrypted with Windows DPAPI)", Checked = true, AccessibleName = "Remember password encrypted" };
    private readonly NumericUpDown _socksPort = new() { Minimum = 1, Maximum = 65535, Value = 1080, AccessibleName = "Local SOCKS5 port" };
    private readonly NumericUpDown _httpPort = new() { Minimum = 1, Maximum = 65535, Value = 8080, AccessibleName = "Local HTTP proxy port" };
    private readonly TextBox _dns = new() { Text = "1.1.1.1", AccessibleName = "DNS server" };
    private readonly CheckBox _udpgwEnabled = new() { Text = "Enable UDP &gateway (badvpn-udpgw on server)", Checked = true, AccessibleName = "Enable UDP gateway" };
    private readonly NumericUpDown _udpgwPort = new() { Minimum = 1, Maximum = 65535, Value = 7300, AccessibleName = "UDP gateway port on server" };
    private readonly Button _start = new() { Text = "&Start", AccessibleName = "Start tunnel" };
    private readonly Button _stop = new() { Text = "S&top", Enabled = false, AccessibleName = "Stop tunnel" };
    private readonly Button _save = new() { Text = "Sa&ve profile", AccessibleName = "Save profile" };
    private readonly Button _systemWide = new() { Text = "Start s&ystem-wide mode (all programs, needs sing-box and admin)", AccessibleName = "Start system-wide mode for all programs" };
    private readonly Button _systemProxy = new() { Text = "Toggle Windows system &proxy", AccessibleName = "Toggle Windows system proxy" };
    private readonly TextBox _testTarget = new() { Text = "", AccessibleName = "Connection test host and port, for example TeamTalk server colon 10335" };
    private readonly CheckBox _strictRoute = new() { Text = "Strict route (diagnostic, keep ON normally)", Checked = true, AccessibleName = "Strict route diagnostic toggle" };
    private readonly CheckBox _gvisorStack = new() { Text = "gVisor stack instead of mixed (diagnostic)", AccessibleName = "gVisor stack diagnostic toggle" };
    private readonly Button _testConnection = new() { Text = "Test &connection (tunnel vs direct)", AccessibleName = "Test connection through tunnel versus direct" };
    private readonly Label _status = new() { Text = "Status: disconnected", AccessibleName = "Status" };
    private readonly TextBox _log = new()
    {
        Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical,
        AccessibleName = "Log", Dock = DockStyle.Fill,
    };

    public MainForm()
    {
        Text = "Negma Injector";
        Width = 760; Height = 760;
        _engine = new TunnelEngine(Log);
        _proxyManager = new WindowsProxyManager(new RegistryProxyStore(), Log, ProfileStore.PersistProxySnapshot);
        _engine.Disconnected += () => BeginInvoke(() =>
        {
            // Reviewer high: SSH death must stop sing-box + restore
            // proxy, else TUN routes the whole PC into a dead tunnel.
            if (_singBox is { HasExited: false })
            {
                StopSingBox();
                Log("SSH disconnected, so system-wide mode was stopped automatically and Windows proxy restored. Otherwise the whole PC would hang.");
            }
            SetStatus(false, "Status: disconnected (SSH error, see log)");
            _start.Enabled = true;
        });

        _mode.Items.AddRange(new object[]
        {
            "SSL SNI (stunnel) - recommended",
            "Payload via remote proxy",
            "Direct SSH",
        });
        _mode.SelectedIndex = 0;
        _mode.SelectedIndexChanged += (_, _) => UpdateModeFields();

        var panel = new TableLayoutPanel { Dock = DockStyle.Top, ColumnCount = 2, AutoSize = true, Padding = new Padding(8) };
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 230));
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        int row = 0;
        void Add(string label, Control c)
        {
            panel.Controls.Add(new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left }, 0, row);
            c.Dock = DockStyle.Fill;
            panel.Controls.Add(c, 1, row);
            row++;
        }
        Add("Profile:", _profileBox);
        Add("Profile &name:", _profileName);
        Add("&Mode:", _mode);
        Add("Server &host or IP:", _serverHost);
        Add("Stunnel &port (default 444):", _serverPort);
        Add("SNI host (&bug host):", _sni);
        Add("", _verifyCert);
        Add("Proxy host (payload mode):", _proxyHost);
        Add("Proxy port:", _proxyPort);
        Add("Payload:", _payload);
        Add("SSH &username:", _username);
        Add("SSH pass&word:", _password);
        Add("", _remember);
        Add("Local SOCKS5 port:", _socksPort);
        Add("Local HTTP port:", _httpPort);
        Add("DNS server:", _dns);
        Add("", _udpgwEnabled);
        Add("UDP gateway port (default 7300):", _udpgwPort);
        Add("Test host:port (e.g. TeamTalk server:10335):", _testTarget);
        Add("", _strictRoute);
        Add("", _gvisorStack);

        var buttons = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(8) };
        buttons.Controls.AddRange(new Control[] { _start, _stop, _save, _systemWide, _systemProxy, _testConnection });
        _status.Dock = DockStyle.Top;
        _status.Padding = new Padding(8, 0, 8, 4);

        Controls.Add(_log);
        Controls.Add(_status);
        Controls.Add(buttons);
        Controls.Add(panel);

        _profileBox.SelectedIndexChanged += (_, _) => LoadProfileToUi();
        _start.Click += async (_, _) => await StartAsync();
        _stop.Click += (_, _) => StopAll();
        _save.Click += (_, _) => { SaveUiToProfile(); Log("Profile saved. Password is DPAPI-encrypted, not plaintext."); };
        _systemWide.Click += (_, _) => ToggleSystemWide();
        _systemProxy.Click += (_, _) => ToggleSystemProxy();
        _testConnection.Click += async (_, _) => await TestConnectionAsync();
        FormClosing += (_, _) => StopAll();

        // Restore a leftover proxy snapshot from a crash/kill while
        // system-wide was running, before anything else.
        if (ProfileStore.RestoreLeftoverProxySnapshot(new RegistryProxyStore()))
            Log("Restored Windows proxy settings left over from a previous system-wide session that did not stop cleanly.");
        RefreshProfileBox(0);
        UpdateModeFields();
        Log("Negma Injector ready. Fill SNI host, server, port 444, SSH username and password, then press Alt+S to start.");
    }

    private void RefreshProfileBox(int select)
    {
        _profileBox.Items.Clear();
        foreach (var p in _profiles) _profileBox.Items.Add(p.Name);
        _profileBox.SelectedIndex = Math.Clamp(select, 0, _profiles.Count - 1);
    }

    private Profile Current => _profiles[Math.Max(0, _profileBox.SelectedIndex)];

    private void LoadProfileToUi()
    {
        var p = Current;
        _profileName.Text = p.Name;
        _mode.SelectedIndex = (int)p.Mode;
        _serverHost.Text = p.ServerHost;
        _serverPort.Value = p.ServerPort;
        _sni.Text = p.SniHost;
        _verifyCert.Checked = p.VerifyTlsCertificate;
        _proxyHost.Text = p.ProxyHost;
        _proxyPort.Value = p.ProxyPort;
        _payload.Text = p.Payload;
        _username.Text = p.SshUsername;
        _password.Text = ProfileStore.UnprotectPassword(p.SshPasswordProtected);
        _socksPort.Value = p.LocalSocksPort;
        _httpPort.Value = p.LocalHttpPort;
        _dns.Text = p.DnsServer;
        _udpgwEnabled.Checked = p.UdpgwEnabled;
        _udpgwPort.Value = Math.Clamp(p.UdpgwPort, 1, 65535);
        UpdateModeFields();
    }

    private Profile SaveUiToProfile()
    {
        var p = Current;
        p.Name = string.IsNullOrWhiteSpace(_profileName.Text) ? "My server" : _profileName.Text.Trim();
        p.Mode = (TunnelMode)_mode.SelectedIndex;
        p.ServerHost = _serverHost.Text.Trim();
        p.ServerPort = (int)_serverPort.Value;
        p.SniHost = _sni.Text.Trim();
        p.VerifyTlsCertificate = _verifyCert.Checked;
        p.ProxyHost = _proxyHost.Text.Trim();
        p.ProxyPort = (int)_proxyPort.Value;
        p.Payload = _payload.Text;
        p.SshUsername = _username.Text.Trim();
        p.SshPasswordProtected = _remember.Checked ? ProfileStore.ProtectPassword(_password.Text) : "";
        p.LocalSocksPort = (int)_socksPort.Value;
        p.LocalHttpPort = (int)_httpPort.Value;
        p.DnsServer = _dns.Text.Trim();
        p.UdpgwEnabled = _udpgwEnabled.Checked;
        p.UdpgwPort = (int)_udpgwPort.Value;
        ProfileStore.Save(_profiles);
        int idx = _profileBox.SelectedIndex;
        RefreshProfileBox(idx);
        return p;
    }

    private void UpdateModeFields()
    {
        bool ssl = _mode.SelectedIndex == 0;
        bool payload = _mode.SelectedIndex == 1;
        _sni.Enabled = ssl;
        _verifyCert.Enabled = ssl;
        _proxyHost.Enabled = payload;
        _proxyPort.Enabled = payload;
        _payload.Enabled = payload;
    }

    private async Task StartAsync()
    {
        var p = SaveUiToProfile();
        if (string.IsNullOrWhiteSpace(p.ServerHost) || string.IsNullOrWhiteSpace(p.SshUsername) || _password.Text.Length == 0)
        {
            Log("Please fill server host, SSH username and SSH password first.");
            return;
        }
        if (p.Mode == TunnelMode.SslSni && string.IsNullOrWhiteSpace(p.SniHost))
            Log("Warning: SNI host is empty, using server host as SNI.");
        _start.Enabled = false;
        SetStatus(false, "Status: connecting ...");
        try
        {
            await _engine.StartAsync(p, _password.Text);
            SetStatus(true, $"Status: connected. SOCKS5 127.0.0.1:{p.LocalSocksPort}, HTTP 127.0.0.1:{p.LocalHttpPort}");
        }
        catch (Exception ex)
        {
            Log("Start failed: " + ex.Message);
            SetStatus(false, "Status: disconnected");
            _start.Enabled = true;
        }
    }

    /// <summary>
    /// v1.7 isolation test: same host:port via SOCKS (tunnel) and
    /// direct. Direct runs from NegmaInjector.exe, which bypasses the
    /// TUN by process rule, so direct = true carrier path even while
    /// system-wide mode is on. Tunnel OK + TeamTalk still hanging =
    /// TeamTalk traffic is not entering the TUN (bind/interface/DNS).
    /// </summary>
    private async Task TestConnectionAsync()
    {
        if (!ConnectionTester.TryParseHostPort(_testTarget.Text, out var host, out var port))
        {
            Log("Connection test: write host:port first, for example your TeamTalk server host:10335.");
            return;
        }
        _testConnection.Enabled = false;
        try
        {
            Log($"Connection test to {host}:{port}: tunnel by hostname, tunnel by IP, direct by IP, then UDP probe ...");
            var ip = await ConnectionTester.ResolveIpv4Async(host);
            Log(ip is null
                ? $"Connection test: could not resolve {host} locally. DNS may be the problem."
                : $"Connection test: {host} resolves to {ip}.");
            var viaTunnel = await ConnectionTester.TestViaSocksAsync((int)_socksPort.Value, host, port);
            Log($"Connection test {host}:{port} through tunnel by hostname: {viaTunnel}");
            string viaTunnelIp = "skipped, no IP";
            if (ip is not null)
            {
                viaTunnelIp = await ConnectionTester.TestViaSocksAsync((int)_socksPort.Value, ip.ToString(), port);
                Log($"Connection test {ip}:{port} through tunnel by IP: {viaTunnelIp}");
                var direct = await ConnectionTester.TestDirectAsync(ip.ToString(), port);
                Log($"Connection test {ip}:{port} direct by IP (carrier, bypasses TUN by process rule): {direct}");
            }
            var udp = await ConnectionTester.TestUdpViaSocksAsync((int)_socksPort.Value, host, port);
            Log($"Connection test UDP {host}:{port} through tunnel: {udp}");
            Log(viaTunnel.StartsWith("OK") || viaTunnelIp.StartsWith("OK")
                ? "Connection test verdict: the tunnel reached the server at TCP level. That does not prove TeamTalk itself enters the TUN; if TeamTalk still hangs with no TeamTalk log line, check its bind IP (automatic), local ports 0, update check and connect-to-latest settings."
                : "Connection test verdict: the tunnel did not reach it in this test. That points to server, port, DNS or SSH channel; send these lines to Negma before changing TeamTalk settings.");
            _log.Focus();
            _log.SelectionStart = _log.TextLength;
            _log.ScrollToCaret();
        }
        finally { _testConnection.Enabled = true; }
    }

    private void StopAll()
    {
        StopSingBox();
        _engine.Stop();
        SetStatus(false, "Status: disconnected");
        _start.Enabled = true;
    }

    private void SetStatus(bool connected, string text)
    {
        _status.Text = text;
        _stop.Enabled = connected;
        if (connected) _start.Enabled = false;
    }

    private void ToggleSystemWide()
    {
        if (_singBox is { HasExited: false }) { StopSingBox(); Log("System-wide mode stopped."); return; }
        if (!_engine.IsRunning) { Log("Start the tunnel first, then system-wide mode."); return; }
        using (var identity = WindowsIdentity.GetCurrent())
        {
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            {
                Log("System-wide mode needs administrator. Close Negma Injector, right-click it, choose Run as administrator, connect again, then Alt+Y. Nothing was changed.");
                return;
            }
        }
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces()
                     .Where(n => n.OperationalStatus == OperationalStatus.Up
                                 && n.NetworkInterfaceType != NetworkInterfaceType.Loopback))
        {
            var gw = ni.GetIPProperties().GatewayAddresses
                       .Select(g => g.Address.ToString()).FirstOrDefault() ?? "no gateway";
            Log($"Network interface up: {ni.Name}, gateway {gw}. If TeamTalk is bound to one adapter IP, set its bind IP to automatic.");
        }
        var p = SaveUiToProfile();
        var dnsAddress = SingBox.DnsAddressFor(p);
        Log($"DNS for system-wide mode: {dnsAddress} " +
            (p.UdpgwEnabled
                ? "(UDP through the UDP gateway, like normal DNS; TCP DNS made programs hang at connect)."
                : "(TCP, because the UDP gateway is off and SSH alone has no UDP).") +
            " Put an IP like 1.1.1.1 or 8.8.8.8 in the DNS server field to change the server.");
        // v1.6: only NegmaInjector.exe + sing-box.exe bypass the TUN
        // (by process name). No server domain/IP bypass: TeamTalk may
        // live on the same host/IP as the tunnel server ,
        // and a blanket bypass sent it direct over the carrier to hang.
        Log("TUN bypass is by process only (NegmaInjector + sing-box). " +
            "Other programs to the tunnel server address itself, like TeamTalk on the same host, go through the tunnel.");
        ProfileStore.WriteSingBoxConfig(SingBox.GenerateConfig(p, strictRoute: _strictRoute.Checked, stack: _gvisorStack.Checked ? "gvisor" : "mixed"));
        Log($"TUN options: strict_route={_strictRoute.Checked}, stack={(_gvisorStack.Checked ? "gvisor" : "mixed")}.");
        Log($"sing-box config written to {ProfileStore.SingBoxConfigPath}");
        var exe = Path.Combine(AppContext.BaseDirectory, "sing-box.exe");
        if (!File.Exists(exe))
        {
            Log("sing-box.exe not found next to NegmaInjector.exe. Download sing-box windows-amd64 from https://github.com/SagerNet/sing-box/releases/ and wintun.dll from https://www.wintun.net/builds/wintun-0.14.1.zip , put sing-box.exe and wintun.dll in the same folder as NegmaInjector.exe, run Negma Injector as administrator, then press this button again. Config is already generated.");
            return;
        }
        var psi = new ProcessStartInfo(exe, $"run -c \"{ProfileStore.SingBoxConfigPath}\"")
        {
            UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true,
            CreateNoWindow = true,
        };
        // Ask sing-box not to emit colour codes; CleanLogLine strips any
        // that still arrive, so the NVDA log stays readable.
        psi.Environment["NO_COLOR"] = "1";
        psi.Environment["TERM"] = "dumb";
        // Ziyad's request: system-wide mode turns the Windows system
        // proxy OFF (saved first, restored on stop/exit), so traffic
        // goes TUN -> tunnel only, not proxy + TUN fighting.
        try { _proxyManager.DisableForSystemWide(); }
        catch (Exception ex) { Log("Could not turn off Windows system proxy: " + ex.Message); }
        _singBox = Process.Start(psi);
        if (_singBox is null)
        {
            Log("Could not start sing-box.");
            try { _proxyManager.Restore(); } catch { }
            return;
        }
        _singBox.EnableRaisingEvents = true;
        _singBox.Exited += (_, _) => BeginInvoke(() =>
        {
            if (_singBox is null) return; // we stopped it ourselves
            _singBox = null;
            _systemWide.Text = "Start s&ystem-wide mode (all programs, needs sing-box and admin)";
            Log("sing-box exited by itself. System-wide mode is OFF.");
            try { _proxyManager.Restore(); } catch { }
        });
        // Suppress normal TUN churn (TCP connection-closed lines and
        // repeated DNS bad-rdata) so the NVDA log shows real errors.
        // Those closed lines are TCP, not UDP closing.
        void OnSingBoxLine(string? data)
        {
            if (data is null) return;
            var cleaned = SingBox.CleanLogLine(data);
            if (SingBox.IsNoiseLogLine(cleaned)) return;
            Log("[sing-box] " + cleaned);
        }
        _singBox.OutputDataReceived += (_, e) => OnSingBoxLine(e.Data);
        _singBox.ErrorDataReceived += (_, e) => OnSingBoxLine(e.Data);
        _singBox.BeginOutputReadLine();
        _singBox.BeginErrorReadLine();
        _systemWide.Text = "Stop s&ystem-wide mode";
        _engine.ResetDiagnostics();
        Log("System-wide mode starting, waiting for the NegmaTUN interface ...");
        _ = Task.Run(async () =>
        {
            for (int i = 0; i < 40; i++)
            {
                await Task.Delay(250);
                if (_singBox is null || _singBox.HasExited) return;
                bool up = NetworkInterface.GetAllNetworkInterfaces().Any(n =>
                    n.Name.Contains("NegmaTUN", StringComparison.OrdinalIgnoreCase)
                    && n.OperationalStatus == OperationalStatus.Up);
                if (up)
                {
                    Log("System-wide mode is ON, NegmaTUN interface is up. Open TeamTalk now and connect.");
                    Log("Diagnostic marker: watch for DNS query/reply lines and TeamTalk TCP login line to port 10335 (range 10333-10340). No TeamTalk line at all = its traffic is not entering the TUN (bind/interface/DNS), not a UDP gateway problem.");
                    return;
                }
            }
            Log("Warning: NegmaTUN interface did not come up within 10 seconds. Check sing-box lines above, administrator rights, and Windows Firewall prompts for sing-box.");
        });
    }

    private void StopSingBox()
    {
        var proc = _singBox;
        _singBox = null; // before Kill, so the Exited handler stays quiet
        try { if (proc is { HasExited: false }) { proc.Kill(entireProcessTree: true); proc.WaitForExit(2000); } } catch { }
        try { _proxyManager.Restore(); } catch { }
        _systemWide.Text = "Start s&ystem-wide mode (all programs, needs sing-box and admin)";
    }

    private void ToggleSystemProxy()
    {
        if (_proxyManager.HasSavedState)
        {
            Log("System-wide mode is running, so the Windows system proxy stays OFF. " +
                "Stop system-wide mode and your old proxy setting comes back by itself.");
            return;
        }
        using var key = Registry.CurrentUser.OpenSubKey(
            @"Software\Microsoft\Windows\CurrentVersion\Internet Settings", writable: true);
        if (key is null) { Log("Could not open Windows proxy settings."); return; }
        int enabled = (int)(key.GetValue("ProxyEnable") ?? 0);
        if (enabled == 1)
        {
            key.SetValue("ProxyEnable", 0);
            Log("Windows system proxy turned OFF.");
        }
        else
        {
            key.SetValue("ProxyServer", $"127.0.0.1:{(int)_httpPort.Value}");
            key.SetValue("ProxyEnable", 1);
            Log($"Windows system proxy ON: 127.0.0.1:{(int)_httpPort.Value}. Programs that respect it will use the tunnel. Turn it off here when done.");
        }
        new RegistryProxyStore().NotifyChanged();
    }

    private void Log(string message)
    {
        if (InvokeRequired) { BeginInvoke(() => Log(message)); return; }
        _log.AppendText($"[{DateTime.Now:HH:mm:ss}] {message}\r\n");
    }
}
