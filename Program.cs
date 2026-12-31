// SFTP Uploader - single-file Windows app
// - Picks up files from a local folder (file mask) and uploads them to an SFTP server.
// - Built-in scheduler (every N minutes, or daily at set times on chosen weekdays).
// - All settings (host, port, username, password, ...) are stored encrypted with Windows DPAPI
//   in %APPDATA%\SftpUploader\settings.dat (readable only by the same Windows user), or, when
//   "Share these settings" is ticked, in %ProgramData%\SftpUploader\settings.dat (all users of this PC).
// - Command line:
//     SftpUploader.exe              open the window
//     SftpUploader.exe --minimized  start hidden in the system tray (used by "Start with Windows")
//     SftpUploader.exe --run        upload once with saved settings, no window, then exit
//                                   (exit code 0 = success, 1 = failure; for Windows Task Scheduler)

using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;
using Renci.SshNet;

namespace SftpUploader;

// ───────────────────────────── Entry point ─────────────────────────────
internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        bool Has(string a) => args.Any(x => string.Equals(x, a, StringComparison.OrdinalIgnoreCase));

        if (Has("--run"))
            return Headless.Run();

        using var single = new Mutex(true, @"Local\SftpUploader.Gui", out bool isFirst);
        if (!isFirst)
        {
            MessageBox.Show("SFTP Uploader is already running (look for it in the system tray).",
                "SFTP Uploader", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return 0;
        }

        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.Run(new MainForm(startMinimized: Has("--minimized")));
        return 0;
    }
}

// ───────────────────────────── Settings ─────────────────────────────
public enum AfterUploadAction { MoveToArchive, Delete, Keep }
public enum ScheduleMode { Interval, Daily }

public sealed class AppSettings
{
    // Connection
    public string Host { get; set; } = "";
    public int Port { get; set; } = 22;
    public string Username { get; set; } = "";
    public string Password { get; set; } = "";
    public string RemoteFolder { get; set; } = "/";
    public string HostKeyFingerprint { get; set; } = ""; // SHA256, trusted on first connect

    // Source
    public string LocalFolder { get; set; } = "";
    public string FileMask { get; set; } = "*.*";
    public AfterUploadAction AfterUpload { get; set; } = AfterUploadAction.MoveToArchive;
    public bool OverwriteRemote { get; set; } = true;
    public bool UseTempName { get; set; } = false;

    // Schedule
    public bool ScheduleEnabled { get; set; } = false;
    public ScheduleMode Mode { get; set; } = ScheduleMode.Interval;
    public int IntervalMinutes { get; set; } = 60;
    public string DailyTimes { get; set; } = "08:00";
    public bool[] Days { get; set; } = { true, true, true, true, true, true, true }; // index = DayOfWeek (Sun=0)

    // App
    public bool StartWithWindows { get; set; } = false;

    public AppSettings Clone() =>
        JsonSerializer.Deserialize<AppSettings>(JsonSerializer.Serialize(this))!;
}

internal static class SettingsStore
{
    public static readonly string AppDir =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "SftpUploader");
    public static readonly string SharedDir =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SftpUploader");
    private static readonly string UserPath = Path.Combine(AppDir, "settings.dat");
    private static readonly string SharedPath = Path.Combine(SharedDir, "settings.dat");

    // Shared settings, when present, take priority over any personal ones.
    public static bool IsShared => File.Exists(SharedPath);
    public static string ActiveDir => IsShared ? SharedDir : AppDir;
    private static string ActivePath => IsShared ? SharedPath : UserPath;

    // Changes whenever the active settings file is replaced, including by another user.
    public static string Stamp()
    {
        string p = ActivePath;
        return p + "|" + File.GetLastWriteTimeUtc(p).Ticks;
    }

    // Extra entropy so other DPAPI-using apps of the same user can't trivially decrypt this blob.
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("SftpUploader|settings|v1|7f3c9a1e");

    public static AppSettings Load()
    {
        string path = ActivePath;
        if (!File.Exists(path)) return new AppSettings();
        byte[] cipher = File.ReadAllBytes(path);
        // DPAPI records the scope in the data itself, so this also opens machine-scope (shared) files.
        byte[] plain = ProtectedData.Unprotect(cipher, Entropy, DataProtectionScope.CurrentUser);
        try
        {
            var s = JsonSerializer.Deserialize<AppSettings>(plain) ?? new AppSettings();
            if (s.Days is null || s.Days.Length != 7) s.Days = new[] { true, true, true, true, true, true, true };
            return s;
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    public static void Save(AppSettings s) => Save(s, IsShared);

    public static void Save(AppSettings s, bool shared)
    {
        if (shared) CreateSharedDir(); else Directory.CreateDirectory(AppDir);
        string path = shared ? SharedPath : UserPath;
        byte[] plain = JsonSerializer.SerializeToUtf8Bytes(s);
        try
        {
            byte[] cipher = ProtectedData.Protect(plain, Entropy,
                shared ? DataProtectionScope.LocalMachine : DataProtectionScope.CurrentUser);
            string tmp = path + ".tmp";
            File.WriteAllBytes(tmp, cipher);
            File.Move(tmp, path, overwrite: true);
        }
        finally { CryptographicOperations.ZeroMemory(plain); }

        // Keep only one copy, so an old password is not left behind in the other location.
        string other = shared ? UserPath : SharedPath;
        if (File.Exists(other)) File.Delete(other);
    }

    // By default other users can only read what one user creates in ProgramData,
    // so give local users modify rights on this folder (admins and SYSTEM get full control).
    private static void CreateSharedDir()
    {
        if (Directory.Exists(SharedDir)) return;
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        void Allow(WellKnownSidType who, FileSystemRights rights) =>
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(who, null), rights,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        Allow(WellKnownSidType.LocalSystemSid, FileSystemRights.FullControl);
        Allow(WellKnownSidType.BuiltinAdministratorsSid, FileSystemRights.FullControl);
        Allow(WellKnownSidType.BuiltinUsersSid, FileSystemRights.Modify);
        new DirectoryInfo(SharedDir).Create(acl);
    }
}

// ───────────────────────────── Logging ─────────────────────────────
internal static class Log
{
    private static readonly object Gate = new();
    public static string LogDir => Path.Combine(SettingsStore.ActiveDir, "logs");
    public static event Action<string>? LineWritten;

    public static void Write(string message)
    {
        string line = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss}  {message}";
        lock (Gate)
        {
            try
            {
                Directory.CreateDirectory(LogDir);
                File.AppendAllText(Path.Combine(LogDir, $"upload-{DateTime.Now:yyyyMMdd}.log"), line + Environment.NewLine);
            }
            catch { /* never let logging break an upload */ }
        }
        LineWritten?.Invoke(line);
    }

    public static void Cleanup(int keepDays = 60)
    {
        try
        {
            if (!Directory.Exists(LogDir)) return;
            foreach (var f in Directory.GetFiles(LogDir, "upload-*.log"))
                if (File.GetLastWriteTime(f) < DateTime.Now.AddDays(-keepDays)) File.Delete(f);
        }
        catch { }
    }
}

// ───────────────────────────── Upload engine ─────────────────────────────
public sealed class UploadResult
{
    public bool Success;
    public int Uploaded;
    public int Failed;
    public int Skipped;
    public string? LearnedFingerprint; // set when the host key was trusted for the first time
    public string Summary = "";
}

internal static class Uploader
{
    private static SftpClient CreateClient(AppSettings s, UploadResult result, Action<string> log)
    {
        var pwd = new PasswordAuthenticationMethod(s.Username, s.Password);
        var kbd = new KeyboardInteractiveAuthenticationMethod(s.Username);
        kbd.AuthenticationPrompt += (_, e) =>
        {
            foreach (var p in e.Prompts)
                if (p.Request.Contains("password", StringComparison.OrdinalIgnoreCase)) p.Response = s.Password;
        };

        var info = new ConnectionInfo(s.Host.Trim(), s.Port, s.Username, pwd, kbd)
        {
            Timeout = TimeSpan.FromSeconds(30)
        };

        var client = new SftpClient(info) { OperationTimeout = TimeSpan.FromMinutes(10) };
        string expected = (s.HostKeyFingerprint ?? "").Trim();
        client.HostKeyReceived += (_, e) =>
        {
            string fp = e.FingerPrintSHA256;
            if (expected.Length == 0)
            {
                e.CanTrust = true;
                result.LearnedFingerprint = fp;
                log($"First connection to this server - trusting host key SHA256:{fp}");
            }
            else if (string.Equals(fp, expected, StringComparison.Ordinal))
            {
                e.CanTrust = true;
            }
            else
            {
                e.CanTrust = false;
                log($"HOST KEY MISMATCH! Expected SHA256:{expected} but server sent SHA256:{fp}. " +
                    "Connection refused. If the server key legitimately changed, click 'Reset' next to Host key.");
            }
        };
        return client;
    }

    private static void Validate(AppSettings s)
    {
        if (string.IsNullOrWhiteSpace(s.Host)) throw new InvalidOperationException("Host is not set.");
        if (s.Port is < 1 or > 65535) throw new InvalidOperationException("Port must be 1-65535.");
        if (string.IsNullOrWhiteSpace(s.Username)) throw new InvalidOperationException("Username is not set.");
    }

    public static UploadResult TestConnection(AppSettings s, Action<string> log)
    {
        var result = new UploadResult();
        try
        {
            Validate(s);
            log($"Testing connection to {s.Host}:{s.Port} as {s.Username} ...");
            using var client = CreateClient(s, result, log);
            client.Connect();
            string remote = NormalizeRemoteDir(s.RemoteFolder);
            string where = remote.Length == 0 ? client.WorkingDirectory : remote;
            bool exists = remote.Length == 0 || client.Exists(remote);
            log(exists
                ? $"Connected OK. Remote folder '{where}' exists."
                : $"Connected OK. Remote folder '{where}' does NOT exist yet (it will be created on first upload).");
            client.Disconnect();
            result.Success = true;
            result.Summary = "Connection successful.";
        }
        catch (Exception ex)
        {
            result.Summary = "Connection failed: " + ex.Message;
            log(result.Summary);
        }
        return result;
    }

    public static UploadResult Run(AppSettings s, Action<string> log)
    {
        var result = new UploadResult();

        // Cross-process lock so the window's scheduler and a Task Scheduler "--run" never upload at the same time.
        Mutex? m = null;
        bool owns = false;
        try
        {
            // Openable by every user, so two signed-in users sharing settings also wait for each other.
            var acl = new MutexSecurity();
            acl.AddAccessRule(new MutexAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                MutexRights.FullControl, AccessControlType.Allow));
            try { m = MutexAcl.Create(false, @"Global\SftpUploader.Upload", out _, acl); }
            catch { m = new Mutex(false, @"Local\SftpUploader.Upload"); }
            try { owns = m.WaitOne(0); } catch (AbandonedMutexException) { owns = true; }
            if (!owns)
            {
                result.Summary = "Another upload is already running - skipped.";
                log(result.Summary);
                return result;
            }
            RunCore(s, log, result);
        }
        catch (Exception ex)
        {
            result.Success = false;
            result.Summary = "Upload failed: " + ex.Message;
            log(result.Summary);
        }
        finally
        {
            if (owns) m!.ReleaseMutex();
            m?.Dispose();
        }
        return result;
    }

    private static void RunCore(AppSettings s, Action<string> log, UploadResult result)
    {
        Validate(s);
        if (string.IsNullOrWhiteSpace(s.LocalFolder) || !Directory.Exists(s.LocalFolder))
            throw new InvalidOperationException($"Local folder '{s.LocalFolder}' does not exist.");

        var files = GetFiles(s.LocalFolder, s.FileMask);
        if (files.Count == 0)
        {
            result.Success = true;
            result.Summary = $"No files matching '{s.FileMask}' in {s.LocalFolder}.";
            log(result.Summary);
            return;
        }

        log($"Found {files.Count} file(s). Connecting to {s.Host}:{s.Port} ...");
        using var client = CreateClient(s, result, log);
        client.Connect();

        string remoteDir = NormalizeRemoteDir(s.RemoteFolder);
        EnsureRemoteDir(client, remoteDir, log);

        foreach (var path in files)
        {
            string name = Path.GetFileName(path);
            string remotePath = remoteDir.Length == 0 ? name : remoteDir.TrimEnd('/') + "/" + name;
            try
            {
                if (!s.OverwriteRemote && client.Exists(remotePath))
                {
                    result.Skipped++;
                    log($"  SKIP  {name} (already exists on server, overwrite is off)");
                    continue;
                }

                long size;
                FileStream fs;
                try { fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read); }
                catch (IOException)
                {
                    result.Skipped++;
                    log($"  SKIP  {name} (file is in use by another program; will retry next run)");
                    continue;
                }

                using (fs)
                {
                    size = fs.Length;
                    string target = s.UseTempName ? remotePath + ".part" : remotePath;
                    client.UploadFile(fs, target, canOverride: true);
                    if (s.UseTempName)
                    {
                        if (client.Exists(remotePath)) client.DeleteFile(remotePath);
                        client.RenameFile(target, remotePath);
                    }
                }

                long remoteSize = client.GetAttributes(remotePath).Size;
                if (remoteSize != size)
                    throw new IOException($"size check failed (local {size:N0} bytes, remote {remoteSize:N0} bytes)");

                result.Uploaded++;
                log($"  OK    {name} ({size:N0} bytes) -> {remotePath}");
                PostProcess(s, path, log);
            }
            catch (Exception ex)
            {
                result.Failed++;
                log($"  FAIL  {name}: {ex.Message}");
            }
        }

        client.Disconnect();
        result.Success = result.Failed == 0;
        result.Summary = $"Done: {result.Uploaded} uploaded, {result.Failed} failed, {result.Skipped} skipped.";
        log(result.Summary);
    }

    private static void PostProcess(AppSettings s, string path, Action<string> log)
    {
        try
        {
            switch (s.AfterUpload)
            {
                case AfterUploadAction.Delete:
                    File.Delete(path);
                    break;
                case AfterUploadAction.MoveToArchive:
                    string archive = Path.Combine(Path.GetDirectoryName(path)!, "Archive");
                    Directory.CreateDirectory(archive);
                    string dest = Path.Combine(archive, Path.GetFileName(path));
                    if (File.Exists(dest))
                        dest = Path.Combine(archive,
                            $"{Path.GetFileNameWithoutExtension(path)}_{DateTime.Now:yyyyMMdd_HHmmss}{Path.GetExtension(path)}");
                    File.Move(path, dest);
                    break;
            }
        }
        catch (Exception ex)
        {
            log($"        WARNING: uploaded, but could not {(s.AfterUpload == AfterUploadAction.Delete ? "delete" : "archive")} local file: {ex.Message}");
        }
    }

    private static List<string> GetFiles(string folder, string mask)
    {
        var masks = (mask ?? "").Split(new[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (masks.Length == 0) masks = new[] { "*.*" };
        return masks
            .SelectMany(m => Directory.GetFiles(folder, m, SearchOption.TopDirectoryOnly))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(f => File.GetLastWriteTime(f))
            .ToList();
    }

    private static string NormalizeRemoteDir(string? dir)
    {
        dir = (dir ?? "").Trim().Replace('\\', '/');
        if (dir is "" or "." or "./") return "";
        if (dir == "/") return "/";
        return dir.TrimEnd('/');
    }

    private static void EnsureRemoteDir(SftpClient client, string dir, Action<string> log)
    {
        if (dir.Length == 0 || dir == "/") return;
        if (client.Exists(dir)) return;
        string current = dir.StartsWith('/') ? "" : ".";
        foreach (var part in dir.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            current = current + "/" + part;
            if (!client.Exists(current))
            {
                client.CreateDirectory(current);
                log($"Created remote folder {current}");
            }
        }
    }
}

// ───────────────────────────── Scheduling ─────────────────────────────
internal static class Scheduler
{
    public static List<TimeSpan> ParseTimes(string text, out string? error)
    {
        error = null;
        var list = new List<TimeSpan>();
        foreach (var raw in (text ?? "").Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
        {
            if (DateTime.TryParseExact(raw, new[] { "H:mm", "HH:mm" }, CultureInfo.InvariantCulture, DateTimeStyles.None, out var dt))
                list.Add(dt.TimeOfDay);
            else { error = $"'{raw}' is not a valid time. Use 24-hour HH:mm, e.g. 08:00, 17:30"; return new(); }
        }
        return list.Distinct().OrderBy(t => t).ToList();
    }

    public static DateTime? NextRun(AppSettings s, DateTime from)
    {
        if (!s.ScheduleEnabled) return null;
        if (s.Mode == ScheduleMode.Interval)
            return from.AddMinutes(Math.Max(1, s.IntervalMinutes));

        var times = ParseTimes(s.DailyTimes, out _);
        if (times.Count == 0 || !s.Days.Any(d => d)) return null;
        for (int d = 0; d <= 7; d++)
        {
            var day = from.Date.AddDays(d);
            if (!s.Days[(int)day.DayOfWeek]) continue;
            foreach (var t in times)
                if (day + t > from) return day + t;
        }
        return null;
    }
}

// ───────────────────────────── Headless (--run) ─────────────────────────────
internal static class Headless
{
    public static int Run()
    {
        try
        {
            Log.Write("=== Command-line run (--run) ===");
            var s = SettingsStore.Load();
            var r = Uploader.Run(s, Log.Write);
            if (r.LearnedFingerprint != null)
            {
                s.HostKeyFingerprint = r.LearnedFingerprint;
                SettingsStore.Save(s);
            }
            return r.Success ? 0 : 1;
        }
        catch (Exception ex)
        {
            Log.Write("Command-line run failed: " + ex.Message);
            return 1;
        }
    }
}

// ───────────────────────────── Main window ─────────────────────────────
internal sealed class MainForm : Form
{
    private AppSettings _settings;
    private readonly bool _startMinimized;
    private bool _exiting, _busy, _loading, _balloonShown;
    private DateTime? _nextRun;
    private string _stamp = "";

    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 10_000 };
    private readonly NotifyIcon _tray = new();

    // Connection
    private readonly TextBox txtHost = new() { Dock = DockStyle.Fill };
    private readonly NumericUpDown numPort = new() { Minimum = 1, Maximum = 65535, Value = 22, Width = 90 };
    private readonly TextBox txtUser = new() { Dock = DockStyle.Fill };
    private readonly TextBox txtPass = new() { Dock = DockStyle.Fill, UseSystemPasswordChar = true };
    private readonly CheckBox chkShowPass = new() { Text = "Show", AutoSize = true };
    private readonly TextBox txtRemote = new() { Dock = DockStyle.Fill };
    private readonly TextBox txtFingerprint = new() { Dock = DockStyle.Fill, ReadOnly = true };
    private readonly Button btnResetKey = new() { Text = "Reset", AutoSize = true };

    // Source
    private readonly TextBox txtLocal = new() { Dock = DockStyle.Fill };
    private readonly Button btnBrowse = new() { Text = "Browse...", AutoSize = true };
    private readonly TextBox txtMask = new() { Dock = DockStyle.Fill };
    private readonly ComboBox cboAfter = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 260 };
    private readonly CheckBox chkOverwrite = new() { Text = "Overwrite files that already exist on the server", AutoSize = true };
    private readonly CheckBox chkTempName = new() { Text = "Upload as .part and rename when complete", AutoSize = true };

    // Schedule
    private readonly CheckBox chkSchedule = new() { Text = "Enable schedule", AutoSize = true };
    private readonly RadioButton rbInterval = new() { Text = "Every", AutoSize = true };
    private readonly NumericUpDown numInterval = new() { Minimum = 1, Maximum = 10080, Value = 60, Width = 80 };
    private readonly RadioButton rbDaily = new() { Text = "Daily at", AutoSize = true };
    private readonly TextBox txtTimes = new() { Width = 200 };
    private readonly CheckBox[] chkDays = new CheckBox[7];
    private readonly Label lblNext = new() { AutoSize = true, ForeColor = Color.DarkGreen };
    private readonly CheckBox chkStartup = new() { Text = "Start with Windows (in tray)", AutoSize = true };

    private readonly CheckBox chkShared = new() { Text = "Share these settings with all users of this PC", AutoSize = true };

    // Actions / output
    private readonly Button btnSave = new() { Text = "Save settings", AutoSize = true };
    private readonly Button btnTest = new() { Text = "Test connection", AutoSize = true };
    private readonly Button btnUpload = new() { Text = "Upload now", AutoSize = true };
    private readonly Button btnLogs = new() { Text = "Open log folder", AutoSize = true };
    private readonly TextBox txtLog = new()
    {
        Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical,
        Font = new Font("Consolas", 9f), BackColor = SystemColors.Window, WordWrap = false
    };
    private readonly ToolStripStatusLabel lblStatus = new() { Text = "Ready" };

    public MainForm(bool startMinimized)
    {
        _startMinimized = startMinimized;
        Text = "SFTP Uploader";
        Icon = SystemIcons.Application;
        StartPosition = FormStartPosition.CenterScreen;
        MinimumSize = new Size(720, 790);
        Size = new Size(780, 890);
        Font = new Font("Segoe UI", 9f);

        BuildUi();

        try { _settings = SettingsStore.Load(); }
        catch (Exception ex)
        {
            MessageBox.Show("Could not read saved settings (they may have been created by another Windows user):\n\n" +
                            ex.Message + "\n\nStarting with empty settings.", Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            _settings = new AppSettings();
        }
        _settings.StartWithWindows = StartsWithWindows();
        _stamp = SettingsStore.Stamp();
        LoadIntoUi(_settings);

        Log.LineWritten += OnLogLine;
        Log.Cleanup();

        _tray.Icon = SystemIcons.Application;
        _tray.Text = "SFTP Uploader";
        _tray.Visible = true;
        var menu = new ContextMenuStrip();
        menu.Items.Add("Open", null, (_, _) => ShowFromTray());
        menu.Items.Add("Upload now", null, async (_, _) => await UploadNowAsync());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit", null, (_, _) => { _exiting = true; Close(); });
        _tray.ContextMenuStrip = menu;
        _tray.DoubleClick += (_, _) => ShowFromTray();

        _timer.Tick += async (_, _) => await OnTimerAsync();
        _timer.Start();
        Reschedule();
    }

    // ---------- UI construction ----------
    private static Label L(string text) =>
        new() { Text = text, AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(3, 7, 3, 3) };

    private static TableLayoutPanel Grid(int cols)
    {
        var t = new TableLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, ColumnCount = cols, Padding = new Padding(4) };
        t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (int i = 2; i < cols; i++) t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        return t;
    }

    private static GroupBox Group(string title, Control content)
    {
        var g = new GroupBox { Text = title, Dock = DockStyle.Fill, AutoSize = true, Padding = new Padding(8) };
        g.Controls.Add(content);
        return g;
    }

    private static FlowLayoutPanel Flow(params Control[] controls)
    {
        var f = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Dock = DockStyle.Fill, Margin = Padding.Empty };
        foreach (var c in controls) { c.Margin = new Padding(3, 3, 6, 3); f.Controls.Add(c); }
        return f;
    }

    private void BuildUi()
    {
        // Connection
        var conn = Grid(3);
        conn.Controls.Add(L("Host:"), 0, 0); conn.Controls.Add(txtHost, 1, 0);
        conn.Controls.Add(Flow(L("Port:"), numPort), 2, 0);
        conn.Controls.Add(L("Username:"), 0, 1); conn.Controls.Add(txtUser, 1, 1);
        conn.Controls.Add(L("Password:"), 0, 2); conn.Controls.Add(txtPass, 1, 2); conn.Controls.Add(chkShowPass, 2, 2);
        conn.Controls.Add(L("Remote folder:"), 0, 3); conn.Controls.Add(txtRemote, 1, 3);
        conn.Controls.Add(L("Host key:"), 0, 4); conn.Controls.Add(txtFingerprint, 1, 4); conn.Controls.Add(btnResetKey, 2, 4);

        // Source
        var src = Grid(3);
        src.Controls.Add(L("Local folder:"), 0, 0); src.Controls.Add(txtLocal, 1, 0); src.Controls.Add(btnBrowse, 2, 0);
        src.Controls.Add(L("File mask:"), 0, 1); src.Controls.Add(txtMask, 1, 1);
        src.Controls.Add(L("e.g. *.csv;*.txt"), 2, 1);
        src.Controls.Add(L("After upload:"), 0, 2); src.Controls.Add(cboAfter, 1, 2);
        src.Controls.Add(chkOverwrite, 1, 3);
        src.Controls.Add(chkTempName, 1, 4);
        cboAfter.Items.AddRange(new object[]
        {
            "Move local file to \"Archive\" subfolder",
            "Delete local file",
            "Keep local file (re-uploads every run!)"
        });

        // Schedule
        var sch = Grid(2);
        sch.Controls.Add(chkSchedule, 0, 0); sch.SetColumnSpan(chkSchedule, 2);
        sch.Controls.Add(Flow(rbInterval, numInterval, L("minutes")), 0, 1); sch.SetColumnSpan(sch.GetControlFromPosition(0, 1)!, 2);
        sch.Controls.Add(Flow(rbDaily, txtTimes, L("(24h HH:mm, comma separated)")), 0, 2); sch.SetColumnSpan(sch.GetControlFromPosition(0, 2)!, 2);
        string[] names = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
        int[] order = { 1, 2, 3, 4, 5, 6, 0 }; // display Mon..Sun
        var daysFlow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(24, 0, 0, 0) };
        daysFlow.Controls.Add(L("On:"));
        foreach (int i in order)
        {
            chkDays[i] = new CheckBox { Text = names[i], AutoSize = true };
            daysFlow.Controls.Add(chkDays[i]);
        }
        sch.Controls.Add(daysFlow, 0, 3); sch.SetColumnSpan(daysFlow, 2);
        sch.Controls.Add(lblNext, 0, 4); sch.SetColumnSpan(lblNext, 2);
        sch.Controls.Add(chkStartup, 0, 5); sch.SetColumnSpan(chkStartup, 2);
        sch.Controls.Add(chkShared, 0, 6); sch.SetColumnSpan(chkShared, 2);

        var buttons = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, Padding = new Padding(0, 4, 0, 4) };
        buttons.Controls.AddRange(new Control[] { btnSave, btnTest, btnUpload, btnLogs });

        var root = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, Padding = new Padding(8) };
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.Controls.Add(Group("SFTP server", conn), 0, 0);
        root.Controls.Add(Group("Files to upload", src), 0, 1);
        root.Controls.Add(Group("Schedule and options", sch), 0, 2);
        root.Controls.Add(buttons, 0, 3);
        root.Controls.Add(Group("Activity log", txtLog), 0, 4);

        var status = new StatusStrip();
        status.Items.Add(lblStatus);

        Controls.Add(root);
        Controls.Add(status);
        AcceptButton = null;

        // Events
        chkShowPass.CheckedChanged += (_, _) => txtPass.UseSystemPasswordChar = !chkShowPass.Checked;
        btnBrowse.Click += (_, _) =>
        {
            using var dlg = new FolderBrowserDialog { SelectedPath = txtLocal.Text, Description = "Folder to pick up files from" };
            if (dlg.ShowDialog(this) == DialogResult.OK) txtLocal.Text = dlg.SelectedPath;
        };
        btnResetKey.Click += (_, _) =>
        {
            if (MessageBox.Show("Forget the saved server host key? The next connection will trust whatever key the server presents.",
                    Text, MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                txtFingerprint.Text = "";
        };
        // Changing the server invalidates the trusted key.
        txtHost.TextChanged += (_, _) => { if (!_loading) txtFingerprint.Text = ""; };
        numPort.ValueChanged += (_, _) => { if (!_loading) txtFingerprint.Text = ""; };
        chkSchedule.CheckedChanged += (_, _) => UpdateScheduleEnabled();
        rbInterval.CheckedChanged += (_, _) => UpdateScheduleEnabled();
        rbDaily.CheckedChanged += (_, _) => UpdateScheduleEnabled();

        btnSave.Click += (_, _) => SaveFromUi(showMessage: true);
        btnTest.Click += async (_, _) => await TestAsync();
        btnUpload.Click += async (_, _) => { if (SaveFromUi(showMessage: false)) await UploadNowAsync(); };
        btnLogs.Click += (_, _) =>
        {
            Directory.CreateDirectory(Log.LogDir);
            System.Diagnostics.Process.Start("explorer.exe", Log.LogDir);
        };
    }

    private void UpdateScheduleEnabled()
    {
        bool on = chkSchedule.Checked;
        rbInterval.Enabled = rbDaily.Enabled = on;
        numInterval.Enabled = on && rbInterval.Checked;
        txtTimes.Enabled = on && rbDaily.Checked;
        foreach (var c in chkDays) c.Enabled = on && rbDaily.Checked;
    }

    // ---------- Settings <-> UI ----------
    private void LoadIntoUi(AppSettings s)
    {
        _loading = true;
        txtHost.Text = s.Host;
        numPort.Value = Math.Clamp(s.Port, 1, 65535);
        txtUser.Text = s.Username;
        txtPass.Text = s.Password;
        txtRemote.Text = s.RemoteFolder;
        txtFingerprint.Text = s.HostKeyFingerprint;
        txtLocal.Text = s.LocalFolder;
        txtMask.Text = s.FileMask;
        cboAfter.SelectedIndex = (int)s.AfterUpload;
        chkOverwrite.Checked = s.OverwriteRemote;
        chkTempName.Checked = s.UseTempName;
        chkSchedule.Checked = s.ScheduleEnabled;
        rbInterval.Checked = s.Mode == ScheduleMode.Interval;
        rbDaily.Checked = s.Mode == ScheduleMode.Daily;
        numInterval.Value = Math.Clamp(s.IntervalMinutes, 1, 10080);
        txtTimes.Text = s.DailyTimes;
        for (int i = 0; i < 7; i++) chkDays[i].Checked = s.Days[i];
        chkStartup.Checked = s.StartWithWindows;
        chkShared.Checked = SettingsStore.IsShared;
        _loading = false;
        UpdateScheduleEnabled();
    }

    private AppSettings ReadFromUi() => new()
    {
        Host = txtHost.Text.Trim(),
        Port = (int)numPort.Value,
        Username = txtUser.Text.Trim(),
        Password = txtPass.Text,
        RemoteFolder = txtRemote.Text.Trim(),
        HostKeyFingerprint = txtFingerprint.Text.Trim(),
        LocalFolder = txtLocal.Text.Trim(),
        FileMask = string.IsNullOrWhiteSpace(txtMask.Text) ? "*.*" : txtMask.Text.Trim(),
        AfterUpload = (AfterUploadAction)Math.Max(0, cboAfter.SelectedIndex),
        OverwriteRemote = chkOverwrite.Checked,
        UseTempName = chkTempName.Checked,
        ScheduleEnabled = chkSchedule.Checked,
        Mode = rbDaily.Checked ? ScheduleMode.Daily : ScheduleMode.Interval,
        IntervalMinutes = (int)numInterval.Value,
        DailyTimes = txtTimes.Text.Trim(),
        Days = chkDays.Select(c => c.Checked).ToArray(),
        StartWithWindows = chkStartup.Checked
    };

    private bool SaveFromUi(bool showMessage)
    {
        var s = ReadFromUi();
        if (s.ScheduleEnabled && s.Mode == ScheduleMode.Daily)
        {
            var times = Scheduler.ParseTimes(s.DailyTimes, out var err);
            if (err != null || times.Count == 0)
            {
                MessageBox.Show(err ?? "Enter at least one time, e.g. 08:00", Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return false;
            }
            if (!s.Days.Any(d => d))
            {
                MessageBox.Show("Select at least one day.", Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return false;
            }
        }
        if (!string.IsNullOrEmpty(s.LocalFolder) && !Directory.Exists(s.LocalFolder))
        {
            if (MessageBox.Show($"Local folder '{s.LocalFolder}' does not exist. Save anyway?", Text,
                    MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                return false;
        }

        bool shared = chkShared.Checked;
        if (shared != SettingsStore.IsShared)
        {
            string question = shared
                ? "Share these settings with everyone who uses this PC?\n\n" +
                  "All Windows users on this PC will be able to use and change them, and could recover the SFTP password. " +
                  "The local folder must also be one that every user can open."
                : "Stop sharing these settings?\n\nThey will become private to your Windows account. " +
                  "Other users of this PC will no longer have them.";
            if (MessageBox.Show(question, Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                return false;
        }

        try
        {
            SettingsStore.Save(s, shared);
            _stamp = SettingsStore.Stamp();
            _settings = s;
            ApplyStartWithWindows(s.StartWithWindows);
            Reschedule();
            lblStatus.Text = "Settings saved (encrypted).";
            if (showMessage)
                MessageBox.Show(shared
                        ? "Settings saved (encrypted, shared with all users of this PC)."
                        : "Settings saved (encrypted for your Windows user account).", Text,
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
            return true;
        }
        catch (Exception ex)
        {
            MessageBox.Show("Could not save settings: " + ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return false;
        }
    }

    // Picks up changes another user (or a --run) made to the settings file.
    private void RefreshFromDisk()
    {
        try
        {
            string stamp = SettingsStore.Stamp();
            if (stamp == _stamp) return;
            var fresh = SettingsStore.Load();
            fresh.StartWithWindows = StartsWithWindows();
            bool unsavedEdits = JsonSerializer.Serialize(ReadFromUi()) != JsonSerializer.Serialize(_settings);
            _stamp = stamp;
            _settings = fresh;
            if (!unsavedEdits) LoadIntoUi(fresh);
            Reschedule();
            lblStatus.Text = unsavedEdits
                ? "Settings were changed elsewhere. Saving now will replace them with what is shown here."
                : "Settings were changed elsewhere and have been reloaded.";
        }
        catch (Exception ex) { lblStatus.Text = "Could not reload settings: " + ex.Message; }
    }

    // This option is per Windows user, even when the settings are shared.
    private static bool StartsWithWindows()
    {
        using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run");
        return key?.GetValue("SftpUploader") != null;
    }

    private static void ApplyStartWithWindows(bool enable)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", writable: true);
            if (key == null) return;
            if (enable) key.SetValue("SftpUploader", $"\"{Environment.ProcessPath}\" --minimized");
            else key.DeleteValue("SftpUploader", throwOnMissingValue: false);
        }
        catch (Exception ex) { Log.Write("Could not update 'Start with Windows': " + ex.Message); }
    }

    // ---------- Schedule ----------
    private void Reschedule()
    {
        _nextRun = Scheduler.NextRun(_settings, DateTime.Now);
        UpdateNextLabel();
    }

    private void UpdateNextLabel()
    {
        lblNext.Text = _nextRun.HasValue
            ? $"Next scheduled upload: {_nextRun:ddd yyyy-MM-dd HH:mm}"
            : "Schedule is off (save settings after changing it).";
        _tray.Text = _nextRun.HasValue ? $"SFTP Uploader - next {_nextRun:ddd HH:mm}" : "SFTP Uploader";
    }

    private async Task OnTimerAsync()
    {
        if (_busy) return;
        RefreshFromDisk();
        if (_nextRun is null || DateTime.Now < _nextRun) return;
        _nextRun = Scheduler.NextRun(_settings, DateTime.Now);
        UpdateNextLabel();
        Log.Write("=== Scheduled upload ===");
        await RunUploadAsync();
    }

    // ---------- Actions ----------
    private async Task UploadNowAsync()
    {
        if (_busy) return;
        RefreshFromDisk();
        Log.Write("=== Manual upload ===");
        await RunUploadAsync();
    }

    private async Task RunUploadAsync()
    {
        _busy = true;
        SetButtons(false);
        lblStatus.Text = "Uploading...";
        var s = _settings.Clone();
        try
        {
            var r = await Task.Run(() => Uploader.Run(s, Log.Write));
            RememberFingerprint(r, s);
            lblStatus.Text = $"{DateTime.Now:HH:mm} - {r.Summary}";
            if (!r.Success && !Visible)
                _tray.ShowBalloonTip(5000, "SFTP upload problem", r.Summary, ToolTipIcon.Error);
        }
        finally
        {
            _busy = false;
            SetButtons(true);
        }
    }

    private async Task TestAsync()
    {
        _busy = true;
        SetButtons(false);
        lblStatus.Text = "Testing connection...";
        var s = ReadFromUi();
        try
        {
            var r = await Task.Run(() => Uploader.TestConnection(s, Log.Write));
            if (r.LearnedFingerprint != null) txtFingerprint.Text = r.LearnedFingerprint; // persisted on Save
            lblStatus.Text = r.Summary;
            MessageBox.Show(r.Summary + (r.LearnedFingerprint != null
                    ? $"\n\nServer host key (SHA256):\n{r.LearnedFingerprint}\n\nClick 'Save settings' to remember it."
                    : ""), Text, MessageBoxButtons.OK, r.Success ? MessageBoxIcon.Information : MessageBoxIcon.Error);
        }
        finally
        {
            _busy = false;
            SetButtons(true);
        }
    }

    private void RememberFingerprint(UploadResult r, AppSettings used)
    {
        if (r.LearnedFingerprint == null) return;
        RefreshFromDisk();
        if (_settings.Host != used.Host || _settings.Port != used.Port) return; // server changed meanwhile
        _settings.HostKeyFingerprint = r.LearnedFingerprint;
        txtFingerprint.Text = r.LearnedFingerprint;
        try { SettingsStore.Save(_settings); _stamp = SettingsStore.Stamp(); } catch (Exception ex) { Log.Write("Could not save host key: " + ex.Message); }
    }

    private void SetButtons(bool enabled) =>
        btnSave.Enabled = btnTest.Enabled = btnUpload.Enabled = enabled;

    private void OnLogLine(string line)
    {
        if (IsDisposed) return;
        if (InvokeRequired) { BeginInvoke(new Action<string>(OnLogLine), line); return; }
        if (txtLog.TextLength > 200_000) txtLog.Text = txtLog.Text[^100_000..];
        txtLog.AppendText(line + Environment.NewLine);
    }

    // ---------- Tray behaviour ----------
    protected override void SetVisibleCore(bool value)
    {
        if (_startMinimized && !IsHandleCreated)
        {
            CreateHandle();
            value = false;
        }
        base.SetVisibleCore(value);
    }

    private void ShowFromTray()
    {
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
    }

    protected override void OnResize(EventArgs e)
    {
        base.OnResize(e);
        if (WindowState == FormWindowState.Minimized) Hide();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!_exiting && e.CloseReason == CloseReason.UserClosing && _settings.ScheduleEnabled)
        {
            e.Cancel = true;
            Hide();
            if (!_balloonShown)
            {
                _tray.ShowBalloonTip(4000, "SFTP Uploader",
                    "Still running in the tray so scheduled uploads continue. Right-click the icon and choose Exit to quit.",
                    ToolTipIcon.Info);
                _balloonShown = true;
            }
            return;
        }
        if (_busy && MessageBox.Show("An upload is in progress. Exit anyway?", Text,
                MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
        {
            e.Cancel = true;
            _exiting = false;
            return;
        }
        base.OnFormClosing(e);
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        _timer.Stop();
        _tray.Visible = false;
        _tray.Dispose();
        Log.LineWritten -= OnLogLine;
        base.OnFormClosed(e);
    }
}
