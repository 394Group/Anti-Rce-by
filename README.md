# AntiRceGuard

A lightweight, defensive Windows host-monitoring and response utility written in C# (.NET) designed to spot, score, and optionally contain Remote Code Execution (RCE) behavior, suspicious script execution, LOLBins abuse, and post-exploitation activity.

## Overview

Modern attacks rarely rely on a single obvious payload—they chain together living-off-the-land binaries (LOLBins), obfuscated command lines, script blocks, process injection, and outbound command-and-control traffic. **AntiRceGuard** watches for those patterns in real time, assigns a risk score based on weighted behavioral and command-line rules, and logs everything to a tamper-evident CSV audit trail before taking action when configured in active mode[cite: 2].

## Key Capabilities

- **Process & Command-Line Inspection**: Monitors process creation via WMI (`Win32_ProcessStartTrace` with a 1-second WMI polling fallback and a 30-second catch-up scan) and temporarily suspends candidate processes (`NtSuspendProcess`) while rules are evaluated so high-risk activity can be caught early[cite: 2].
- **Deobfuscation & Weighted Rule Engine**: Normalizes Unicode forms (`FormKC`), strips backticks and string concatenation (`+`, `-join`), decodes byte arrays and `[char]` expressions, and decodes Base64 payloads before matching scoped regex rules across shells, LOLBins, script blocks, and known RAT binaries[cite: 2].
- **Parent-Child & Impersonation Checks**: Flags suspicious process ancestry (such as web servers, Office apps, or browsers spawning shells) as well as system-named binaries executing outside `System32` / `SysWOW64` or lacking signatures[cite: 2].
- **PowerShell & Sysmon Telemetry**: Subscribes to PowerShell Script Block Logging (Event ID `4104`, reassembling multi-part script blocks) and Sysmon operational events (`1`, `8`, and `10`) for script and cross-process injection visibility[cite: 2].
- **Follow-Up Egress & Module Tracking**: Tracks established IPv4 TCP connections and loaded modules in user-writable directories (`Temp`, `Downloads`, `AppData`, `ProgramData`, `Users\Public`) for processes that already accumulated suspicion scores, including missing `amsi.dll` checks on PowerShell processes[cite: 2].
- **Active Response & Containment**: Supports `DETECTION ONLY`, `DRY RUN`, and `ACTIVE RESPONSE` modes. When active response is enabled and thresholds are met, it can terminate offending process trees, quarantine unsigned non-system executables, and add Windows Firewall block rules for flagged remote IPs[cite: 2].
- **Hash-Chained Audit Logging & Allowlisting**: Writes structured CSV logs (`anti_rce_audit.csv`) linked via `prev_hash` and `entry_hash` SHA-256 chains, alongside posture snapshots (`posture.log`), self-integrity hash checks, and HMAC-protected allowlists (`path`, `hash`, and `pair` entries)[cite: 2].
- **Service, Persistence & OS Hardening Hooks**: Can run interactively, as a Windows service (`--service` / `--install-service`), or via startup/scheduled task options, and integrates with local hardening scripts (`PersonalHardening.ps1` / `OSHardening.ps1`)[cite: 2].

## Modes & Usage

Run from an elevated prompt when using active response, service installation, firewall blocking, or Script Block Logging configuration[cite: 2]:

- **Interactive Menu**: Launch with no flags to manage startup persistence, run posture/hardening checks, or start monitoring[cite: 2].
- **Monitoring Flags**: `--monitor`, `--active`, `--strict`, `--dry-run`, `--allow-critical-kill`, `--no-anim`[cite: 2].
- **Service & Allowlist Flags**: `--install-service`, `--uninstall-service`, `--service`, `--sign-allowlist`, `--reload-allowlist`, `--require-signed-allowlist`[cite: 2].
- **Hardening & Testing Flags**: `--harden`, `--harden-apply`, `--harden-whatif`, `--self-test`[cite: 2].

## Notes & Limitations

- Built for defensive monitoring, incident visibility, and host containment on Windows; tune allowlists and test in `DRY RUN` or `DETECTION ONLY` mode before enabling automatic termination or firewall blocks in production or active environments[cite: 2].
- Visibility into script blocks and cross-process injection depends on Windows logging configuration (such as PowerShell Script Block Logging) and whether Sysmon is installed[cite: 2].


Successful !!!!!!! 

by ShayTan | discord.gg/PdfdhD6rch

the tool is
Open sourcee
طيب خلينا نوضح لكم  شوي مثل ماتشوفون في الصوره الاداه تقول ان في كود باور شيل تنفذ عندي طيب لو كان هاذه الباور شيل مشفر الاداه راح تفكه وتحلله واذا كان خطير راح تمنعه شي اكيد هاذي مهمه الاداه و الشخص الي يحاول ينفذ عليك باور شيل ماراح يقدر او حتي اذا حاول يتصل بجهازك ماراح يقدر لان حمايه ال|ASR موجوده داخل الاداه
![صورة السجل](https://cdn.discordapp.com/attachments/1528814751872847947/1578153367606141019/image.png?ex=6b13295b&is=6b11d7db&hm=19c942845043db68a15cf4effe9eb70469a1b926dd3243fe6415624800875081&animated=true)

<img src="[https://cdn.discordapp.com/attachments/1557474397588033568/1577711178572898425/al.jpg?ex=6b118d89&is=6b103c09&hm=fc16cb728edb15d5361899a0a692e31ba42f9d6fe37a10568500bd49a72a9a2a&animated=true]
  (https://cdn.discordapp.com/attachments/1528814751872847947/1578153367606141019/image.png?ex=6b13295b&is=6b11d7db&hm=19c942845043db68a15cf4effe9eb70469a1b926dd3243fe6415624800875081&animated=true)" alt=""> 
<img src="[[https://cdn.discordapp.com/attachments/1557474397588033568/1577711178572898425/al.jpg?ex=6b118d89&is=6b103c09&hm=fc16cb728edb15d5361899a0a692e31ba42f9d6fe37a10568500bd49a72a9a2a&animated=true](https://discord.com/channels/@me/1528814751872847947/1577714776673358009)](https://cdn.discordapp.com/attachments/1557474397588033568/1577715484764274828/46cc446948000de5a7928a449a1903f8.jpg?ex=6b11918c&is=6b10400c&hm=cdcb8d08419e6b1f4407c0c64f82129932f6aca796eebd95e819bb0b45677057&animated=true)" alt="">
<img src="https://cdn.discordapp.com/attachments/1557474397588033568/1577711178572898425/al.jpg?ex=6b118d89&is=6b103c09&hm=fc16cb728edb15d5361899a0a692e31ba42f9d6fe37a10568500bd49a72a9a2a&animated=true" alt="وة">
