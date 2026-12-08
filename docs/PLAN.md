# Antivirus plan: from sketch to product

**Bottom line.** Reaching "top of the market" takes years and several teams. Treat it as where you're heading, not as your first target. Microsoft Defender is free and already scores at the top. In AV-TEST's Sept–Oct 2026 Windows test, 13 of 16 products scored 18/18, Defender among them (https://www.av-test.org/en/antivirus/home-windows/). To replace Defender as the main antivirus you need Microsoft Virus Initiative (MVI) membership. MVI in turn needs a shipping real-time product with a lab certification (full chain in §5). So the order is:
1. Build one thing measurably better than anyone else: your bait files, turned into a ransomware shield with rollback.
2. Ship it **alongside** Defender.
3. Get certified, then widen the product.

> **What one person can realistically ship:** in about 12–18 months, a well-tested ransomware shield with rollback that runs next to Defender. That is not a top-market antivirus. After Phase 2 you need a team and money, so Phase 2 ends in a go/no-go gate.

*Terms used below:*
- **minifilter:** a Windows driver that sees and can block file operations.
- **WFP:** Windows Filtering Platform, the network-filtering layer.
- **ELAM:** early-launch anti-malware driver, which checks other drivers at boot.
- **PPL:** protected process light, a process that malware can't kill or inject into.
- **WESP:** Windows Endpoint Security Platform, Microsoft's new OS-level monitoring for security products that run without their own driver.
- **HLK / WHCP:** Microsoft's driver test kit and its driver certification programme.
- **MOTW:** Mark-of-the-Web, the tag Windows puts on downloaded files.

---

## 1. Verdict on the sketch

**What's right.**
- You drew two independent layers: a gate before a file runs and a tripwire after. That beats relying on one magic check.
- Deception works. Elastic, Huntress and Sophos ship decoy files too.

**Change 1: your "fire wall" is a file scanner.** A firewall filters network traffic; on Windows that is WFP. Your gate intercepts file operations, which takes a minifilter (later WESP) plus a scan engine. Build the network layer as a separate component, and call the gate a **pre-execution verdict pipeline**.

**Change 2: "check COMPLETELY, even disassemble" can't be the core strategy.**
- **It's impossible in general.** No program can correctly classify every possible file (Cohen 1987: https://www.profsandhu.com/cs5323_s18/cohen-1987.pdf).
- **Packers and encryption hide the code.**
  - Virtualising protectors turn code into custom bytecode that disassembly can't read (https://arxiv.org/pdf/2112.11289).
  - Password-protected ZIPs, as QakBot and Emotet sent, can't be opened at all (https://www.menlosecurity.com/blog/an-anatomy-of-heat-attacks-used-by-qakbot-campaigns).
- **Some attacks have no malicious file.** Fileless attacks run in memory; "living off the land" attacks misuse Windows' own tools (https://learn.microsoft.com/en-us/defender-endpoint/malware/fileless-threats, https://lolbas-project.github.io/).
- **It's too slow.** Users notice a delay of about 0.1 s and lose their flow at about 1 s (https://www.nngroup.com/articles/website-response-times/). Test labs time file copies, app launches and installs (https://av-comparatives.org/performance-test-methodology/).
- **The file you scanned may not be the one that runs.** Attacks called Herpaderping, Ghosting and Doppelgänging change or hide the file between the scan and the launch. In 2021, Defender failed to catch Ghosting (https://www.elastic.co/blog/process-ghosting-a-new-executable-image-tampering-attack).
- **Deep parsing makes the scanner itself a target.** With CVE-2017-0290, an attacker got full system (SYSTEM) control just by getting Defender to scan a crafted file (https://nvd.nist.gov/vuln/detail/CVE-2017-0290).

**What replaces it: a tiered funnel.** Cheap checks decide most files, and only uncertain ones go on to expensive analysis. Defender works the same way (https://www.microsoft.com/security/blog/2019/06/24/inside-out-get-to-know-the-advanced-technologies-at-the-core-of-microsoft-defender-atp-next-generation-protection/).

| Tier | What | Time budget (my estimate) | Applies to |
|---|---|---|---|
| 0 | Cache of earlier verdicts (see notes below) | < 1 ms | every checked file open |
| 1 | File type, hash, digital signer, where the file came from, NSRL allowlist, how common the file is | ~1 ms | files not in the cache |
| 2 | Format parsers, YARA-X rules, TLSH similarity hash, a LightGBM model on EMBER-style features | median 10–50 ms, slowest 1% under 200 ms | unknown executables, scripts and documents |
| 3 | Static unpacking, disassembly of selected regions only (Zydis/capstone) | hard caps | packed or suspicious unknown files |
| 4 | Cloud reputation, ML and sandbox, holding the file until a verdict. Defender holds 10 s by default, 60 s at most (https://learn.microsoft.com/en-us/defender-endpoint/configure-cloud-block-timeout-period-microsoft-defender-antivirus) | seconds | unknown executables from the Internet or of unknown origin |
| 5 | Behaviour monitoring, AMSI telemetry, rollback | continuous | everything that runs |

Notes on the Tier 0 cache:
- Key each entry by file ID (FILE_ID_128), the file's change-journal number (USN) and the engine version.
- Your kernel driver sets a "dirty" flag on any write, writable memory mapping, size change or rename over the file. That flag invalidates the entry.
- **Never use timestamps** to detect changes: attackers can reset them.
- Keep the cache across reboots only together with the volume's USN journal ID, and drop everything if that ID changes. Don't keep a cache across reboots for FAT/exFAT or network drives.

Rules for the funnel:
- **Block only when it matters.** Make the user wait only when a program is about to run or a risky file is opened. Scan other written files after they are closed.
- **Make the run-or-block decision at the last moment.** That moment is when Windows maps the program into memory for execution (pre-`IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` with execute protection). Read the file through your own handle.
  - Refuse files that are pending deletion, inside a file-system transaction, or open for writing by another process.
  - Treat any later write to a file that backs a running program as tampering.
  - This shuts out Herpaderping, Ghosting and Doppelgänging.
- **Track where files came from yourself.** Don't rely on Mark-of-the-Web:
  - Files fetched with curl or BITS, or extracted by many archivers, never get it.
  - Attackers strip it.
  - Bugs that bypass it keep appearing, for example CVE-2024-21412.

  Instead:
  - Tag files written by browsers, mail and chat apps, and processes with recent network activity.
  - Keep the tags through copies and archive extraction.
  - Treat a rare, unsigned file of unknown origin as if it came from the Internet.
- **Cap every expensive step:** archive nesting depth, bytes extracted, number of files and time, modelled on ClamAV's limits.
- **A timeout means "unknown", never "clean".**
  - Never cache it.
  - Rescan the file in the background.
  - Watch the process more closely.
  - Treat a burst of timeouts as an attack.
- **Machine learning only escalates; it never decides alone.** Researchers flipped Cylance's model to "safe" just by appending strings from a game program (https://www.kb.cert.org/vuls/id/489481).

**Change 3: the bait files are your best idea. Engineer them properly.**

*Detecting tampering with a decoy*
- **Track decoys by file ID, not path.** Otherwise renaming the file first, or moving it out and back, slips past.
- **Grade the triggers.**
  - Strong triggers:
    - the decoy is overwritten with random-looking or format-breaking bytes;
    - a process maps the decoy into memory for writing, which is how LockFile and Maze encrypt (https://www.sophos.com/en-us/blog/lockfile-ransomwares-box-of-tricks-intermittent-encryption-and-evasion);
    - the decoy is encrypted with Windows' built-in file encryption (EFS).
  - Weak triggers: Explorer, sync or backup tools, git or robocopy delete, rename or move a decoy.
  - On a weak trigger, silently re-plant the decoy and act only on a second signal. Otherwise emptying the Recycle Bin would kill Explorer.
- **Block only at safe points in the driver:**
  - when a file is opened;
  - when a file is mapped into memory;
  - when a file is renamed or deleted;
  - on ordinary (non-paging) writes.

  Let the memory manager's own disk writes ("paging I/O") pass untouched, and never wait for your user-mode service on those paths: doing so deadlocks the system.

*Responding.* Speed matters: LockBit's median speed works out to about 280 files per second (calculated from https://www.splunk.com/en_us/blog/security/gone-in-52-seconds-and-42-minutes-a-comparative-analysis-of-ransomware-encryption-speed.html).
1. Refuse the operation on the decoy, inside the kernel.
2. Put the offending process in a kernel quarantine table, where all its writes are refused. Include its child processes and anything started from the same program file.
   - Key the table by the process object, not the process ID (IDs get reused).
   - Work out the family tree from `CreatingThreadId`, not the parent ID, which malware can forge.
   - Walk up the tree only as far as the first process you don't trust.
3. **Never kill** core Windows processes (System, csrss, wininit, services, lsass, svchost), Explorer, protected (PPL) processes, or your own service. Refuse their writes and raise an alert instead.
   - Sometimes lsass encrypts files on another program's behalf (EFS), or dllhost copies them (IFileOperation).
   - In those cases, block the program that asked, not the Windows process.
4. Then your user-mode service suspends the processes, saves a memory dump, kills the whole family and restores the files.
   - Kill the whole family because of what happened to RansomStopper: it killed only the worker process that touched a decoy, and the other workers kept encrypting.
   - Source: Han, Lin and Porter, SecureComm 2020 (https://doi.org/10.1007/978-3-030-63095-9_7; PDF https://par.nsf.gov/servlets/purl/10298966).
5. Also attach your driver to Windows' network-share layer (MUP). Then writes through `\\localhost\C$` or a network share are blamed on the local program that made them, not on the System process.

*Recovering files*
- **Keep your own backup.** Ransomware deletes Windows shadow copies (https://attack.mitre.org/techniques/T1490/). Some files get encrypted before anything detects the attack (https://www.elastic.co/security-labs/ransomware-in-the-honeypot-how-we-capture-keys).
- **Back up only the bytes about to change.** Before an untrusted program overwrites part of a file, save just that range. Large mailbox files (PST) and virtual disks (VHDX) then survive ransomware that encrypts only parts of files.
- **Give each process a quota, and block it when it runs out.** An untrusted program that exceeds its quota gets its writes refused; it never pushes older backups out.
- **Protect the backup store.** Reserve disk space for it, and let only your service open it.

*Making decoys convincing*
- **Use valid files.** Some Cerber variants skipped any folder that contained a broken image (https://cybereason.com/blog/cerber-ransomware-vaccine).
- **Avoid obvious patterns:** no `$` or `!` name prefixes, no "DoNotRemove" names, no dedicated decoy folder, no "one file of each type".
- **Create them as the user, not as SYSTEM.** Batches made by a system service give themselves away. Make decoys owned by the user with normal inherited permissions.
- **Plant them gradually** over days and rotate them.
- **Don't backdate timestamps.** NTFS keeps a second set of timestamps that can't be faked.
- **Generate names from a secret random seed** unique to each installation.
- **Place 2–4 per folder**, mostly visible.
- **Keep them out of** code repositories, program folders, AppData and OneDrive-synced folders.
  - With OneDrive's Known Folder Move, Desktop and Documents are synced folders.
  - Use drive roots, `C:\Users\<user>` and other drives instead.
  - Inside synced folders, rely on the content checks and the backup.

*How decoys get evaded*
- **Decoy spotting.** Han et al. found commercial decoy folders with two simple rules, and classified decoy file names with 98.3% recall.
- **Random file order.** With 10,000 real files and 20 decoys, ransomware encrypts about 476 real files before it first hits a decoy. At LockBit speed that takes under 2 s.
- **Attacks below the file level:**
  - whole-disk encryption with BitLocker, as ShrinkLocker does;
  - encryption with EFS, which got past ESET, Kaspersky and Defender (https://www.darkreading.com/risk/new-ransomware-tactic-shows-how-windows-efs-can-aid-attackers);
  - writing directly to the raw disk.
- **Disabling your protection first** (see Phase 2a), or stealing data without encrypting anything.

So decoys are **one** high-confidence trigger among several. The others are:
- a file's type changing (its magic bytes no longer match);
- random-looking data in each chunk written;
- a high rate of renames;
- ransom notes appearing;
- EFS encryption of protected files (back them up first);
- BitLocker being switched on by an untrusted program (watch BitLocker and WMI events);
- untrusted programs opening a whole drive for writing;
- shadow-copy deletion, watched as behaviour (WMI, VSS events, shadow-storage resizes), not only as blocked command lines.

Raw-disk writes to `\\.\PhysicalDriveN` bypass file-system filters entirely. For now, detect them from process activity; blocking them needs a lower-level driver later.

---

## 2. Target architecture

```
          +---------------------- Cloud backend ---------------------+
          | reputation | ML | sandbox | FP triage | ringed signed    |
          | content delivery + kill switch                           |
          +-----------------------------^----------------------------+
USER      | UI (C#; solo: CLI + toasts) <-pipe, no paths-> Service   |
MODE      | Service (Rust, SYSTEM): verdict cache | behaviour engine |
          |   canary mgr | backup store | updater | file ops by handle|
          | Scan workers (Rust, AppContainer): parsers, YARA-X, ML,  |
          |   unpackers, disassembly                                 |
          | AMSI provider | WFP rules | ETW readers                  |
          +-----------------------------^----------------------------+
            filter port: SYSTEM-only, 1 client, signer-checked,
            fixed-size versioned messages, timeout = "unknown"
KERNEL    +-----------------------------v----------------------------+
          | Minifilter (C, AV altitude 320000-329999, also on MUP):  |
          |   exec gate | tripwire | quarantine | COW | dirty flags  |
          |   NO FILE PARSING.  Boot-crash counter -> pass-through   |
          | Ob/Ps/Cm callbacks: self-protection, process ancestry    |
          | Later: WESP replaces most of this on Windows 11          |
          +----------------------------------------------------------+
```

| Component | Mode and language | What it detects or does | Phase |
|---|---|---|---|
| Minifilter | Kernel, C, built from Microsoft's `avscan` sample (https://github.com/microsoft/Windows-driver-samples/tree/main/filesys/miniFilter) | Pre-execution gate, decoy tripwire, quarantine table, backup capture | 2a |
| Process, handle and registry callbacks | Kernel, C | Protect your service and registry keys; track process families; alert on reads of the Windows password process (lsass) | 2a, 3 |
| Service and scan workers | User mode (service runs as SYSTEM; workers sandboxed), Rust | Engine, decoys, backup, updates; file parsing, YARA-X, ML | 1 |
| ETW event readers | User mode, Rust | File and process events from Windows. They arrive after the fact, can be dropped under load, and can't block anything | 1 |
| AMSI provider | Signed DLL loaded into script hosts | Scripts and Office macros after de-obfuscation (https://learn.microsoft.com/en-us/windows/win32/amsi/dev-audience) | 3 |
| Network | User-mode WFP block rules, Rust | Blocking per app, spotting regular "beacon" traffic to attackers | 3 |
| Cloud | Server, any language | Reputation, ML, sandbox, false-positive triage, staged update delivery | 3 |
| WESP client / ELAM driver | User mode / kernel | WESP on Windows 11, which also provides protected-process status and early-boot monitoring; an ELAM driver only for Windows Server and older Windows | 5 |

Treat AMSI as best effort. It runs inside the attacker's own script process, so they can patch it out. Also flag script hosts that run scripts without loading amsi.dll.

**The kernel-driver question.** CrowdStrike's July 2024 outage came from a content update, not a code change. The kernel component expected 21 input fields, got 20, read past the end of its data and crashed about 8.5M PCs (https://crowdstrike.com/wp-content/uploads/2024/08/Channel-File-291-Incident-Root-Cause-Analysis-08.06.2024.pdf). Microsoft responded in three ways:
- **Updates.** MVI 3.0, effective 1 April 2025, requires gradual, ringed and monitored updates (https://blogs.windows.com/windowsexperience/2025/06/26/the-windows-resiliency-initiative-building-resilience-for-a-future-ready-enterprise/).
- **Drivers.** Third-party kernel drivers are still supported, but with a higher signing bar (https://blogs.windows.com/windowsexperience/2025/11/18/preparing-for-whats-next-windows-security-and-resiliency-innovations-help-organizations-mitigate-risks-recover-faster-and-prepare-for-the-era-of-ai/). Default trust for older cross-signed drivers was removed starting April 2026 (https://techcommunity.microsoft.com/blog/windows-itpro-blog/advancing-windows-driver-security-removing-trust-for-the-cross-signed-driver-pro/4504818).
- **WESP.** It shipped with the October 2026 Windows 11 updates (builds 26200.9818 and 26300.9818), and its API is still labelled preview (https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-api-overview).
  - It lets a security product see file, process, thread, registry, handle, volume and boot-driver events from user mode.
  - It also offers early-boot monitoring and protected-process status "without requiring an ELAM driver" (https://learn.microsoft.com/en-us/windows/win32/wesp/windows-endpoint-security-platform-portal).

**You can't use WESP yet.**
- It is open only to MVI members whose software is signed through Azure Artifact Signing, with a WESP-specific certificate profile.
- It has no network events.
- It runs on Windows 11 only, not Windows Server.
- **Unverified:** how fast its blocking is, and when vendors outside MVI will get access.

**WESP also works differently from a minifilter.**
- You hand Windows' own driver (`wesp.sys`) a set of rules and value lists, and it blocks or allows operations by itself.
- Notifications reach you asynchronously.
- Saved rules keep working while your service is disconnected.
- When its event queue is full, new events are dropped.
- Microsoft's overview describes no way for the OS to pause and ask your service for a verdict.

**Decision:**
- **Write your own minifilter for your first real-time blocking, in C.**
  - You can't join MVI without a shipping product, and you can't use WESP without MVI.
  - Microsoft's Rust driver kit is "not yet recommended for production use" (https://github.com/microsoft/windows-drivers-rs).
- **Design the engine around data pushed down into the kernel:**
  - allow and block lists;
  - decoy file IDs;
  - "tainted process" marks;
  - background event reporting that counts dropped events.

  Ask the user-mode service synchronously only for the pre-execution gate. This design moves over to WESP's rules and lists later.
- **Treat data sent to the kernel as untrusted input.** Use fixed-size, versioned, length-checked messages with a kill-switch field, and fuzz the code that reads them.
- **Add a boot-loop breaker.**
  - The driver counts boots, and the counter resets after a few minutes of healthy running.
  - After 2 boots that crash, the driver loads in pass-through mode and reports the problem.
- **Keep an HLK-certified driver for Windows Server**, which has no WESP.

---

## 3. Phased roadmap

**Assumptions:**
- Solo means an experienced Rust and C programmer with no kernel background.
- Add 2–3 months to learn kernel work: the book *Windows Internals* 7th ed., Microsoft's minifilter samples, and practice with the WinDbg debugger.
- For a true beginner, roughly double everything.
- "Team" means 3–5 engineers, one with Windows kernel experience.
- All effort figures are my estimates.

| Phase | Solo | Team | Total time so far, solo |
|---|---|---|---|
| 0 Lab | 3–6 weeks | 2 weeks | ~1.5 months |
| 1 Engine and decoy prototype | 3–4 months | 6–8 weeks | ~5 months |
| 2a Kernel tripwire | 3–4 months plus learning time | 2 months | ~10–11 months |
| 2b Backup and closed beta | 3–4 months | 6–8 weeks | ~14–15 months |
| **Go/no-go gate** | | | |
| 3 Full real-time protection | needs a team | 6–12 months | |
| 4 Certification | | 6–12 months, 5–15 people | |
| 5 MVI and market | | 12+ months, 15–50+ people | |

**Phase 0: Lab and foundations.**
- *Goal:* a safe lab and the tools to measure everything later.
- *Deliverables:*
  - a debugging VM (see §7);
  - a fuzzing setup in WSL2;
  - a harmless ransomware simulator that runs only if a marker file is present and uses a fixed key;
  - a list (manifest) of known-clean test files;
  - a performance test.
- *Exit criteria:*
  - The simulator's 3 modes run: encrypt in place; move out and back; write a new copy and delete the original.
  - One fuzz target runs for 1 hour every night.
  - The clean-file list is saved, with counts per file type.
  - Baseline timings exist with Defender's real-time protection off (call this B) and on (D), for first and repeat runs.

**Phase 1: User-mode engine and decoy prototype.**
- *Goal:* a working engine, and a measurement of how many files you lose without a driver.
- *Deliverables:*
  - an on-demand scanner covering Tiers 0–2, with a pure-Rust PE parser such as `goblin` or `object`, YARA-X, the NSRL allowlist and the verdict cache;
  - sandboxed scan workers;
  - a decoy generator;
  - a decoy monitor using ETW that suspends the offending process tree;
  - a command-line tool with Windows notifications instead of a full UI.
- *Exit criteria:*
  - Every parser fuzzed for at least 24 CPU-hours with 0 crashes.
  - 0 false positives on at least 100,000 unique clean files, including at least 20,000 programs.
  - Repeat scans at least 10× faster than first scans.
  - The simulator caught in every run, with files lost recorded both with Defender on and off. Expect hundreds; that number is what justifies Phase 2.
  - **Company registered** in a country where Artifact Signing serves organisations, and an EV certificate ordered.

**Phase 2a: Kernel tripwire, the differentiator.**
- *Goal:* stop ransomware fast without breaking Windows.
- *Deliverables:*
  - the minifilter with graded triggers, blocking only at safe points, the quarantine table, the never-kill list and MUP attachment;
  - at least 2 triggers that don't need decoys (file-type change, random-looking data);
  - EFS, BitLocker and whole-drive-write triggers;
  - the boot-loop breaker;
  - a signed update channel with 3 rings (your VMs, then about 10 volunteer testers, then everyone) and a remote off switch.
- *Minimal self-protection.* Ransomware gangs disable security tools before they encrypt, so your driver must:
  - refuse to be unloaded or detached, except through your own signed updates (`STATUS_FLT_DO_NOT_DETACH`);
  - remove the rights to kill, suspend or inject code from any handle to your service (`ObRegisterCallbacks`);
  - protect your registry keys (`CmRegisterCallbackEx`);
  - register to load in Safe Mode, because Snatch ransomware reboots into Safe Mode (https://www.sophos.com/en-us/blog/snatch-ransomware-reboots-pcs-into-safe-mode-to-bypass-protection);
  - alert on changes that force a Safe Mode boot, and on new Windows code-integrity policy files, which attackers drop to block security drivers (https://truesec.com/hub/blog/new-wdac-exploit-technique-leveraging-policies-to-disable-edrs-and-evade-detection);
  - check from the kernel that your service is still responding, and switch to a strict kernel-only mode if it freezes (the EDR-Freeze tool suspends security software: https://www.bleepingcomputer.com/news/security/new-edr-freeze-tool-uses-windows-wer-to-suspend-security-software/).
- *Simulator version 2* adds these modes:
  - one process per file, slow pacing, and partial encryption;
  - memory-mapped writes;
  - random and smallest-first order;
  - a decoy-spotting classifier using names, owners, file-ID patterns and timestamps;
  - a forged parent process, code injected into Explorer, and launches through WMI and scheduled tasks;
  - copying through Windows' file-copy service (IFileOperation), and writing through `\\localhost\C$`;
  - EFS, BitLocker and whole-drive writes;
  - each self-protection attack above.
- *Exit criteria:*
  - **Stopped**, defined as: every simulator process dead within 5 s of the first trigger, at most N files changed per mode (record N for each mode), and the desktop still usable.
  - **0 false alerts** over a 2-week normal workload:
    - Office saves, archive extraction, git clone, clean and checkout, and builds;
    - OneDrive and Dropbox sync, including "Free up space";
    - Storage Sense, `robocopy /MIR`, uninstallers, emptying the Recycle Bin;
    - 50 scripted folder moves and deletes.
  - **Stable driver:**
    - 72 hours under Microsoft's Driver Verifier stress tool with 0 crashes, including its I/O, low-memory, deadlock and filter checks;
    - Microsoft's required CodeQL driver checks pass;
    - it works with Secure Boot and Memory Integrity switched on.
  - **Recoverable:** a deliberately crashing driver build returns to a usable desktop within 2 reboots with no manual steps, and an uninstall script works from the Windows recovery environment.

**Phase 2b: Backup and closed beta.**
- *Goal:* almost no files that can't be recovered.
- *Deliverables:*
  - byte-range backup with quotas and reserved space;
  - file restore;
  - a one-command diagnostics bundle;
  - an issue tracker with a "false alarm" template, and a promise to answer within 2 business days;
  - an official driver altitude, requested at least 6 weeks before your first outside tester. Email fsfcomm@microsoft.com and allow 30 business days; Microsoft assigns altitudes only to shipping products (https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/minifilter-altitude-request);
  - attestation-signed builds for named volunteer testers only. Warn them to expect Windows SmartScreen prompts, since an EV certificate no longer avoids them (https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation).
- *Exit criteria:*
  - At least 99% of touched files restored byte-identical, with any unrecoverable files counted separately.
  - Large-file, quota-exhaustion and disk-full simulator modes pass.
  - The EU Cyber Resilience Act basics are in place before any EU release (see §5).

**Go/no-go gate.**
- *Continue only with evidence*, such as:
  - 3–5 pilots with IT providers that manage small businesses (MSPs), with written intent to pay;
  - users paying for a rollback tier;
  - funding.
- *Decide whether to build or license a detection engine:*
  - Ask 2–3 engine vendors for OEM terms. Bitdefender and Avira are widely reported to license their engines; terms for a tiny vendor are unverified.
  - Ask MVI how a licensed engine fits its requirement that you are "responsible for both developing and distributing updates … that address compatibility with Windows".
  - If you license, drop the in-house ML and cloud reputation work from Phase 3.

**Phase 3: Full real-time protection (team).**
- *Deliverables:*
  - the pre-execution gate with tamper checks;
  - scanning of files after they are written and closed;
  - origin tracking;
  - the AMSI provider;
  - 50–100 behaviour rules, including credential theft;
  - full self-protection;
  - network blocking through WFP;
  - either a licensed engine or a LightGBM model trained on EMBER2024 (https://arxiv.org/abs/2506.05074). If you train your own, the features your product computes must match the EMBER extractor's on at least 10,000 files;
  - cloud reputation;
  - staged update delivery with a kill switch;
  - a malware-sample pipeline (legal sign-off, licensed feeds, first-seen dates) in a dedicated malware lab (see §5);
  - an HLK test lab and a WHCP certification submission;
  - at least 2 people on call before any business customer;
  - an industry track record: join the anti-malware testing body AMTSO, get OPSWAT certification, give a conference talk.
- *Exit criteria:*
  - **Performance:** for each task, (Y − D) / B ≤ X%, where Y is the time with Defender plus your product. Take the median of 10 runs, first and repeat runs. Time with hyperfine, and use Windows Performance Recorder/Analyzer to see where the time goes.
  - **ML:** detection rate measured at false-positive rates of 1 in 1,000 and 1 in 10,000, on the latest 3 months of samples kept out of training.
  - **False positives:** for the whole system, after allowlist, signer, prevalence and cloud checks, below the level where lab awards drop.
  - **Tampering:** public proofs of concept of Herpaderping, Ghosting and Doppelgänging blocked, tested in VMs only.
  - **Updates:** a rehearsed bad update is halted automatically at the 1% ring and rolled back in under 1 hour.
  - **Signing:** the WHCP-signed driver loads on Windows 11 and Windows Server 2022/2025 with Memory Integrity on.

**Phase 4: Certification and launch.**
- *Deliverables:*
  - lab quotes from AV-Comparatives and AV-TEST (prices aren't published);
  - a chosen route to Cyber Resilience Act conformity;
  - public false-positive reporting.
- *Exit criteria:*
  - One certification on MVI's list, for example AV-TEST's 97% MVI test or AV-Comparatives Approved.
  - At most 10 false positives in that lab's clean-file set; above about 10, AV-Comparatives awards drop.

**Phase 5: MVI and market.**
- *Deliverables:*
  - the MVI application;
  - the WESP backend;
  - an ELAM driver certified through HLK, only for Windows Server and older Windows;
  - a management console for MSPs;
  - later, Linux (fanotify) and macOS.
- *Exit criteria:*
  - MVI accepted.
  - Windows Security Center shows your product on a clean Windows 11 install.
  - Your service runs as a protected process.
  - The WESP backend passes the same tests as the minifilter.

**Budget items (get quotes during Phase 2):**
- EV certificate, with a hardware token or cloud key storage;
- Artifact Signing, from $9.99/month according to Microsoft's SmartScreen page;
- HLK test hardware;
- hosting;
- malware-sample feeds;
- lab test fees;
- a lawyer;
- liability insurance.

---

## 4. Differentiation strategy

- **Don't compete on detection rate.** In AV-Comparatives' March 2026 test, protection ranged from 99.09% to 99.98%. False alarms decided the awards: two products with 99.98% were marked down for 19 false alarms each (https://www.av-comparatives.org/wp-content/uploads/2026/04/avc_mpt_202603.pdf).
- **Win on files lost to ransomware.**
  - Defender's Controlled Folder Access is an allowlist and has no rollback (https://learn.microsoft.com/en-us/defender-endpoint/controlled-folder-access-configure).
  - SentinelOne-based rollback depends on shadow copies taken every 4 hours (https://www.sonicwall.com/support/knowledge-base/180614060954053/).
  - Publish your files-lost numbers for every evasion mode.
- **Have fewer false positives, openly.** Publish your rules and handle false-positive reports fast.
- **Catch infostealers with decoys.** This is a design idea; I found no published evaluation.
  - Plant a decoy Chrome profile that Chrome's settings file (Local State) doesn't list, plus decoy crypto-wallet folders.
  - Real Chrome should never open an unlisted profile; check this in Phase 1. If it holds, alert on **any** program that reads the decoys, including chrome.exe.
  - Watch chrome.exe too, because stealers inject into Chrome or control it remotely (`--remote-debugging-port`) to get past its App-Bound Encryption (https://www.elastic.co/security-labs/katz-and-mouse-game).
  - Allow readers only by signer plus protection level, for example Defender's engine (MsMpEng) running as a protected process.
  - Also alert when Chrome's App-Bound Encryption policy (`ApplicationBoundEncryptionEnabled`) is set to 0, and when Chrome starts headless or with remote debugging.
- **Complement Defender instead of replacing it.** Malwarebytes and Huntress grew that way. Huntress sells through MSPs and passed $250M in annual recurring revenue (https://www.huntress.com/press-release/huntress-surpasses-250-million-in-arr).
- **Be privacy-first.** Collect metadata only, keep sample upload opt-in, and host in the EU. 17% of people without real-time antivirus say they have security concerns about antivirus itself (https://www.security.org/antivirus/antivirus-consumer-report-annual/).
- **Keep overhead low.** Defender is mid-range on performance, and its offline detection was 89.2% against 98.6% for the best product (https://av-comparatives.org/is-microsoft-defender-enough/).

---

## 5. Non-obvious requirements and risks

**The platform access chain.** This is the only place the full order is spelled out:
1. **A registered company.** EV certificates normally go to organisations. Some certificate authorities reportedly offer EV to sole proprietors; this is unverified, so ask.
2. **An EV certificate, then a Microsoft Partner Center hardware account.** EV is required even for attestation signing.
3. **A commercial product** with real-time protection.
4. **A lab certification** within the last 12 months, renewed every year.
5. **An industry reputation:** conference talks, membership of industry bodies, or reviews by AV-Comparatives, OPSWAT or Gartner.
6. **Azure Artifact Signing for everything you ship.**
   - Organisations qualify in the US, Canada, the EU, the UK, Australia, New Zealand, Japan, South Korea, Singapore, Switzerland, Norway and Israel.
   - Individuals qualify only in the US and Canada (https://learn.microsoft.com/en-us/azure/artifact-signing/quickstart).
   - WESP needs a certificate profile of the WESP program type.
7. **MVI's NDA and programme licence.** Applications are reviewed monthly, and acceptance isn't guaranteed (https://learn.microsoft.com/en-us/defender-xdr/virus-initiative-criteria).
8. **Only then:** protected-process status, Windows Security Center registration and WESP.

**Driver signing** (https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings).
- Microsoft calls attestation signing "for testing purposes only". Attestation-signed drivers:
  - are not Windows Certified;
  - can't be sent to ordinary users through Windows Update;
  - are rejected by Windows Server 2016 and later;
  - lack the signature attributes an ELAM driver needs.
- **Preproduction signing** lets you test with Secure Boot and Memory Integrity on, and supports ELAM. Microsoft offers it to partners; whether a tiny vendor can get it is unverified.
- Ship publicly only WHCP/HLK-signed drivers.
- **Memory Integrity compatibility is mandatory.** Microsoft is switching Memory Integrity (HVCI) on for more Windows 11 PCs from October 2026 (https://www.helpnetsecurity.com/2026/09/03/windows-memory-integrity-update/), and incompatible drivers are blocked.

**False positives are your main quality metric.**
- AV-TEST copies more than 1.5M clean files when testing.
- NSRL lists "known" files, not "good" ones; it includes hacking tools.
- Static ML learns to flag packed files, which hits legitimate packed installers.
- Run a false-positive regression on every update.
- Other antivirus products will flag *your* software:
  - submit every release to Microsoft as a software developer (https://www.microsoft.com/en-us/wdsi/filesubmission);
  - check each release on VirusTotal;
  - keep quarantined files encrypted.

**Safe updates, from Phase 2a.**
- Sign code and content separately.
- Validate new content in the exact parser you ship, and bounds-check everything.
- Roll out in rings: internal, 1%, 10%, 50%, 100%. Halt automatically on crashes or false-positive spikes.
- Fall back to the last known good content automatically, and keep a global kill switch.
- Send driver code through the same rings.

**Your service is attack surface too, not just the parsers.**
- Your service runs as SYSTEM and moves, deletes and restores files in folders users control. Attackers abuse junctions, symbolic links and file-lock (oplock) races to turn that into full system control. RACK911 found this flaw in 28 antivirus products (https://rack911labs.ca/research/exploiting-almost-every-antivirus-software/). To prevent it:
  - Work on file handles, not paths: open with `FILE_FLAG_OPEN_REPARSE_POINT` or by file ID, check the final path, and reject any parent folder that is a link.
  - Act as the user, not as SYSTEM, when restoring files and creating decoys.
  - Never accept a file path from the UI.
  - Test with James Forshaw's symboliclink-testing-tools.

**Self-protection.**
- ESET counted about 90 tools built to kill security software. 54 of them abuse 35 vulnerable signed drivers, some of which belong to antivirus vendors (https://www.eset.com/blog/en/research/edr-killers-explained-beyond-the-drivers).
- Your driver must never offer a generic "kill process" or "read/write memory" command, or it becomes the next one.
- A frozen service sends no heartbeat, so check that it is alive from the kernel and from the cloud.

**Compatibility.**
- Dev Drive attaches only filters in the antivirus altitude range by default.
- Filters can deadlock OneDrive's on-demand files. Don't scan cloud placeholder files (`FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`) until a user program actually downloads them.
- Defender stays active until you register with Security Center.

**Licences.**
- Don't put libclamav, ssdeep or the Unicorn emulator (GPL-type licences) into closed-source code.
- Elastic's published rules are under the Elastic License 2.0, which is not open source.
- The free VirusTotal API is for non-commercial use only.

**The malware lab and the law.**
- Your development VMs never hold live malware.
- Before working with real samples in Phase 3, set up a separate lab:
  - separate hardware with no personal accounts on it;
  - an air gap or an isolated network with fake Internet (INetSim or FakeNet-NG);
  - samples kept in encrypted archives;
  - only hashes and logs leave the lab;
  - a snapshot restore after every run.
- EMBER2024 ships features and labels, not the files themselves, and SOREL's files are disarmed so they can't run. Both are fine for comparing ML models, but not for testing the whole pipeline.
- MalwareBazaar needs an API key, and commercial use may need a paid plan.
- Owning malware can be an offence depending on where you live (for example Germany's §202c StGB and the UK Computer Misuse Act s.3A). Get legal clearance first. This is not legal advice.

**Privacy and the EU Cyber Resilience Act (CRA).**
- **Privacy.**
  - Under GDPR, security processing can rest on "legitimate interest" (Recital 49), but it must stay proportionate.
  - Avast was fined CZK 351M in Czechia and $16.5M by the US FTC over browsing data.
  - Never upload user documents to public scanners.
- **The CRA classes antivirus as an "important" Class I product** (https://eur-lex.europa.eu/eli/reg_impl/2025/2392/oj/eng).
  - Its duty to report actively exploited vulnerabilities **already applies**, since 11 Sep 2026. It covers products sold or monetised in the EU, betas included.
  - All other requirements apply from 11 Dec 2027.
- **Before any such EU release, have:**
  - a vulnerability disclosure policy and a security.txt file;
  - a procedure for sending an early warning within 24 hours;
  - a software bill of materials (SBOM) for each release.
- **Certification.** You can only self-assess a Class I product if you apply the harmonised standards. Otherwise an outside assessment body (a notified body) must be involved.
- **Ask a lawyer** whether a free open-source tripwire falls under the CRA. This is not legal advice.

---

## 6. Decisions you need to make

| Question | Recommended default |
|---|---|
| Goal | Be best at stopping ransomware and rolling files back, alongside Defender |
| Audience | Windows 11 power users first, then small businesses through MSPs |
| Business model | A paid rollback tier or MSP pilots, tested at the go/no-go gate |
| Company and country | Register before Phase 2, in a country where Artifact Signing serves organisations |
| Open source? | Open-source the driver, event framework and test harness (Apache-2.0). Keep decoy placement and naming, and the per-install seed, closed |
| Kernel driver | Phase 2a, minimal and in C; move to WESP on Windows 11 after MVI; keep a driver for Windows Server |
| Own or licensed engine | Decide at the go/no-go gate; build only your niche yourself |
| What to do when a check times out | Allow it as "unknown" and monitor closely. But block rare, unsigned programs from the Internet or of unknown origin, with a user override, for consumers too |
| Telemetry | Metadata only, opt-in sample upload, EU hosting |
| Platforms | Windows 11 x64 first, test on ARM64; Linux later |

---

## 7. First 2 weeks

1. **Day 1–2: build the lab.**
   - Create a Generation 2 Hyper-V VM with a virtual TPM from the Windows 11 ISO, install Windows, and take a checkpoint.
   - In the VM only, never on your own PC: turn off Secure Boot (`Set-VMFirmware -EnableSecureBoot Off`), then enable kernel debugging and test signing (`bcdedit /debug on`, `bcdedit /set testsigning on`).
   - Debug the kernel over a virtual COM port mapped to a named pipe (`Set-VMComPort`). Then you can remove the VM's network adapter after setup. Microsoft's network-debugging guide assumes the VM is on your real network (https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/setting-up-network-debugging-of-a-virtual-machine-host).
   - Turn off Enhanced Session (`Set-VMHost -EnableEnhancedSessionMode $false`), which shares your clipboard and drives with the VM, and turn off guest services.
   - Copy builds into the VM with PowerShell Direct (`Copy-Item -ToSession`).
2. **Day 2: install the toolchain.**
   - Rust stable, for the Windows builds.
   - WSL2 Ubuntu with nightly Rust, for cargo-fuzz, which runs only on Unix-like systems and needs nightly (https://github.com/rust-fuzz/cargo-fuzz).
   - Visual Studio with the Windows SDK, and Sysinternals Procmon.
   - The Windows Driver Kit can wait until Phase 2.
3. **Day 3–4: write the simulator.** It refuses to run without the marker file, uses a fixed key and has the 3 modes. Han et al.'s was under 100 lines of Python.
4. **Day 4–5: build the clean-file collection.**
   - Sources:
     - Windows install images (install.wim) from several Windows 11 releases;
     - the most popular winget packages, installed in throwaway VMs;
     - developer toolchains;
     - Office and LibreOffice documents;
     - old and packed installers (Inno, NSIS, UPX).
   - Remove duplicates by SHA-256 and count files per type.
   - NSRL (https://www.nist.gov/itl/ssd/software-quality-group/national-software-reference-library-nsrl) gives you hashes only, not files.
5. **Day 5–8: scanner v0.** Walk folders, compute SHA-256, parse programs with `goblin` or `object`, run a few YARA-X rules you write yourself, output JSON, and cache verdicts by file ID. Fuzz the parser in WSL2 from the first day.
6. **Day 8–11: decoy monitor v0.**
   - Create valid docx, xlsx, pdf and jpg decoys as your own user, with names and sizes based on each folder's existing files.
   - Watch them with the Microsoft-Windows-Kernel-File and Kernel-Process ETW event sources, to see which process touched them, and suspend that process tree.
   - Run the simulator twice: once with Defender on, and once with it off. To turn it off, disable Tamper Protection, then run `Set-MpPreference -DisableRealtimeMonitoring $true -DisableBehaviorMonitoring $true`, or exclude the test folder.
   - Record files lost and whether Defender or your monitor acted first. That number is what your kernel shield must beat.
7. **Day 11–12: performance test.**
   - Script file copies, 7-zip packing and unpacking, a silent install and app launches, for first and repeat runs.
   - Time them with hyperfine or Measure-Command, and use Windows Performance Recorder/Analyzer to see where the time goes.
   - `New-MpPerformanceRecording` records only Defender's own scans, so use it only to explain Defender's share (https://learn.microsoft.com/en-us/defender-endpoint/performance-analyzer-reference).
8. **Day 13: read.**
   - Microsoft's `avscan` and `AmsiProvider` samples;
   - the CrowdStrike root-cause report;
   - Elastic's decoy-file post;
   - Han et al.'s paper;
   - the MVI criteria;
   - the WESP overview.
9. **Day 14: paperwork.**
   - Check company-formation options and Artifact Signing eligibility for your country.
   - Get EV certificate quotes from 2 certificate authorities, comparing hardware token against cloud key storage, and asking about sole-proprietor rules.
   - Start the budget list from §3.
   - Don't request a driver altitude yet.
