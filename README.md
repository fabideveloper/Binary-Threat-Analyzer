# BTA: Binary Threat Analyzer

[![Build](https://github.com/fabideveloper/Binary-Threat-Analyzer/actions/workflows/build.yml/badge.svg)](https://github.com/fabideveloper/Binary-Threat-Analyzer/actions/workflows/build.yml)

An open-source antivirus for Windows, written in Rust. Its focus is ransomware: BTA hides bait files among your own, watches every program on the PC through Windows' own event tracing, and freezes a program the moment it attacks.

> **Early development.** BTA runs next to Microsoft Defender, not instead of it. It starts in **developer mode**, where it only says what it would do and changes nothing on your PC.

## What it does

- **Live watch.** Every program that starts, every file and folder that is created, renamed or deleted, and every startup or protection setting that changes, each shown with the program that did it.
- **Ransomware shield.** Valid-looking bait documents, spreadsheets, PDFs and pictures, planted where ransomware looks first. Each PC gets different names and contents, generated from a secret key. BTA tracks the bait by NTFS file ID, so renaming or moving a file doesn't lose it. When a program scrambles, encrypts or marks a bait file, BTA pauses that program and everything it started. A built-in test lets a harmless stand-in loose on fake files and times how fast BTA reacts.
- **Behaviour rules.** 24 rules for what malware does and normal programs don't (see below). Each alert explains in plain words what happened and which program did it.
- **Scanner.** YARA-X rules, lists of known malware hashes, digital signature checks, and a look inside archives and Office macros.
- **File inspector.** For any program file: its sections and their entropy, the Windows functions it imports, readable strings, a hex view and a disassembly of its entry point.
- **Self-protection.** The service keeps its own copy of the protection settings, where only administrators can change them. Switching protection off needs the Windows administrator prompt. Programs that tamper with BTA's settings, or kill its service, set off an alert.
- **Search.** One query language for every search box, such as `signedby:microsoft`, `size>1gb`, `ext:exe in:downloads`.

### Behaviour rules

| Area | Rules |
|---|---|
| Ransomware | B01 bait file attacked · B02 mass renames to an unknown extension · B03 ransom notes in many folders · B04 backups or recovery destroyed |
| Defence evasion | B05 security protection switched off · B06 event logs wiped · B24 BTA's protection stopped |
| Persistence | B07 unknown program set to start with Windows · B08 document, browser or script set a startup entry · B09 logon or program-launch hook changed · B10 service runs from a user folder · B11 scheduled task runs a script or user-folder program |
| Credential theft | B12 browser passwords or cookies copied · B13 browser started for remote control · B14 attempt to dump Windows passwords |
| Initial access | B15 Office started a shell or script · B16 browser started a shell or script · B17 downloaded script run · B18 document or script launched an unsigned program · B19 hidden or download-and-run PowerShell · B20 command pasted into the Run box · B21 Windows tool used to download a payload · B22 Windows tool runs a web or inline script |
| Privilege escalation | B23 administrator rights taken without the UAC prompt |

## How it fits together

```
 BTA.exe (your account)                         bta-service.exe (administrator or SYSTEM)
 ┌───────────────────────────┐   named pipe    ┌──────────────────────────────────────────┐
 │ Tauri app, UI in ui/      │◄──────────────► │ ETW: process, file and registry events   │
 │ scans, file inspector,    │ \\.\pipe\       │ NTFS change journal: renames, bait writes│
 │ search, quarantine        │   bta-service   │ behaviour rules, ransomware shield       │
 └─────────────┬─────────────┘                 └───────────────────┬──────────────────────┘
               └──────────────── engine (YARA-X scanner) ──────────┘
```

| Folder | What it is |
|---|---|
| `desktop/` | The app, `BTA.exe` (Tauri 2). Reads the PC directly and talks to the service. |
| `ui/` | The app's interface: plain HTML, CSS and JavaScript, no framework. |
| `service/` | `bta-service.exe`: event tracing, behaviour rules, the ransomware shield. |
| `engine/` | The scanner shared by the app, the service and the CLI. |
| `protocol/` | The messages the app and the service exchange. |
| `ipc/` | The named pipe between them, with its access checks and the UAC launcher. |
| `cli/` | `bta-cli.exe`: updates threat data and scans from a terminal. |
| `sim/` | `bta-sim.exe`: a harmless ransomware stand-in for the shield test. |
| `docs/PLAN.md` | Architecture, roadmap and research. |

## Building

You need Windows 10 or 11 (x64), [Rust](https://rustup.rs) stable, and the Visual Studio C++ build tools that Rust on Windows uses.

```powershell
cargo build --release --workspace
cargo test --workspace
```

The programs end up in `target\release`. Keep them together in one folder, because the app looks for `bta-service.exe` and `bta-sim.exe` next to itself. Every push is also built by GitHub Actions, which publishes the four programs as a downloadable artifact.

## Running

1. Start `BTA.exe`. On its own it scans files, inspects programs and watches your Downloads, Desktop and Temp folders.
2. For the whole-PC view, open **Settings → Start the BTA service**. Windows asks for administrator approval, because event tracing needs it. From an administrator terminal you can also run:

   ```powershell
   .\bta-service.exe run --data "$env:LOCALAPPDATA\BTA"
   ```

3. Download threat data with `bta-cli update`. With a free [abuse.ch](https://auth.abuse.ch) key, `bta-cli update <key>` also fetches MalwareBazaar's list of known malware hashes.
4. On the **Ransomware shield** page, click **Run the test** to watch BTA catch its own stand-in.

`bta-service install` registers BTA as a Windows service that starts with Windows and restarts itself when killed. This is still experimental.

### Developer mode

Developer mode is on until you switch it off. While it is on:

- quarantine, restore and delete are simulated and written to History;
- programs BTA would pause keep running, and the alert says what BTA would have done;
- bait files go only into BTA's own test folder, never among your files.

Switching it off makes BTA act for real. Switching it back on needs administrator approval, so malware can't quietly turn BTA's responses off.

### Where BTA keeps its data

- `%LOCALAPPDATA%\BTA`: the app's settings, history, quarantine, threat data and test folder.
- `%ProgramData%\BTA`: the service's protection settings and the list of bait files. Only administrators can open this folder.

## Contributing

Issues and pull requests are welcome. Two rules keep the project safe to work on:

- **Never commit real malware.** Attack samples for tests are plain text in `service/tests/fixtures/attacks.txt`, read when the tests run. Builds that contain attack strings get flagged by antivirus engines, including Defender.
- **Test destructive behaviour only with the simulator.** `bta-sim` works only inside BTA's `Test` folder, only with a one-time token from BTA, and everything it does can be undone.

Please report security problems in BTA privately through GitHub's **Report a vulnerability** button, not in public issues.

## License

Apache License 2.0. See [LICENSE](LICENSE).
