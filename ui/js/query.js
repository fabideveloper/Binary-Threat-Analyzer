// BTA's search language: one query syntax for every search box (sidebar filter, list pages,
// folders, the Ctrl+K palette and Find files). It parses queries, matches items, completes what
// is being typed and builds the AST the backend file search evaluates.
// Classic script and pure (no DOM, no Tauri): window.BtaQuery in the app, module.exports in Node.
(function () {
  "use strict";

  const TYPES = ["process", "service", "driver", "startup", "account", "group", "svcaccount", "file", "folder", "drive", "event"];
  const TYPE_INDEX = new Map(TYPES.map((t, i) => [t, i]));
  const [PROC, SERV, DRV, ACCT, FILE, FOLD, DRIVE, EVT] = ["process", "service", "driver", "account", "file", "folder", "drive", "event"].map((t) => TYPE_INDEX.get(t));
  const ALL = (1 << TYPES.length) - 1;
  const bit = (...list) => list.reduce((m, i) => m | (1 << i), 0);

  // Kleene logic: U is "unknown", for data that is loaded on demand (signatures, folder sizes,
  // known folders) and isn't there yet.
  const F = 0, T = 1, U = 2;
  const tf = (b) => (b ? T : F);
  const UNKNOWN = Object.freeze({});
  const NEED_SIGNER = 1, NEED_SIZE = 2, NEED_FOLDERS = 4;
  const MAX_DEPTH = 200;
  const MAX_WARNINGS = 50;
  const MAX_SUGGESTIONS = 50;

  const str = (v) => (typeof v === "string" ? v : v == null ? "" : String(v));
  const num = (v) => (typeof v === "number" ? v : NaN);

  // Item strings are lower-cased through a memo, so matching thousands of items on every
  // keystroke doesn't allocate a new string per field per item.
  const LOWER = new Map();
  function lc(s) {
    if (s.length > 256) return s.toLowerCase();
    let v = LOWER.get(s);
    if (v === undefined) {
      if (LOWER.size >= 50000) LOWER.clear();
      v = s.toLowerCase();
      LOWER.set(s, v);
    }
    return v;
  }

  function miss(c, what, key) {
    if (typeof c.missing === "function") c.missing(what, key);
  }

  const NO_SIGNATURE = Object.freeze({ status: "unsigned", signer: "" });
  function signatureOf(path, c) {
    if (!path) return NO_SIGNATURE;
    const s = typeof c.signature === "function" ? c.signature(path) : undefined;
    if (!s || typeof s !== "object") {
      miss(c, "signer", path);
      return UNKNOWN;
    }
    return s;
  }

  const S = (k) => (it) => str(it[k]);
  const N = (k) => (it) => num(it[k]);
  const RAW = (k) => (it) => it[k];
  const SEC = (k) => (it) => num(it[k]) * 1000;
  const SIGNER = (k) => (it, c) => {
    const s = signatureOf(str(it[k]), c);
    return s === UNKNOWN ? s : str(s.signer);
  };
  const isSigned = (s) => s.status === "signed" || s.status === "package";
  const sigFlag = (k, ok) => (it, c) => {
    const s = signatureOf(str(it[k]), c);
    return s === UNKNOWN ? U : tf(ok(s));
  };
  const sigFlags = (k, what) => ({
    signed: [sigFlag(k, isSigned), `The ${what} has a valid digital signature`],
    unsigned: [sigFlag(k, (s) => !isSigned(s)), `The ${what} isn't signed, or its signature is broken`],
    microsoft: [sigFlag(k, (s) => isSigned(s) && lc(str(s.signer)).startsWith("microsoft")), `The ${what} is signed by Microsoft`],
  });
  const is = (k, v) => (it) => tf(it[k] === v);
  const attrFlag = (ch, desc) => {
    const lo = ch.toLowerCase();
    return [(it) => {
      const a = str(it.attr);
      return tf(a.indexOf(ch) >= 0 || a.indexOf(lo) >= 0);
    }, desc];
  };

  function parentOf(it, c) {
    const v = typeof c.parentName === "function" ? c.parentName(it.ppid) : undefined;
    return typeof v === "string" ? v : "";
  }

  function folderSize(it, c) {
    const p = str(it.path);
    const v = typeof c.folderSize === "function" ? c.folderSize(p) : undefined;
    if (typeof v !== "number") {
      miss(c, "folderSize", p);
      return UNKNOWN;
    }
    return v;
  }

  const EXT = new Map();
  function extOf(it) {
    const n = str(it.name);
    let e = EXT.get(n);
    if (e === undefined) {
      const i = n.lastIndexOf(".");
      e = i < 0 ? "" : n.slice(i + 1).toLowerCase();
      if (EXT.size >= 20000) EXT.clear();
      EXT.set(n, e);
    }
    return e;
  }

  const EXECUTABLE = new Set(["exe", "dll", "sys", "scr", "com", "cpl", "ocx", "drv", "efi", "msi", "msp", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta", "lnk", "jar"]);

  // The kind label the UI lists files under. The UI can supply its own as ctx.typeOf(item).
  const label = (fallback) => (it, c) => {
    if (typeof c.typeOf === "function") {
      const v = c.typeOf(it);
      if (typeof v === "string") return v;
    }
    return fallback(it);
  };

  function evBy(it) {
    const a = it.actor;
    if (a && a.name) return str(a.name);
    if (it.kind !== "process") return "";
    const p = it.process;
    return str((p && p.name) || it.name);
  }
  function evPid(it) {
    const a = it.actor;
    if (a && typeof a.pid === "number") return a.pid;
    const p = it.process;
    return p && typeof p.pid === "number" ? p.pid : NaN;
  }
  const evRule = (it) => (it.rule ? str(it.rule.id) + " " + str(it.rule.title) : "");
  const evSeverity = (it) => (it.rule ? str(it.rule.severity) : it.verdict === "detected" ? "malicious" : "");
  const evProcess = (k) => (it) => str(it.process && it.process[k]);

  // [canonical, kind, aliases, help]; also the order completions are offered in.
  const FIELD_LIST = [
    ["name", "text", ["n"], "Name"],
    ["path", "text", ["fullpath"], "Full path"],
    ["ext", "text", ["extension"], "File extension, e.g. ext:exe"],
    ["type", "text", ["kind"], "Kind of item"],
    ["signer", "text", ["signedby", "signed-by", "signed_by", "publisher", "signature"], "Who signed the file (checked as needed)"],
    ["size", "bytes", ["bytes", "filesize"], "Size, e.g. size>1gb"],
    ["mem", "bytes", ["memory", "ram", "workingset"], "Memory in use, e.g. mem>500mb"],
    ["cpu", "percent", [], "Processor use in percent, e.g. cpu>5"],
    ["pid", "number", ["id"], "Process ID"],
    ["ppid", "number", ["parentpid"], "Process ID of the program that started it"],
    ["parent", "text", [], "Name of the program that started it"],
    ["cmd", "text", ["commandline", "cmdline", "command", "args"], "Command line"],
    ["desc", "text", ["description"], "Description"],
    ["company", "text", ["vendor", "maker"], "Company named in the file"],
    ["version", "text", ["ver"], "File version"],
    ["user", "text", ["account", "owner", "runas", "runsas"], "Account it runs as"],
    ["started", "time", ["start-time", "starttime", "age", "since"], "When it started, e.g. started<10m"],
    ["category", "text", ["cat"], "apps, background, services, windows or kernel"],
    ["display", "text", ["displayname", "title"], "Display name"],
    ["service", "text", [], "Service name"],
    ["start", "text", ["starttype", "startup"], "How it starts"],
    ["status", "text", ["state"], "Running, Stopped, Paused, …"],
    ["location", "text", ["where", "registry"], "Where the entry is registered"],
    ["enabled", "bool", [], "yes or no"],
    ["fullname", "text", [], "Full name"],
    ["sid", "text", [], "Security identifier (SID)"],
    ["groups", "list", ["memberof"], "Groups the account is in"],
    ["members", "list", [], "Members of the group"],
    ["lastlogon", "time", ["lastsignin", "signin", "lastlogin"], "Last sign-in, e.g. lastlogon>30d"],
    ["passwordage", "duration", ["pwdage"], "Time since the password was set, e.g. passwordage>90d"],
    ["builtin", "bool", [], "Made by Windows: yes or no"],
    ["modified", "time", ["date", "changed", "mtime", "dm", "written"], "Last changed, e.g. modified<7d"],
    ["created", "time", ["ctime", "dc", "born"], "Created, e.g. created:today"],
    ["accessed", "time", ["atime", "da"], "Last opened, e.g. accessed<1h"],
    ["attr", "text", ["attributes", "attrib"], "Attribute letters: H hidden, S system, R read-only, L link, C cloud"],
    ["free", "bytes", ["freespace"], "Free space"],
    ["total", "bytes", ["capacity"], "Capacity"],
    ["target", "text", ["program", "exe"], "Program the entry starts"],
    ["by", "text", ["actor", "who"], "Program that did it"],
    ["verdict", "text", ["result"], "Scan result: detected, clean, …"],
    ["rule", "text", [], "Behaviour rule ID and title"],
    ["severity", "text", [], "malicious or suspicious"],
    ["time", "time", ["when"], "When it happened, e.g. time<1h"],
    ["action", "text", [], "What happened: started, created, renamed, …"],
    ["folder", "text", ["dir", "directory"], "Folder it happened in"],
    ["detail", "text", ["details", "note"], "Details"],
    ["source", "text", [], "Who saw it: service or app"],
  ];

  const timeFields = { modified: [N("modified")], created: [N("created")], accessed: [N("accessed")], attr: [S("attr")] };
  const commonFlags = {
    hidden: attrFlag("H", "Hidden"),
    system: attrFlag("S", "Belongs to Windows (system attribute)"),
    readonly: attrFlag("R", "Read-only"),
    link: attrFlag("L", "Link to somewhere else (reparse point)"),
    cloud: attrFlag("C", "Only in the cloud, not on this PC"),
  };

  // Per type: field getters [get(item, ctx), help override], free-text fields, the item's path,
  // what `occupies` means, and flags [test(item, ctx) -> T|F|U, help].
  const DEFS = {
    process: {
      fields: {
        name: [S("name"), "Program file name"], pid: [N("pid")], ppid: [N("ppid")], parent: [parentOf],
        path: [S("path"), "Program file"], cmd: [S("cmd")], desc: [S("desc")], company: [S("company")],
        version: [S("version")], user: [S("user")], cpu: [N("cpu")], mem: [N("mem")],
        started: [SEC("startedAt")], category: [S("category")],
        signer: [SIGNER("path"), "Who signed the program file (checked as needed)"],
      },
      text: ["name", "desc", "company", "path"],
      path: S("path"),
      occupies: "mem",
      flags: {
        app: [is("category", "apps"), "Has a window (Apps)"],
        background: [is("category", "background"), "Background process"],
        service: [is("category", "services"), "Runs as a Windows service"],
        windows: [is("category", "windows"), "Part of Windows"],
        kernel: [is("category", "kernel"), "Kernel process"],
        you: [is("you", true), "Runs as you"],
        self: [is("trust", "self"), "BTA itself"],
        ...sigFlags("path", "program file"),
      },
    },
    service: {
      fields: {
        name: [S("name"), "Service name"], display: [S("display"), "Name shown in Services"],
        user: [S("account"), "Account the service runs as"],
        start: [S("start"), "Automatic, Manual, Disabled, Boot or System"], status: [S("status")],
        pid: [(it) => (it.pid == null ? 0 : num(it.pid)), "Process ID (0 when it isn't running)"],
        cmd: [S("bin"), "Command the service runs"], path: [S("path"), "Program file the service runs"],
        signer: [SIGNER("path"), "Who signed the service's program (checked as needed)"],
      },
      text: ["display", "name"],
      path: S("path"),
      occupies: null,
      flags: {
        running: [is("status", "Running"), "Running"],
        stopped: [is("status", "Stopped"), "Stopped"],
        disabled: [is("start", "Disabled"), "Can't start"],
        auto: [is("start", "Automatic"), "Starts with Windows"],
        manual: [is("start", "Manual"), "Starts when needed"],
        ...sigFlags("path", "service's program"),
      },
    },
    driver: {
      fields: {
        name: [S("name"), "Driver name"], service: [S("service"), "Service that loads it"],
        display: [S("display")], path: [S("path"), "Driver file"], desc: [S("desc")],
        company: [S("company")], version: [S("version")],
        type: [S("kind"), "Kernel driver or File system driver"],
        start: [S("start"), "Boot, System, Auto, Manual or Disabled"],
        size: [N("bytes"), "Driver file size, e.g. size>1mb"],
        signer: [SIGNER("path"), "Who signed the driver file (checked as needed)"],
      },
      text: ["name", "service", "display", "desc"],
      path: S("path"),
      occupies: "size",
      flags: {
        boot: [(it) => tf(it.start === "Boot" || it.start === "System"), "Loads while Windows starts"],
        auto: [is("start", "Auto"), "Starts automatically"],
        manual: [is("start", "Manual"), "Starts when needed"],
        disabled: [is("start", "Disabled"), "Can't start"],
        ...sigFlags("path", "driver file"),
        filesystem: [is("kind", "File system driver"), "File system driver"],
      },
    },
    startup: {
      fields: {
        name: [S("name"), "Entry name"], location: [S("location")], cmd: [S("cmd"), "Command it runs"],
        path: [S("target"), "Program it starts"], target: [S("target")],
        enabled: [RAW("enabled"), "Runs at startup: yes or no"],
        signer: [SIGNER("target"), "Who signed the program it starts (checked as needed)"],
      },
      text: ["name", "cmd", "location"],
      path: S("target"),
      occupies: null,
      flags: {
        enabled: [(it) => tf(it.enabled === true), "Turned on"],
        disabled: [(it) => tf(it.enabled !== true), "Turned off"],
        ...sigFlags("target", "program it starts"),
      },
    },
    account: {
      fields: {
        name: [S("name"), "User name"], fullname: [S("fullName")],
        type: [S("type"), "Administrator, Standard user or Guest"],
        enabled: [RAW("enabled"), "Can sign in: yes or no"], builtin: [RAW("builtin")], sid: [S("sid")],
        groups: [RAW("groups")],
        lastlogon: [SEC("lastLogon"), "Last sign-in, e.g. lastlogon>30d (never signed in: no match)"],
        passwordage: [SEC("passwordAge")],
      },
      text: ["name", "fullname"],
      path: null,
      occupies: null,
      flags: {
        enabled: [(it) => tf(it.enabled === true), "Can sign in"],
        disabled: [(it) => tf(it.enabled !== true), "Turned off"],
        admin: [is("type", "Administrator"), "Administrator"],
        guest: [is("type", "Guest"), "Guest account"],
        builtin: [is("builtin", true), "Made by Windows"],
        you: [is("you", true), "Your account"],
      },
    },
    group: {
      fields: { name: [S("name"), "Group name"], sid: [S("sid")], desc: [S("desc")], members: [RAW("members")] },
      text: ["name", "desc"],
      path: null,
      occupies: null,
      flags: { admin: [is("admin", true), "Gives administrator rights"] },
    },
    svcaccount: {
      fields: { name: [S("name"), "Account name"], sid: [S("sid")], desc: [S("desc")] },
      text: ["name", "desc"],
      path: null,
      occupies: null,
      flags: {},
    },
    file: {
      fields: {
        name: [S("name"), "File name"], path: [S("path")], ext: [extOf],
        type: [label((it) => (typeof it.type === "string" && it.type) || "File"), "Kind shown in the list, e.g. Application"],
        size: [N("bytes"), "File size, e.g. size>1gb"],
        ...timeFields,
        signer: [SIGNER("path"), "Who signed the file (checked as needed)"],
      },
      text: ["name"],
      path: S("path"),
      occupies: "size",
      flags: {
        file: [() => T, "Files"],
        ...commonFlags,
        exe: [(it) => tf(EXECUTABLE.has(extOf(it))), "Programs and scripts: exe, dll, sys, msi, ps1, bat, js, lnk, …"],
        empty: [(it) => tf(it.bytes === 0), "Empty file"],
        ...sigFlags("path", "file"),
      },
    },
    folder: {
      fields: {
        name: [S("name"), "Folder name"], path: [S("path")], type: [label(() => "Folder"), "Folder"],
        size: [folderSize, "Size of everything inside (measured as needed), e.g. size>1gb"],
        ...timeFields,
      },
      text: ["name"],
      path: S("path"),
      occupies: "size",
      flags: {
        folder: [() => T, "Folders"],
        ...commonFlags,
        empty: [(it, c) => {
          const v = folderSize(it, c);
          return v === UNKNOWN ? U : tf(v === 0);
        }, "Empty folder (measured as needed)"],
      },
    },
    drive: {
      fields: {
        name: [S("name"), "Drive name"], path: [S("path"), "Drive letter, e.g. C:"],
        type: [label((it) => str(it.type) || "Drive"), "Local disk, USB drive, …"],
        size: [(it) => num(it.total) - num(it.free), "Space in use"],
        ...timeFields,
        free: [N("free")], total: [N("total")],
      },
      text: ["name"],
      path: S("path"),
      occupies: "size",
      flags: { drive: [() => T, "Drives"], ...commonFlags },
    },
    event: {
      fields: {
        name: [S("name"), "File, program or value name"], path: [S("path")],
        folder: [S("folder"), "Folder or registry key it happened in"],
        type: [S("kind"), "process, file, folder, registry, alert, …"], action: [S("action")],
        time: [N("time")], verdict: [S("verdict")], detail: [S("detail")], size: [N("size"), "File size"],
        by: [evBy], pid: [evPid, "Process ID of the program"], rule: [evRule], severity: [evSeverity],
        source: [S("source")], cmd: [evProcess("cmd"), "Command line of the program"],
        user: [evProcess("user"), "Account the program runs as"],
      },
      text: ["name", "path", "detail", "by"],
      path: S("path"),
      occupies: "size",
      flags: {
        alert: [(it) => tf(!!it.rule || it.verdict === "detected"), "Behaviour alerts and detections"],
        detected: [is("verdict", "detected"), "Found by the scanner"],
        service: [is("source", "service"), "Seen by the BTA service"],
      },
    },
  };

  const FIELD = new Map();
  const ALIAS = new Map();
  for (const [name, kind, aliases, desc] of FIELD_LIST) {
    FIELD.set(name, { name, kind, aliases, desc, mask: 0, get: TYPES.map(() => null), descs: TYPES.map(() => null) });
    ALIAS.set(name, name);
    for (const a of aliases) ALIAS.set(a, name);
  }
  ALIAS.set("occupies", "occupies");

  const FIELD_ORDER = TYPES.map(() => []);
  const TEXT_GET = TYPES.map(() => []);
  const PATH_GET = TYPES.map(() => null);
  const OCCUPIES = TYPES.map(() => null);
  const FLAG = new Map();
  const FLAG_ORDER = TYPES.map(() => []);
  const FLAG_ALIAS = new Map([["dir", "folder"], ["executable", "exe"], ["on", "enabled"], ["off", "disabled"], ["automatic", "auto"]]);

  TYPES.forEach((t, ti) => {
    const d = DEFS[t];
    for (const name of Object.keys(d.fields)) {
      const f = FIELD.get(name);
      f.get[ti] = d.fields[name][0];
      f.descs[ti] = d.fields[name][1] || f.desc;
      f.mask |= 1 << ti;
      FIELD_ORDER[ti].push(name);
    }
    TEXT_GET[ti] = d.text.map((n) => d.fields[n][0]);
    PATH_GET[ti] = d.path;
    OCCUPIES[ti] = d.occupies;
    for (const name of Object.keys(d.flags)) {
      if (!FLAG.has(name)) FLAG.set(name, { mask: 0, fn: TYPES.map(() => null), desc: TYPES.map(() => null) });
      const g = FLAG.get(name);
      g.fn[ti] = d.flags[name][0];
      g.desc[ti] = d.flags[name][1];
      g.mask |= 1 << ti;
      FLAG_ORDER[ti].push(name);
    }
  });
  const OCC_GET = TYPES.map((_, ti) => (OCCUPIES[ti] ? FIELD.get(OCCUPIES[ti]).get[ti] : null));
  const OCC_MASK = TYPES.reduce((m, _, ti) => (OCCUPIES[ti] ? m | (1 << ti) : m), 0);
  const PATH_MASK = TYPES.reduce((m, _, ti) => (PATH_GET[ti] ? m | (1 << ti) : m), 0);
  const SIGNER_FLAGS = new Set(["signed", "unsigned", "microsoft"]);

  const KNOWN_FOLDERS = [
    ["downloads", "Your Downloads folder"], ["desktop", "Your desktop"], ["documents", "Your Documents folder"],
    ["pictures", "Your Pictures folder"], ["music", "Your Music folder"], ["videos", "Your Videos folder"],
    ["home", "Your user folder"], ["appdata", "AppData\\Roaming"], ["localappdata", "AppData\\Local"],
    ["temp", "Temporary files"], ["programfiles", "Program Files"], ["programfiles86", "Program Files (x86)"],
    ["programdata", "ProgramData"], ["windows", "The Windows folder"], ["system32", "Windows\\System32"],
    ["startup", "Your Startup folder"], ["commonstartup", "Startup folder for all users"],
  ];
  const KNOWN = new Set(KNOWN_FOLDERS.map((k) => k[0]));

  const isDigit = (c) => c >= 48 && c <= 57;

  // [0-9]+(\.[0-9]+)? at the start of s, as [value, end].
  function scanNumber(s) {
    let j = 0;
    while (j < s.length && isDigit(s.charCodeAt(j))) j++;
    if (j === 0) return null;
    if (s.charCodeAt(j) === 46 && isDigit(s.charCodeAt(j + 1))) {
      j += 2;
      while (j < s.length && isDigit(s.charCodeAt(j))) j++;
    }
    const v = Number(s.slice(0, j));
    return Number.isFinite(v) ? [v, j] : null;
  }

  // Sizes and times round down to whole bytes and milliseconds; percentages keep decimals.
  function withUnit(v, units, required, whole) {
    const r = scanNumber(v);
    if (!r) return null;
    const unit = v.slice(r[1]).toLowerCase();
    if (required && !unit) return null;
    const m = units.get(unit);
    if (m === undefined) return null;
    const x = whole ? Math.floor(r[0] * m) : r[0] * m;
    return Number.isFinite(x) ? x : null;
  }

  const SIZE_UNITS = new Map();
  [["", 2], ["b", 0], ["k", 1], ["kb", 1], ["kib", 1], ["m", 2], ["mb", 2], ["mib", 2], ["g", 3], ["gb", 3], ["gib", 3], ["t", 4], ["tb", 4], ["tib", 4]]
    .forEach(([u, p]) => SIZE_UNITS.set(u, Math.pow(1024, p)));
  const DURATION_UNITS = new Map();
  [[1, "ms"], [1000, "s sec secs second seconds"], [60000, "m min mins minute minutes"], [3600000, "h hr hrs hour hours"],
    [86400000, "d day days"], [604800000, "w wk wks week weeks"], [2592000000, "mo month months"], [31536000000, "y yr yrs year years"]]
    .forEach(([ms, names]) => names.split(" ").forEach((n) => DURATION_UNITS.set(n, ms)));
  const PERCENT_UNITS = new Map([["", 1], ["%", 1]]);
  const BOOL_WORDS = new Map([["yes", true], ["true", true], ["on", true], ["1", true], ["no", false], ["false", false], ["off", false], ["0", false]]);

  function hexValue(c) {
    if (c >= 48 && c <= 57) return c - 48;
    const l = c | 32;
    return l >= 97 && l <= 102 ? l - 87 : -1;
  }

  function parseNumber(v) {
    if (v.length > 2 && v.charCodeAt(0) === 48 && (v.charCodeAt(1) | 32) === 120) {
      let x = 0;
      for (let i = 2; i < v.length; i++) {
        const h = hexValue(v.charCodeAt(i));
        if (h < 0) return null;
        x = x * 16 + h;
      }
      return Number.isFinite(x) ? x : null;
    }
    const r = scanNumber(v);
    return r && r[1] === v.length ? r[0] : null;
  }

  const DAYS = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  const daysIn = (y, mo) => (mo === 1 && ((y % 4 === 0 && y % 100 !== 0) || y % 400 === 0) ? 29 : DAYS[mo]);

  // Local time, with years below 100 taken literally (new Date(y, …) would add 1900).
  function localTime(y, mo, d, h, mi) {
    const t = new Date(2000, 0, 1);
    t.setFullYear(y, mo, d);
    t.setHours(h, mi, 0, 0);
    return t.getTime();
  }

  function daySpan(now, back) {
    const d = new Date(now);
    d.setHours(0, 0, 0, 0);
    if (back) d.setDate(d.getDate() - back);
    const s = d.getTime();
    d.setDate(d.getDate() + 1);
    return [s, d.getTime()];
  }

  const DATE = /^(\d{4})(?:-(\d{2})(?:-(\d{2})(?:[Tt](\d{2}):(\d{2}))?)?)?$/;
  function parseDate(v) {
    const w = v.toLowerCase();
    if (w === "today") return { rel: 0 };
    if (w === "yesterday") return { rel: 1 };
    const m = DATE.exec(v);
    if (!m) return null;
    const y = +m[1];
    if (m[2] === undefined) return { s: localTime(y, 0, 1, 0, 0), e: localTime(y + 1, 0, 1, 0, 0) };
    const mo = +m[2] - 1;
    if (mo < 0 || mo > 11) return null;
    if (m[3] === undefined) return { s: localTime(y, mo, 1, 0, 0), e: localTime(y, mo + 1, 1, 0, 0) };
    const d = +m[3];
    if (d < 1 || d > daysIn(y, mo)) return null;
    if (m[4] === undefined) return { s: localTime(y, mo, d, 0, 0), e: localTime(y, mo, d + 1, 0, 0) };
    const h = +m[4], mi = +m[5];
    if (h > 23 || mi > 59) return null;
    return { s: localTime(y, mo, d, h, mi), e: localTime(y, mo, d, h, mi + 1) };
  }

  const NEEDS_TEXT = {
    bytes: "a size like 10mb",
    number: "a number",
    percent: "a percentage like 5 or 5%",
    time: "a date like 2026-12-01 or an age like 7d",
    duration: "a length of time like 30d",
    bool: "yes or no",
  };

  // Parsed value for a number-like kind, as the node properties it sets, or null.
  function readValue(kind, v) {
    let x;
    switch (kind) {
      case "bytes":
        x = withUnit(v, SIZE_UNITS, false, true);
        return x === null ? null : { num: x };
      case "number":
        x = parseNumber(v);
        return x === null ? null : { num: x };
      case "percent":
        x = withUnit(v, PERCENT_UNITS, false, false);
        return x === null ? null : { num: x };
      case "duration":
        x = withUnit(v, DURATION_UNITS, true, true);
        return x === null ? null : { num: x };
      case "time": {
        const d = parseDate(v);
        if (d) return d;
        x = withUnit(v, DURATION_UNITS, true, true);
        return x === null ? null : { age: x };
      }
    }
    return null;
  }

  // Globs: `*` is any run, `?` one character (code point), and the whole value must match.
  // The pieces between stars have fixed lengths, so taking each one's leftmost match never loses
  // a match. Each piece is found in one pass over the value: KMP for plain pieces, bit-parallel
  // Shift-And (one 32-bit word per 32 characters of the piece) for pieces containing `?`.
  // No backtracking and no regular expressions built from the query.

  const ANY = -1;

  function codePoint(s, i) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) return ((c - 0xd800) << 10) + (d - 0xdc00) + 0x10000;
    }
    return c;
  }

  function segment(list) {
    const k = list.length;
    const sym = Int32Array.from(list);
    if (list.indexOf(ANY) < 0) {
      const fail = new Int32Array(k);
      for (let i = 1, j = 0; i < k; i++) {
        while (j > 0 && sym[i] !== sym[j]) j = fail[j - 1];
        if (sym[i] === sym[j]) j++;
        fail[i] = j;
      }
      return { k, sym, fail };
    }
    const W = (k + 31) >>> 5;
    const any = new Int32Array(W);
    for (let i = 0; i < k; i++) if (sym[i] === ANY) any[i >>> 5] |= 1 << (i & 31);
    const masks = new Map();
    for (let i = 0; i < k; i++) {
      if (sym[i] === ANY) continue;
      let m = masks.get(sym[i]);
      if (!m) masks.set(sym[i], (m = any.slice()));
      m[i >>> 5] |= 1 << (i & 31);
    }
    const ascii = new Array(128).fill(any);
    for (const [c, m] of masks) if (c < 128) ascii[c] = m;
    return { k, sym, fail: null, W, any, masks, ascii, state: new Int32Array(W), last: 1 << ((k - 1) & 31) };
  }

  function compileGlob(lower) {
    const segs = [];
    let cur = [], star = false, prevStar = false;
    for (let i = 0; i < lower.length; i++) {
      const c = codePoint(lower, i);
      if (c > 0xffff) i++;
      if (c === 42) {
        if (!prevStar) {
          segs.push(cur);
          cur = [];
        }
        star = prevStar = true;
        continue;
      }
      prevStar = false;
      cur.push(c === 63 ? ANY : c);
    }
    segs.push(cur);
    if (!star) return { star: false, exact: Int32Array.from(cur), min: cur.length };
    const head = segs[0], tail = segs[segs.length - 1], mids = [];
    let min = head.length + tail.length;
    for (let i = 1; i < segs.length - 1; i++) {
      mids.push(segment(segs[i]));
      min += segs[i].length;
    }
    return { star: true, head: Int32Array.from(head), tail: Int32Array.from(tail), mids, min };
  }

  function eqAt(sym, buf, at) {
    for (let i = 0; i < sym.length; i++) {
      const s = sym[i];
      if (s !== ANY && s !== buf[at + i]) return false;
    }
    return true;
  }

  // First start position >= from of a match that ends before `to`, or -1.
  function kmpFind(g, buf, from, to) {
    const k = g.k, sym = g.sym, fail = g.fail;
    let j = 0;
    for (let i = from; i < to; i++) {
      const c = buf[i];
      while (j > 0 && c !== sym[j]) j = fail[j - 1];
      if (c === sym[j] && ++j === k) return i - k + 1;
    }
    return -1;
  }

  function saFind(g, buf, from, to) {
    const W = g.W, k = g.k, last = g.last, ascii = g.ascii, masks = g.masks, any = g.any;
    if (W === 1) {
      let d = 0;
      for (let i = from; i < to; i++) {
        const c = buf[i];
        d = ((d << 1) | 1) & (c < 128 ? ascii[c] : masks.get(c) || any)[0];
        if (d & last) return i - k + 1;
      }
      return -1;
    }
    const D = g.state, top = W - 1;
    D.fill(0);
    for (let i = from; i < to; i++) {
      const c = buf[i];
      const m = c < 128 ? ascii[c] : masks.get(c) || any;
      let carry = 1;
      for (let w = 0; w < W; w++) {
        const x = D[w];
        D[w] = ((x << 1) | carry) & m[w];
        carry = x >>> 31;
      }
      if (D[top] & last) return i - k + 1;
    }
    return -1;
  }

  function globMatch(g, buf, n) {
    if (n < g.min) return false;
    if (!g.star) return n === g.min && eqAt(g.exact, buf, 0);
    if (!eqAt(g.head, buf, 0) || !eqAt(g.tail, buf, n - g.tail.length)) return false;
    let pos = g.head.length;
    const lim = n - g.tail.length;
    for (let i = 0; i < g.mids.length; i++) {
      const m = g.mids[i];
      const at = m.fail ? kmpFind(m, buf, pos, lim) : saFind(m, buf, pos, lim);
      if (at < 0) return false;
      pos = at + m.k;
    }
    return true;
  }

  // Code points of s into buf (grown when too small); the count is left in cpCount.
  let cpCount = 0;
  function toCodePoints(s, buf) {
    if (!buf || buf.length < s.length) buf = new Int32Array(Math.max(64, s.length + (s.length >> 1)));
    let n = 0;
    for (let i = 0; i < s.length; i++) {
      const c = codePoint(s, i);
      if (c > 0xffff) i++;
      buf[n++] = c;
    }
    cpCount = n;
    return buf;
  }

  let scratch = null, scratchOf = null, scratchLen = 0;
  function globText(g, low) {
    if (low !== scratchOf) {
      scratch = toCodePoints(low, scratch);
      scratchLen = cpCount;
      scratchOf = low;
    }
    return globMatch(g, scratch, scratchLen);
  }

  const hasWild = (s) => s.indexOf("*") >= 0 || s.indexOf("?") >= 0;

  const OPEN = 1, CLOSE = 2, OR = 3, AND = 4, NOT = 5, NEG = 6, TERM = 7;

  // JS /\s/, written out so it costs no regex call per character.
  function isWs(c) {
    if (c < 128) return c === 32 || (c >= 9 && c <= 13);
    return c === 0xa0 || c === 0x1680 || (c >= 0x2000 && c <= 0x200a) || c === 0x2028 || c === 0x2029 || c === 0x202f || c === 0x205f || c === 0x3000 || c === 0xfeff;
  }
  const isAlpha = (c) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  const isFieldChar = (c) => isAlpha(c) || isDigit(c) || c === 95 || c === 45;

  function readQuoted(text, i) {
    let out = "", j = i + 1;
    for (;;) {
      const k = text.indexOf('"', j);
      if (k < 0) return { value: out + text.slice(j), end: text.length, closed: false };
      if (text.charCodeAt(k + 1) === 34) {
        out += text.slice(j, k + 1);
        j = k + 2;
        continue;
      }
      return { value: out + text.slice(j, k), end: k + 1, closed: true };
    }
  }

  function scanBare(text, i, depth) {
    while (i < text.length) {
      const c = text.charCodeAt(i);
      if (isWs(c) || c === 34 || (c === 41 && depth > 0)) break;
      i++;
    }
    return i;
  }

  function readOp(text, j) {
    const c = text.charCodeAt(j);
    if (text.charCodeAt(j + 1) === 61) {
      if (c === 61) return "==";
      if (c === 62) return ">=";
      if (c === 60) return "<=";
      if (c === 33) return "!=";
    }
    if (c === 58) return ":";
    if (c === 61) return "=";
    if (c === 62) return ">";
    if (c === 60) return "<";
    return null;
  }

  function standsAlone(text, s, e) {
    const b = s > 0 ? text.charCodeAt(s - 1) : 32;
    const a = e < text.length ? text.charCodeAt(e) : 32;
    return (isWs(b) || b === 40 || b === 41) && (isWs(a) || a === 40 || a === 41);
  }

  function lexTerm(text, i, depth, toks, afterNeg, st) {
    const c = text.charCodeAt(i);
    if (c === 34) {
      const q = readQuoted(text, i);
      if (!q.closed) warn(st, "Missing closing quote", i, text.length);
      toks.push({ t: TERM, start: i, end: q.end, field: null, value: q.value, quoted: true });
      return q.end;
    }
    if (isAlpha(c)) {
      let j = i + 1;
      while (j < text.length && isFieldChar(text.charCodeAt(j))) j++;
      const op = readOp(text, j);
      if (op) {
        const vs = j + op.length;
        let value, ve, quoted = false;
        if (text.charCodeAt(vs) === 34) {
          const q = readQuoted(text, vs);
          if (!q.closed) warn(st, "Missing closing quote", vs, text.length);
          value = q.value;
          ve = q.end;
          quoted = true;
        } else {
          ve = scanBare(text, vs, depth);
          value = text.slice(vs, ve);
        }
        toks.push({ t: TERM, start: i, end: ve, field: text.slice(i, j), fieldEnd: j, op, opStart: j, valueStart: vs, value, quoted });
        return ve;
      }
    }
    const end = scanBare(text, i, depth);
    const word = text.slice(i, end);
    if (!afterNeg && standsAlone(text, i, end)) {
      const t = word === "OR" || word === "|" ? OR : word === "AND" ? AND : word === "NOT" ? NOT : 0;
      if (t) {
        toks.push({ t, start: i, end });
        return end;
      }
    }
    toks.push({ t: TERM, start: i, end, field: null, value: word, quoted: false });
    return end;
  }

  function lex(text, st) {
    const toks = [];
    let i = 0, depth = 0;
    while (i < text.length) {
      const c = text.charCodeAt(i);
      if (isWs(c)) {
        i++;
        continue;
      }
      if (c === 40) {
        toks.push({ t: OPEN, start: i, end: i + 1 });
        depth++;
        i++;
        continue;
      }
      if (c === 41 && depth > 0) {
        toks.push({ t: CLOSE, start: i, end: i + 1 });
        depth--;
        i++;
        continue;
      }
      if (c === 45 || c === 33) {
        const d = i + 1 < text.length ? text.charCodeAt(i + 1) : -1;
        i++;
        if (d < 0 || isWs(d) || (d === 41 && depth > 0)) continue;
        toks.push({ t: NEG, start: i - 1, end: i });
        if (d !== 40) i = lexTerm(text, i, depth, toks, true, st);
        continue;
      }
      i = lexTerm(text, i, depth, toks, false, st);
    }
    return toks;
  }

  function warn(st, message, start, end, suggestion) {
    if (st.warnings.length >= MAX_WARNINGS) return;
    const w = { message, start, end };
    if (suggestion) w.suggestion = suggestion;
    st.warnings.push(w);
  }

  // Optimal string alignment distance, capped: anything above max comes back as max + 1.
  function distance(a, b, max) {
    const n = a.length, m = b.length;
    if (Math.abs(n - m) > max) return max + 1;
    let prev2 = null, prev = [];
    for (let j = 0; j <= m; j++) prev.push(j);
    for (let i = 1; i <= n; i++) {
      const cur = [i];
      let best = i;
      for (let j = 1; j <= m; j++) {
        let v = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a.charCodeAt(i - 1) === b.charCodeAt(j - 1) ? 0 : 1));
        if (i > 1 && j > 1 && a.charCodeAt(i - 1) === b.charCodeAt(j - 2) && a.charCodeAt(i - 2) === b.charCodeAt(j - 1)) v = Math.min(v, prev2[j - 2] + 1);
        cur.push(v);
        if (v < best) best = v;
      }
      if (best > max) return max + 1;
      prev2 = prev;
      prev = cur;
    }
    return prev[m];
  }

  const FIELD_NAMES = [...FIELD_LIST.map((f) => f[0]), ...FIELD_LIST.flatMap((f) => f[2]), "occupies", "is", "in"];
  const FLAG_NAMES = [...FLAG.keys(), ...FLAG_ALIAS.keys()];

  // The closest name within edit distance 2. Short words get less slack, or "C" in C:\ would
  // suggest "n" and "foo" would suggest "who".
  function nearest(word, names) {
    const max = word.length >= 5 ? 2 : word.length >= 3 ? 1 : 0;
    let best = null, bestD = max + 1;
    for (const n of names) {
      const d = distance(word, n, max);
      if (d < bestD) {
        best = n;
        bestD = d;
        if (d <= 1) break;
      }
    }
    return best;
  }

  function leaf(node, mask, needs, key) {
    node.mask = mask;
    node.needs = needs;
    node.async = needs !== 0;
    node.depth = 1;
    node.key = key;
    return node;
  }

  const TRUE = Object.freeze(leaf({ op: "true" }, ALL, 0, "true"));

  function deep(st, start, end) {
    if (!st.deep) {
      st.deep = true;
      warn(st, "Too deeply nested, so this part is left out", start, end);
    }
    return null;
  }

  function mkNot(node, start, end, st) {
    if (!node) return null;
    if (node.depth >= MAX_DEPTH) return deep(st, start, end);
    return { op: "not", arg: node, mask: ALL, needs: node.needs, async: node.async, depth: node.depth + 1, key: node.key === undefined ? undefined : "!" + node.key };
  }

  // Duplicates are evaluated once; terms that may need async data go last, so cheap terms
  // decide first and signatures or folder sizes are only asked for when they matter.
  function evalOrder(args) {
    const seen = new Set(), fast = [], slow = [];
    for (const a of args) {
      if (a.key !== undefined) {
        if (seen.has(a.key)) continue;
        seen.add(a.key);
      }
      (a.async ? slow : fast).push(a);
    }
    return slow.length ? fast.concat(slow) : fast;
  }

  // While parsing, an AND or OR only keeps its parts; nested ANDs in ANDs (and ORs in ORs) are
  // flattened once at the end by finish(), so a long chain of nested groups stays linear.
  function mkJunction(op, list, start, end, st) {
    const parts = [];
    const isAnd = op === "and";
    let count = 0, depth = 0, needs = 0, mask = isAnd ? ALL : 0;
    for (const n of list) {
      if (!n) continue;
      parts.push(n);
      if (n.op === op) {
        count += n.count;
        depth = Math.max(depth, n.depth - 1);
      } else {
        count++;
        depth = Math.max(depth, n.depth);
      }
      needs |= n.needs;
      mask = isAnd ? mask & n.mask : mask | n.mask;
    }
    if (parts.length < 2) return parts.length ? parts[0] : null;
    if (depth >= MAX_DEPTH) return deep(st, start, end);
    return { op, parts, count, args: null, order: null, mask, needs, async: needs !== 0, depth: depth + 1, key: undefined };
  }

  function flatten(n) {
    const out = [], stack = [[n.parts, 0]];
    while (stack.length) {
      const top = stack[stack.length - 1];
      if (top[1] >= top[0].length) {
        stack.pop();
        continue;
      }
      const p = top[0][top[1]++];
      if (p.op === n.op) stack.push([p.parts, 0]);
      else out.push(p);
    }
    return out;
  }

  function finish(root) {
    const stack = [root];
    while (stack.length) {
      const n = stack.pop();
      if (n.op === "not") stack.push(n.arg);
      else if (n.parts) {
        n.args = flatten(n);
        n.parts = null;
        n.order = evalOrder(n.args);
        for (const a of n.args) stack.push(a);
      }
    }
    return root;
  }

  function textNode(value) {
    const lower = value.toLowerCase();
    return leaf({ op: "text", value, lower, glob: hasWild(lower) ? compileGlob(lower) : null }, ALL, 0, "t\0" + lower);
  }

  function flagNode(tok, st) {
    const op = tok.op;
    if (op !== ":" && op !== "=" && op !== "!=") {
      warn(st, "Use : with is", tok.opStart, tok.opStart + op.length);
      return null;
    }
    const v = tok.value.toLowerCase();
    if (!v) {
      warn(st, "Needs a value", tok.start, tok.end);
      return null;
    }
    const flag = FLAG_ALIAS.get(v) || (FLAG.has(v) ? v : null);
    if (!flag) {
      const near = st.warnings.length < MAX_WARNINGS ? nearest(v, FLAG_NAMES) : null;
      warn(st, `Unknown flag "${tok.value}"` + (near ? `. Did you mean ${near}?` : ""), tok.valueStart, tok.end, near);
      return null;
    }
    const f = FLAG.get(flag);
    const needs = SIGNER_FLAGS.has(flag) ? NEED_SIGNER : flag === "empty" ? NEED_SIZE : 0;
    const node = leaf({ op: "is", flag, fns: f.fn }, f.mask, needs, "i\0" + flag);
    return op === "!=" ? mkNot(node, tok.start, tok.end, st) : node;
  }

  function trimPath(p) {
    let e = p.length;
    while (e > 0 && p.charCodeAt(e - 1) === 92) e--;
    return e === p.length ? p : p.slice(0, e);
  }

  function folderNode(tok, st) {
    const op = tok.op;
    if (op !== ":" && op !== "=" && op !== "!=") {
      warn(st, "Use : with in", tok.opStart, tok.opStart + op.length);
      return null;
    }
    if (!tok.value) {
      warn(st, "Needs a value", tok.start, tok.end);
      return null;
    }
    const low = tok.value.toLowerCase();
    let node;
    if (KNOWN.has(low)) {
      node = leaf({ op: "in", known: low, raw: tok.value, path: null, lower: null, kRaw: null, kLow: null }, PATH_MASK, NEED_FOLDERS, "k\0" + low);
    } else {
      const path = trimPath(tok.value);
      if (!path) {
        warn(st, "Needs a folder", tok.start, tok.end);
        return null;
      }
      node = leaf({ op: "in", known: null, raw: tok.value, path, lower: path.toLowerCase() }, PATH_MASK, 0, "p\0" + path.toLowerCase());
    }
    return op === "!=" ? mkNot(node, tok.start, tok.end, st) : node;
  }

  function cmpNode(tok, typed, canon, st) {
    const occupies = canon === "occupies";
    const f = occupies ? null : FIELD.get(canon);
    const kind = occupies ? "bytes" : f.kind;
    let op = tok.op === "==" ? "=" : tok.op;
    let negate = false;
    // People write = for "is", and expect signedby="Microsoft" to find "Microsoft Windows".
    // So on text = and != work like : and its opposite; == asks for the exact text.
    if ((kind === "text" || kind === "list") && tok.op !== "==" && tok.value !== "") {
      if (op === "=") op = ":";
      else if (op === "!=") {
        op = ":";
        negate = true;
      }
    }
    if ((op === ">" || op === ">=" || op === "<" || op === "<=") && (kind === "text" || kind === "list" || kind === "bool")) {
      warn(st, `Use : or = with ${typed}`, tok.opStart, tok.opStart + op.length);
      return null;
    }
    const v = tok.value;
    const node = { op: "cmp", field: canon, cmp: op, kind, get: occupies ? OCC_GET : f.get };
    let key;
    if (kind === "text" || kind === "list") {
      node.text = v;
      node.lower = v.toLowerCase();
      node.empty = v === "";
      node.glob = hasWild(node.lower) ? compileGlob(node.lower) : null;
      key = "t" + node.lower;
    } else if (kind === "bool") {
      const b = v === "" ? true : BOOL_WORDS.get(v.toLowerCase());
      if (b === undefined) {
        warn(st, `${typed} needs ${NEEDS_TEXT.bool}`, tok.valueStart, tok.end);
        return null;
      }
      node.bool = b;
      key = "b" + b;
    } else {
      if (v === "") {
        warn(st, "Needs a value", tok.start, tok.end);
        return null;
      }
      const r = readValue(kind, v);
      if (!r) {
        warn(st, `${typed} needs ${NEEDS_TEXT[kind]}`, tok.valueStart, tok.end);
        return null;
      }
      Object.assign(node, r);
      key = r.num !== undefined ? "n" + r.num : r.age !== undefined ? "a" + r.age : r.rel !== undefined ? "r" + r.rel : "s" + r.s + "," + r.e;
    }
    const needs = canon === "signer" ? NEED_SIGNER : canon === "size" || occupies ? NEED_SIZE : 0;
    const made = leaf(node, occupies ? OCC_MASK : f.mask, needs, "c\0" + canon + "\0" + op + "\0" + key);
    return negate ? mkNot(made, tok.start, tok.end, st) : made;
  }

  function term(tok, st) {
    if (tok.field === null) return textNode(tok.value);
    const typed = tok.field.toLowerCase();
    if (typed === "is") return flagNode(tok, st);
    if (typed === "in") return folderNode(tok, st);
    const canon = ALIAS.get(typed);
    if (canon !== undefined) return cmpNode(tok, typed, canon, st);
    const near = st.warnings.length < MAX_WARNINGS ? nearest(typed, FIELD_NAMES) : null;
    warn(st, `Unknown field "${tok.field}"` + (near ? `. Did you mean ${near}?` : ""), tok.start, tok.fieldEnd, near);
    return textNode(st.text.slice(tok.start, tok.end));
  }

  function wrapNot(node, pre, end, st) {
    for (let i = pre.length - 1; i >= 0; i--) node = mkNot(node, pre[i].start, end, st);
    return node;
  }

  // A NOT with nothing after it. Its slot still counts as an operand, so the OR or AND next
  // to it isn't reported as well.
  function dangling(frame, st) {
    if (!frame.pre.length) return;
    for (const tok of frame.pre) if (tok.t === NOT) warn(st, "NOT needs a term after it", tok.start, tok.end);
    frame.elems.push({ node: null });
    frame.pre = [];
  }

  // One group's operands and operators: implicit AND, AND binds tighter than OR, and operators
  // without a term on both sides are dropped.
  function build(elems, start, end, st) {
    const alts = [];
    let cur = [], last = 0, lastOp = null;
    for (const el of elems) {
      if (el.op) {
        if (last !== 1) {
          warn(st, `${st.text.slice(el.tok.start, el.tok.end)} needs a term on each side`, el.tok.start, el.tok.end);
          continue;
        }
        if (el.op === OR) {
          alts.push(cur);
          cur = [];
        }
        last = 2;
        lastOp = el.tok;
      } else {
        if (el.node) cur.push(el.node);
        last = 1;
      }
    }
    if (last === 2) warn(st, `${st.text.slice(lastOp.start, lastOp.end)} needs a term on each side`, lastOp.start, lastOp.end);
    alts.push(cur);
    const ors = [];
    for (const alt of alts) {
      const n = mkJunction("and", alt, start, end, st);
      if (n) ors.push(n);
    }
    return mkJunction("or", ors, start, end, st);
  }

  function closeFrame(frame, parent, end, st) {
    dangling(frame, st);
    const node = build(frame.elems, frame.open.start, end, st);
    parent.elems.push({ node: wrapNot(node, frame.wrap, end, st) });
    return parent;
  }

  // Iterative, so deeply nested input can't overflow the stack.
  function parseText(text, st) {
    const toks = lex(text, st);
    const stack = [];
    let frame = { open: null, wrap: null, elems: [], pre: [] };
    for (const tok of toks) {
      switch (tok.t) {
        case NOT:
        case NEG:
          frame.pre.push(tok);
          break;
        case OPEN:
          stack.push(frame);
          frame = { open: tok, wrap: frame.pre, elems: [], pre: [] };
          stack[stack.length - 1].pre = [];
          break;
        case CLOSE:
          if (stack.length) frame = closeFrame(frame, stack.pop(), tok.end, st);
          break;
        case OR:
        case AND:
          dangling(frame, st);
          frame.elems.push({ op: tok.t, tok });
          break;
        default:
          frame.elems.push({ node: wrapNot(term(tok, st), frame.pre, tok.end, st) });
          frame.pre = [];
      }
    }
    while (stack.length) {
      warn(st, "Missing )", frame.open.start, frame.open.end);
      frame = closeFrame(frame, stack.pop(), text.length, st);
    }
    dangling(frame, st);
    return build(frame.elems, 0, text.length, st);
  }

  // ASTs parse() made; anything else handed to test() or toBackend() counts as no query.
  const PARSED = new WeakSet();

  function makeQuery(text, root, warnings) {
    PARSED.add(root);
    return {
      text,
      ast: root,
      warnings,
      empty: root.op === "true",
      needs: { signer: !!(root.needs & NEED_SIGNER), folderSize: !!(root.needs & NEED_SIZE), knownFolders: !!(root.needs & NEED_FOLDERS) },
      types: root.mask === ALL ? null : TYPES.filter((_, i) => root.mask & (1 << i)),
    };
  }

  function parse(text) {
    let src = "";
    try {
      src = typeof text === "string" ? text : text == null ? "" : String(text);
    } catch (e) {
      src = "";
    }
    const st = { text: src, warnings: [], deep: false };
    try {
      const root = finish(parseText(src, st) || TRUE);
      st.warnings.sort((a, b) => a.start - b.start || a.end - b.end);
      return makeQuery(src, root, st.warnings);
    } catch (e) {
      return makeQuery(src, TRUE, [{ message: "This search couldn't be read", start: 0, end: src.length }]);
    }
  }

  // Free-text fields of the item being tested, lower-cased once per test() call (and as code
  // points when a glob needs them), in buffers that are reused from call to call.
  const textCache = { item: null, ti: -1, low: [], cps: [], len: [], ready: [] };

  function evText(n, it, ti) {
    const gs = TEXT_GET[ti];
    if (!gs) return F;
    const tc = textCache;
    if (tc.item !== it || tc.ti !== ti) {
      for (let i = 0; i < gs.length; i++) {
        tc.low[i] = lc(str(gs[i](it)));
        tc.ready[i] = false;
      }
      tc.item = it;
      tc.ti = ti;
    }
    for (let i = 0; i < gs.length; i++) {
      if (n.glob) {
        if (!tc.ready[i]) {
          tc.cps[i] = toCodePoints(tc.low[i], tc.cps[i]);
          tc.len[i] = cpCount;
          tc.ready[i] = true;
        }
        if (globMatch(n.glob, tc.cps[i], tc.len[i])) return T;
      } else if (tc.low[i].includes(n.lower)) return T;
    }
    return F;
  }

  function textMatch(n, s) {
    if (n.empty) return n.cmp === "=" ? s.length === 0 : s.length > 0;
    const low = lc(s);
    if (!n.glob && n.cmp === ":") return low.includes(n.lower);
    const eq = n.glob ? globText(n.glob, low) : low === n.lower;
    return n.cmp === "!=" ? !eq : eq;
  }

  const NO_LIST = [];
  function listMatch(n, list) {
    const a = Array.isArray(list) ? list : NO_LIST;
    if (n.empty) return n.cmp === "=" ? a.length === 0 : a.length > 0;
    let some = false;
    for (let i = 0; i < a.length && !some; i++) {
      const low = lc(str(a[i]));
      some = n.glob ? globText(n.glob, low) : n.cmp === ":" ? low.includes(n.lower) : low === n.lower;
    }
    return n.cmp === "!=" ? !some : some;
  }

  function numMatch(n, v) {
    if (typeof v !== "number" || !Number.isFinite(v)) return F;
    const x = n.num;
    switch (n.cmp) {
      case ":":
      case "=":
        return tf(v === x);
      case "!=":
        return tf(v !== x);
      case ">":
        return tf(v > x);
      case ">=":
        return tf(v >= x);
      case "<":
        return tf(v < x);
      default:
        return tf(v <= x);
    }
  }

  // Ages: `<` newer than, `>` older than, `:` the same as `<=`. Dates: a span [s, e).
  // `now` is read here rather than passed down, which would box the number on every call.
  function timeMatch(n, t, c) {
    if (typeof t !== "number" || !Number.isFinite(t) || t === 0) return F;
    const now = typeof c.now === "number" && Number.isFinite(c.now) ? c.now : Date.now();
    if (n.age !== undefined) {
      const a = now - t, d = n.age;
      switch (n.cmp) {
        case "<":
          return tf(a < d);
        case ">":
          return tf(a > d);
        case ">=":
          return tf(a >= d);
        case "!=":
          return tf(a > d);
        default:
          return tf(a <= d);
      }
    }
    let s = n.s, e = n.e;
    if (n.rel !== undefined) {
      if (n.relNow !== now) {
        const span = daySpan(now, n.rel);
        n.relNow = now;
        n.relS = span[0];
        n.relE = span[1];
      }
      s = n.relS;
      e = n.relE;
    }
    switch (n.cmp) {
      case ">":
        return tf(t >= e);
      case ">=":
        return tf(t >= s);
      case "<":
        return tf(t < s);
      case "<=":
        return tf(t < e);
      case "!=":
        return tf(t < s || t >= e);
      default:
        return tf(s <= t && t < e);
    }
  }

  function evCmp(n, it, ti, c) {
    const get = n.get[ti];
    if (!get) return F;
    const v = get(it, c);
    if (v === UNKNOWN) return U;
    switch (n.kind) {
      case "text":
        return tf(textMatch(n, str(v)));
      case "list":
        return tf(listMatch(n, v));
      case "bool":
        return typeof v === "boolean" ? tf(n.cmp === "!=" ? v !== n.bool : v === n.bool) : F;
      case "time":
        return timeMatch(n, v, c);
      default:
        return numMatch(n, v);
    }
  }

  function evIn(n, it, ti, c) {
    const get = PATH_GET[ti];
    if (!get) return F;
    let folder = n.lower;
    if (n.known) {
      const raw = typeof c.folder === "function" ? c.folder(n.known) : undefined;
      if (typeof raw !== "string" || !raw) {
        miss(c, "folder", n.known);
        return U;
      }
      if (raw !== n.kRaw) {
        n.kLow = trimPath(raw).toLowerCase();
        n.kRaw = raw;
      }
      folder = n.kLow;
    }
    let p = lc(get(it));
    if (p.charCodeAt(p.length - 1) === 92) p = trimPath(p);
    if (p === folder) return T;
    return tf(p.length > folder.length && p.charCodeAt(folder.length) === 92 && p.startsWith(folder));
  }

  function ev(n, it, ti, c) {
    switch (n.op) {
      case "and": {
        let r = T;
        const o = n.order;
        for (let i = 0; i < o.length; i++) {
          const v = ev(o[i], it, ti, c);
          if (v === F) return F;
          if (v === U) r = U;
        }
        return r;
      }
      case "or": {
        let r = F;
        const o = n.order;
        for (let i = 0; i < o.length; i++) {
          const v = ev(o[i], it, ti, c);
          if (v === T) return T;
          if (v === U) r = U;
        }
        return r;
      }
      case "not": {
        const v = ev(n.arg, it, ti, c);
        return v === U ? U : v === T ? F : T;
      }
      case "text":
        return evText(n, it, ti);
      case "cmp":
        return evCmp(n, it, ti, c);
      case "is": {
        const f = n.fns[ti];
        return f ? f(it, c) : F;
      }
      case "in":
        return evIn(n, it, ti, c);
      default:
        return T;
    }
  }

  const NO_ITEM = Object.freeze({});
  const NO_CTX = Object.freeze({});
  let lastFolder = null;

  function test(query, item, type, ctx) {
    try {
      const root = query && query.ast;
      if (!PARSED.has(root) || root.op === "true") return true;
      let ti = TYPE_INDEX.get(type);
      if (ti === undefined) ti = -1;
      const it = item !== null && typeof item === "object" ? item : NO_ITEM;
      if (ti === FILE || ti === FOLD || ti === DRIVE) {
        const k = it.kind;
        if (k === "file") ti = FILE;
        else if (k === "dir" || k === "folder") ti = FOLD;
        else if (k === "drive") ti = DRIVE;
      }
      const c = ctx !== null && typeof ctx === "object" ? ctx : NO_CTX;
      if (typeof c.folder === "function") lastFolder = c.folder;
      textCache.item = null;
      const r = ev(root, it, ti, c);
      return r === T ? true : r === F ? false : undefined;
    } catch (e) {
      return false;
    }
  }

  // `type` is a UI label the backend never gets. In the backend AST such a term becomes true
  // where it isn't negated and false where it is, so the file search returns a superset that
  // the UI filters again; when nothing else is left there is nothing to search for (null).
  const C_TRUE = { c: true }, C_FALSE = { c: false };

  function backendValue(n, st) {
    switch (n.kind) {
      case "text":
      case "list":
        return { text: n.text };
      case "bool":
        return { bool: n.bool };
      case "duration":
        return { age: n.num };
      case "time":
        if (n.age !== undefined) return { age: n.age };
        return { span: n.rel !== undefined ? daySpan(st.now, n.rel) : [n.s, n.e] };
      default:
        return { num: n.num };
    }
  }

  function conv(n, positive, st) {
    switch (n.op) {
      case "and":
      case "or": {
        const isAnd = n.op === "and", out = [];
        for (const a of n.args) {
          const r = conv(a, positive, st);
          if (r === C_TRUE) {
            if (isAnd) continue;
            return C_TRUE;
          }
          if (r === C_FALSE) {
            if (isAnd) return C_FALSE;
            continue;
          }
          if (r.op === n.op) for (const x of r.args) out.push(x);
          else out.push(r);
        }
        if (!out.length) return isAnd ? C_TRUE : C_FALSE;
        return out.length === 1 ? out[0] : { op: n.op, args: out };
      }
      case "not": {
        const r = conv(n.arg, !positive, st);
        return r === C_TRUE ? C_FALSE : r === C_FALSE ? C_TRUE : { op: "not", arg: r };
      }
      case "text":
        return { op: "text", value: n.value };
      case "is":
        return { op: "is", flag: n.flag };
      case "in": {
        if (!n.known) return { op: "in", path: n.path };
        const p = typeof st.folder === "function" ? st.folder(n.known) : undefined;
        return { op: "in", path: trimPath(typeof p === "string" && p ? p : n.raw) };
      }
      case "cmp":
        if (n.field === "type") {
          st.uiOnly = true;
          return positive ? C_TRUE : C_FALSE;
        }
        return { op: "cmp", field: n.field === "occupies" ? "size" : n.field, cmp: n.cmp, value: backendValue(n, st) };
      default:
        return C_TRUE;
    }
  }

  // ctx: {now, folder(name)} as for test(). Without one, known folders are resolved with the
  // resolver test() was last given, and today/yesterday with the current time.
  function toBackend(query, ctx) {
    try {
      const root = query && query.ast;
      if (!PARSED.has(root)) return null;
      const c = ctx !== null && typeof ctx === "object" ? ctx : null;
      const st = {
        now: c && typeof c.now === "number" && Number.isFinite(c.now) ? c.now : Date.now(),
        folder: c && typeof c.folder === "function" ? c.folder : lastFolder,
        uiOnly: false,
      };
      const r = conv(root, true, st);
      if (r === C_TRUE) return st.uiOnly ? null : { op: "true" };
      if (r === C_FALSE) return { op: "not", arg: { op: "true" } };
      return r;
    } catch (e) {
      return null;
    }
  }

  const FIELD_INFO = TYPES.map((_, ti) => FIELD_ORDER[ti].map((name) => {
    const f = FIELD.get(name);
    return { name, aliases: OCCUPIES[ti] === name ? f.aliases.concat("occupies") : f.aliases, kind: f.kind, desc: f.descs[ti] };
  }));
  const ALL_FIELDS = FIELD_LIST.map(([name, kind, aliases, desc]) => ({ name, aliases: name === "mem" || name === "size" ? aliases.concat("occupies") : aliases, kind, desc }));
  const FLAG_ALIASES = new Map();
  for (const [alias, flag] of FLAG_ALIAS) FLAG_ALIASES.set(flag, (FLAG_ALIASES.get(flag) || []).concat(alias));
  const FLAG_INFO = TYPES.map((_, ti) => FLAG_ORDER[ti].map((name) => ({ name, aliases: FLAG_ALIASES.get(name) || [], desc: FLAG.get(name).desc[ti] })));
  const ALL_FLAGS = [...FLAG.keys()].map((name) => ({ name, aliases: FLAG_ALIASES.get(name) || [], desc: FLAG.get(name).desc.find(Boolean) }));

  function fields(type) {
    try {
      const list = type == null ? ALL_FIELDS : FIELD_INFO[TYPE_INDEX.get(type)];
      return list ? list.map((f) => ({ name: f.name, aliases: f.aliases.slice(), kind: f.kind, desc: f.desc })) : [];
    } catch (e) {
      return [];
    }
  }

  function flags(type) {
    try {
      const list = type == null ? ALL_FLAGS : FLAG_INFO[TYPE_INDEX.get(type)];
      return list ? list.map((f) => ({ name: f.name, aliases: f.aliases.slice(), desc: f.desc })) : [];
    } catch (e) {
      return [];
    }
  }

  const ENUMS = new Map([
    ["status", [["Running", SERV], ["Stopped", SERV], ["Starting", SERV], ["Stopping", SERV], ["Paused", SERV], ["Pausing", SERV], ["Resuming", SERV]].map(([v, t]) => [v, bit(t), "Service status"])],
    ["start", [["Automatic", bit(SERV)], ["Auto", bit(DRV)], ["Manual", bit(SERV, DRV)], ["Disabled", bit(SERV, DRV)], ["Boot", bit(SERV, DRV)], ["System", bit(SERV, DRV)]].map(([v, m]) => [v, m, "How it starts"])],
    ["category", ["apps", "background", "services", "windows", "kernel"].map((v) => [v, bit(PROC), "Program category"])],
    ["type", [
      ...["Kernel driver", "File system driver"].map((v) => [v, bit(DRV), "Driver type"]),
      ...["Administrator", "Standard user", "Guest"].map((v) => [v, bit(ACCT), "Account type"]),
      ...["process", "file", "folder", "item", "startup", "registry", "alert", "summary"].map((v) => [v, bit(EVT), "Event kind"]),
    ]],
    ["verdict", ["detected", "clean", "noted", "skipped", "error"].map((v) => [v, bit(EVT), "Scan result"])],
    ["severity", ["malicious", "suspicious"].map((v) => [v, bit(EVT), "Alert severity"])],
  ]);

  const quoteValue = (v) => (/[\s"()]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v);

  function typeMask(types) {
    if (!Array.isArray(types) || !types.length) return ALL;
    let m = 0;
    for (const t of types) {
      const i = TYPE_INDEX.get(t);
      if (i !== undefined) m |= 1 << i;
    }
    return m || ALL;
  }

  function fieldDesc(name, mask) {
    const f = FIELD.get(name);
    const own = f.mask & mask;
    return own && (own & (own - 1)) === 0 ? f.descs[31 - Math.clz32(own)] : f.desc;
  }

  function fieldSuggestions(prefix, mask, start, end, withOp, text) {
    const exact = [], rest = [];
    const add = (name, detail) => {
      const insert = withOp ? name + ":" : name;
      if (insert === text.slice(start, end)) return;
      (name === prefix ? exact : rest).push({ label: insert, insert, detail, start, end });
    };
    if ("is".startsWith(prefix)) add("is", "A flag, e.g. is:unsigned or is:hidden");
    if ("in".startsWith(prefix) && mask & PATH_MASK) add("in", "Inside a folder, e.g. in:downloads");
    for (const [name] of FIELD_LIST) {
      const f = FIELD.get(name);
      if (!(f.mask & mask)) continue;
      if (name.startsWith(prefix)) add(name, fieldDesc(name, mask));
      else {
        const alias = f.aliases.find((a) => a.startsWith(prefix));
        if (alias) add(alias, `${fieldDesc(name, mask)} (same as ${name})`);
      }
    }
    if ("occupies".startsWith(prefix) && mask & OCC_MASK) add("occupies", "Memory for programs, disk space for files, folders and drives");
    return exact.concat(rest);
  }

  function valueSuggestions(fieldName, prefix, mask, start, end, text) {
    const out = [];
    const add = (value, detail) => {
      const insert = quoteValue(value);
      if (insert !== text.slice(start, end)) out.push({ label: value, insert, detail, start, end });
    };
    if (fieldName === "is") {
      const seen = new Set();
      for (let ti = 0; ti < TYPES.length; ti++) {
        if (!(mask & (1 << ti))) continue;
        for (const name of FLAG_ORDER[ti]) {
          if (seen.has(name)) continue;
          seen.add(name);
          if (name.startsWith(prefix)) add(name, FLAG.get(name).desc[ti]);
          else {
            const alias = (FLAG_ALIASES.get(name) || []).find((a) => a.startsWith(prefix));
            if (alias) add(alias, `${FLAG.get(name).desc[ti]} (same as ${name})`);
          }
        }
      }
      return out;
    }
    if (fieldName === "in") {
      if (mask & PATH_MASK) for (const [name, desc] of KNOWN_FOLDERS) if (name.startsWith(prefix)) add(name, desc);
      return out;
    }
    const canon = ALIAS.get(fieldName);
    if (canon === undefined || canon === "occupies") return out;
    const f = FIELD.get(canon);
    if (!(f.mask & mask)) return out;
    if (f.kind === "bool") {
      if ("yes".startsWith(prefix)) add("yes", f.desc);
      if ("no".startsWith(prefix)) add("no", f.desc);
      return out;
    }
    for (const [value, m, detail] of ENUMS.get(canon) || NO_LIST) {
      if (m & mask && value.toLowerCase().startsWith(prefix)) add(value, detail);
    }
    return out;
  }

  const FIELD_WORD = /^[A-Za-z][A-Za-z0-9_-]*$/;

  function suggest(text, caret, types) {
    try {
      const src = typeof text === "string" ? text : "";
      let at = Math.floor(Number(caret));
      if (!(at >= 0) || at > src.length) at = src.length;
      const mask = typeMask(types);
      const toks = lex(src, { text: src, warnings: [], deep: false });
      let tok = null;
      for (const t of toks) {
        if (t.start >= at) break;
        if (t.t === TERM && at <= t.end) tok = t;
      }
      if (!tok) return [];
      let out;
      if (tok.field === null) {
        const word = src.slice(tok.start, at);
        out = !tok.quoted && FIELD_WORD.test(word) ? fieldSuggestions(word.toLowerCase(), mask, tok.start, tok.end, true, src) : [];
      } else if (at <= tok.fieldEnd) {
        out = fieldSuggestions(src.slice(tok.start, at).toLowerCase(), mask, tok.start, tok.fieldEnd, false, src);
      } else if (at >= tok.valueStart) {
        let prefix = src.slice(tok.valueStart, at);
        if (tok.quoted) prefix = prefix.slice(1).replace(/""/g, '"');
        out = valueSuggestions(tok.field.toLowerCase(), prefix.toLowerCase(), mask, tok.valueStart, tok.end, src);
      } else out = [];
      return out.slice(0, MAX_SUGGESTIONS);
    } catch (e) {
      return [];
    }
  }

  const api = { parse, test, fields, flags, suggest, toBackend };
  if (typeof module === "object" && module && module.exports) module.exports = api;
  if (typeof window === "object" && window) window.BtaQuery = api;
})();
