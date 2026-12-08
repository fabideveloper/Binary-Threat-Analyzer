(function () {
  "use strict";

  const { api, icon } = window.BTA;
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const el = (html) => { const t = document.createElement("template"); t.innerHTML = html.trim(); return t.content.firstElementChild; };
  const own = (obj, key) => (Object.hasOwn(obj, key) ? obj[key] : undefined);

  const app = $("#app");
  const win = window.__TAURI__ ? window.__TAURI__.window.getCurrentWindow() : null;
  const state = {
    page: { id: "home" },
    back: [],
    fwd: [],
    info: null,
    processes: [],
    kernel: { drivers: [], services: [], autostart: [] },
    accounts: { users: [], groups: [], service: [] },
    open: new Set(["sec:overview", "sec:programs", "cat:apps", "sec:kernel", "k:procs", "pid:4", "sec:startup", "st:auto", "sec:users", "u:accounts", "sec:files", "fs:PC"]),
    fsCache: new Map(),
    denied: new Set(),
    showHidden: true,
    filter: "",
    techOpen: true,
    techTab: "process",
    navScroll: false,
    settings: { developerMode: true },
    engine: null,
    history: [],
    quarantine: [],
    scan: null,
    scanLines: [],
    drawerTab: "events",
    threat: null,
    updating: false,
    live: null,
    liveEvents: [],
    liveFilter: "all",
    liveExits: true,
    liveSelected: null,
    shield: null,
    shieldTest: null,
    shieldBusy: false,
  };

  const PAGES = new Set(["home", "live", "shield", "history", "quarantine", "settings", "find"]);
  const SECTION_PAGE = { programs: "list:programs", kernel: "list:kernel", startup: "list:startup", users: "list:users", files: "dir:PC" };
  const ALT_KEYS = ["go:home", "nav:programs", "nav:kernel", "nav:startup", "nav:users", "nav:files", "go:history", "go:quarantine"];
  const CATEGORIES = ["apps", "background", "services", "windows"];
  const CAT_LABEL = { apps: "Apps", background: "Background", services: "Services", windows: "Windows" };
  const CAT_SUB = {
    apps: "Programs with a window, and the processes they started.",
    background: "Programs running without a window.",
    services: "Programs started by Windows' service manager.",
    windows: "Programs that live in the Windows folder.",
  };
  const LIST_META = {
    programs: ["Programs", "cpu", "programs", "Every program running on this PC, grouped by kind."],
    kernel: ["Kernel", "kernel", "kernel", "Processes and drivers that run inside the Windows kernel, with full access to your PC."],
    kprocs: ["Kernel processes", "kernel", "kernel", "Processes that belong to the Windows kernel itself."],
    drivers: ["Drivers", "kernel", "kernel", "Drivers Windows reports as loaded right now. Each one runs inside the kernel."],
    startup: ["Startup", "power", "startup", "Everything that starts by itself, with Windows or when you sign in."],
    autostart: ["Starts when you sign in", "power", "startup", "Run keys in the registry and Startup folders."],
    services: ["Services", "gear", "startup", "Background services and the accounts they run as."],
    users: ["Users", "user", "users", "Accounts and groups on this PC, and the built-in accounts that services run as."],
    accounts: ["Accounts", "user", "users", "Local accounts on this PC."],
    groups: ["Groups", "user", "users", "Groups decide what their members are allowed to do."],
    svcaccts: ["Service accounts", "user", "users", "Built-in accounts that Windows services run as."],
  };
  const TRUST_PHRASE = { system: "Part of Windows", self: "Part of BTA" };
  const FILE_TYPES = {
    exe: "Application", dll: "Library", sys: "System file", lnk: "Shortcut", txt: "Text", log: "Log", md: "Text", pdf: "PDF", zip: "Archive", "7z": "Archive", rar: "Archive",
    ini: "Settings", json: "Settings", xml: "XML", toml: "Settings", dat: "Data", tmp: "Temporary", png: "Image", jpg: "Image", jpeg: "Image", gif: "Image", svg: "Image",
    docx: "Document", xlsx: "Spreadsheet", pptx: "Presentation", ttf: "Font", otf: "Font", rs: "Source code", js: "Script", ps1: "Script", bat: "Script", cmd: "Script",
    msi: "Installer", cab: "Archive", mp3: "Audio", mp4: "Video", pdb: "Debug symbols", inf: "Setup information", cat: "Security catalog", mui: "Language resources",
  };
  const POWERFUL = new Set(["SeDebugPrivilege", "SeTcbPrivilege", "SeLoadDriverPrivilege", "SeTakeOwnershipPrivilege", "SeBackupPrivilege", "SeRestorePrivilege", "SeImpersonatePrivilege", "SeAssignPrimaryTokenPrivilege", "SeCreateTokenPrivilege", "SeManageVolumePrivilege", "SeSecurityPrivilege", "SeSystemEnvironmentPrivilege"]);
  const PRIV_STATE = { on: "Enabled", default: "Enabled by default", off: "Disabled" };
  const NAV_CAP = 1500;
  const GRID_CAP = 3000;
  const TONES = new Set(["danger", "warn", "probation", "ok", "info"]);
  const TONE_ICON = { danger: "shieldAlert", warn: "alert", probation: "hourglass", ok: "check", info: "info" };
  const SCAN_LABEL = { quick: "Quick scan", full: "Full scan", custom: "Custom scan" };
  const SEVERITY_TONE = { test: "warn", malicious: "danger", suspicious: "warn", info: "info" };
  const SIGN_TONE = { signed: "ok", invalid: "danger", unsigned: "warn", package: "info" };

  const toneOf = (t) => (TONES.has(t) ? t : "info");
  const word = (text, tone) => `<span class="word${TONES.has(tone) ? " tone-" + tone : ""}">${esc(text)}</span>`;
  const endWord = (text, tone) => `<span class="end${TONES.has(tone) ? " tone-" + tone : ""}">${esc(text)}</span>`;
  const cnt = (n) => `<span class="end">${esc(n)}</span>`;
  const none = '<span class="faint">None</span>';
  const unknown = '<span class="faint">Unknown</span>';
  const orNone = (v) => (v ? esc(v) : none);
  const kvList = (rows) => `<dl class="kv">${rows.map(([k, v, cls]) => `<dt>${k}</dt><dd${cls ? ` class="${cls}"` : ""}>${v}</dd>`).join("")}</dl>`;
  const gone = (msg) => `<div class="pg"><p class="empty">${esc(msg)}</p></div>`;
  const byName = (a, b) => String(a.name).localeCompare(String(b.name), "en", { sensitivity: "base" }) || (a.pid || 0) - (b.pid || 0);
  const parentOf = (path) => (path.includes("\\") ? path.slice(0, path.lastIndexOf("\\")) : "PC");
  const exePath = (cmd) => { const m = /^"([^"]+)"|^(.+?\.(?:exe|com|bat|cmd|lnk))(?=\s|$)/i.exec((cmd || "").trim()); return m ? m[1] || m[2] : ""; };
  const memText = (bytes) => (bytes ? bytesText(bytes) : "");
  const isKernel = (p) => p.category === "kernel";
  const hasFile = (p) => p.path.includes("\\");
  const hidden = (n) => /H/.test(n.attr || "");
  const sameFile = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();
  const findDriver = (path) => state.kernel.drivers.find((d) => sameFile(d.path, path)) || null;
  const findAccount = (name) => state.accounts.users.find((u) => sameFile(u.name, name)) || state.accounts.service.find((s) => s.name === name) || null;
  const isServiceAccount = (name) => state.accounts.service.some((s) => s.name === name);
  const acctLink = (name, label) => { const a = findAccount(name); return a ? `<a href="#" data-open="user:${esc(a.name)}">${esc(label || name)}</a>` : esc(label || name); };
  const pidLink = (x) => `<a href="#" data-open="pid:${x.pid}">${esc(x.name)}</a>`;
  const fileLink = (path) => `<a href="#" class="mono" data-open="file:${esc(path)}">${esc(path)}</a>`;
  const dirLink = (path) => `<a href="#" class="mono" data-open="dir:${esc(parentOf(path))}" title="Open file location">${esc(path)}</a>`;
  const verified = (company) => (company ? `${esc(company)} <span class="faint">· from the file, not verified</span>` : unknown);
  const dateText = (sec) => (sec ? new Date(sec * 1000).toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "");
  const agoText = (sec) => { const d = Math.floor(sec / 86400); return d < 1 ? "Today" : d === 1 ? "Yesterday" : `${d} days ago`; };
  const bytesText = (b) => { const u = ["bytes", "KB", "MB", "GB", "TB"]; let i = 0; while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; } return `${i ? b.toFixed(b >= 100 ? 0 : 1) : b} ${u[i]}`; };
  function uptimeText(s) {
    const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    return d ? `${d} ${d === 1 ? "day" : "days"} ${h} h` : h ? `${h} h ${m} min` : `${m} min`;
  }
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
  const durText = (s) => { const t = Math.round(s); return t >= 60 ? `${Math.floor(t / 60)} min ${t % 60} s` : `${t} s`; };
  const scanCount = (p) => `${p.scanned.toLocaleString("en-US")} files checked${p.detections ? ` · ${p.detections} found` : ""}`;
  const sigHtml = (sig) => (sig ? `<span class="tone-${own(SIGN_TONE, sig.status) || "info"}">${esc(sig.detail)}</span>${sig.kind === "catalog" ? ' <span class="faint">· through a Windows catalog</span>' : ""}` : unknown);
  const num = (n) => esc(Number(n).toLocaleString("en-US"));
  const activeRules = (t) => t.builtinRules + t.externalRules - t.disabled;
  const threatText = () => {
    const t = state.threat;
    if (!t) return '<span class="faint">Loading…</span>';
    const updated = Math.max(0, ...t.sources.map((s) => s.updated));
    return `${num(activeRules(t))} rules${t.hashes ? ` · ${num(t.hashes)} known-malware hashes` : ""}` +
      (updated ? ` <span class="faint">· updated ${esc(dateText(updated))}</span>` : ' <span class="faint">· built-in rules only. Update them in Settings</span>');
  };
  const fileInfo = new Map();
  const procDetail = new Map();
  const fsLoading = new Map();

  const Q = window.BtaQuery || null;
  const FIND_LIMIT = 20000;
  const FIND_KEEP = 5000;
  const SIGNED_PATH = { process: (x) => x.path, service: (x) => x.path, driver: (x) => x.path, startup: (x) => x.target, file: (x) => x.path };
  const finder = {
    query: null,
    sigs: new Map(),
    sigQueue: new Set(),
    sigBusy: 0,
    sizes: new Map(),
    sizeQueue: new Set(),
    sizing: new Set(),
    sizeRun: 1,
    folders: Object.create(null),
    fetchTimer: 0,
    redrawTimer: 0,
    findTimer: 0,
    findSeq: 0,
  };
  const suggestion = { items: [], index: -1, input: null, host: null };

  const fsType = (n) => (n.kind === "file" ? "file" : n.kind === "drive" ? "drive" : "folder");
  const parseQuery = (text) => (Q && String(text).trim() ? Q.parse(String(text)) : null);
  // Anything beyond plain words: fields, flags, operators, wildcards or grouping.
  const structured = (text) => /(^|[\s(!-])[a-z][\w-]*(:|=|!=|>|<)/i.test(text) || /(^|\s)(OR|AND|NOT|\|)(\s|$)/.test(text) || /[()*?]/.test(text);

  function queryCtx() {
    const byPid = new Map(state.processes.map((p) => [p.pid, p]));
    return {
      now: Date.now(),
      signature: (path) => finder.sigs.get(String(path).toLowerCase()),
      folderSize: (path) => finder.sizes.get(String(path).toLowerCase()),
      folder: (name) => finder.folders[String(name).toLowerCase()],
      parentName: (pid) => { const p = byPid.get(pid); return p ? p.name : undefined; },
      typeOf: (n) => typeOf(n),
    };
  }

  // A test for one parsed query, or null when everything matches. Items the query can't
  // decide yet ask for the data they need (signatures, folder sizes); the views redraw when
  // it arrives.
  function matcherFor(query) {
    if (!Q || !query || query.empty) return null;
    const ctx = queryCtx();
    return (item, type) => {
      const r = Q.test(query, item, type, ctx);
      if (r === undefined) wantData(query, item, type);
      return r === true;
    };
  }

  function wantData(query, item, type) {
    const get = own(SIGNED_PATH, type);
    const path = get ? get(item) : "";
    if (query.needs.signer && path && !finder.sigs.has(path.toLowerCase())) finder.sigQueue.add(path);
    if (query.needs.folderSize && type === "folder" && item.path && !finder.sizes.has(item.path.toLowerCase())) finder.sizeQueue.add(item.path);
    if (!finder.fetchTimer) finder.fetchTimer = setTimeout(() => { finder.fetchTimer = 0; fetchSignatures(); fetchFolderSizes(); }, 0);
  }

  async function fetchSignatures() {
    if (finder.sigBusy || !finder.sigQueue.size) return;
    const batch = [...finder.sigQueue].slice(0, 48);
    batch.forEach((p) => finder.sigQueue.delete(p));
    finder.sigBusy = batch.length;
    renderSearchHint();
    let found = {};
    try { found = await api.signatures(batch); } catch (_) {}
    for (const p of batch) finder.sigs.set(p.toLowerCase(), own(found, p) || { status: "missing", signer: "" });
    finder.sigBusy = 0;
    redrawForQuery();
    fetchSignatures();
  }

  function fetchFolderSizes() {
    const paths = [...finder.sizeQueue].filter((p) => !finder.sizing.has(p.toLowerCase()));
    finder.sizeQueue.clear();
    if (!paths.length) return;
    paths.forEach((p) => finder.sizing.add(p.toLowerCase()));
    renderSearchHint();
    api.folderSizes(finder.sizeRun, paths).catch(() => {
      paths.forEach((p) => finder.sizing.delete(p.toLowerCase()));
      renderSearchHint();
    });
  }

  function onFolderSize(e) {
    if (!e || e.id !== finder.sizeRun || !e.done) return;
    const key = String(e.path).toLowerCase();
    finder.sizing.delete(key);
    finder.sizes.set(key, e.bytes);
    redrawForQuery();
  }

  function stopFolderSizes() {
    if (!finder.sizing.size) return;
    api.cancelFolderSizes(finder.sizeRun).catch(() => {});
    finder.sizing.clear();
    finder.sizeRun++;
  }

  function redrawForQuery() {
    renderSearchHint();
    if (finder.redrawTimer) return;
    finder.redrawTimer = setTimeout(() => {
      finder.redrawTimer = 0;
      renderNav();
      if (/^(list|dir):|^live$/.test(state.page.id)) renderPage();
      if (!$("#palette").hidden) renderPalette();
    }, 120);
  }

  function setFilter(text) {
    state.filter = text;
    finder.query = parseQuery(text);
    if (!finder.query || !finder.query.needs.folderSize) stopFolderSizes();
    renderSearchHint();
    renderNav();
    if (/^(list|dir):|^live$/.test(state.page.id)) renderPage();
  }

  function renderSearchHint() {
    const host = $("#navHint");
    if (!host) return;
    const q = finder.query;
    const parts = [];
    if (q && q.warnings.length) parts.push(`<span class="tone-warn">${esc(q.warnings[0].message)}</span>`);
    const checking = finder.sigBusy + finder.sigQueue.size;
    if (checking) parts.push(`Checking ${plural(checking, "signature", "signatures")}…`);
    if (finder.sizing.size) parts.push(`Measuring ${plural(finder.sizing.size, "folder", "folders")}…`);
    if (state.filter.trim()) parts.push('<a href="#" data-action="findFiles">Search every file on this PC</a>');
    host.innerHTML = parts.join(" · ");
    host.hidden = !parts.length;
  }

  // Completions for the search box `input`, listed in `host` under it.
  function updateSuggest(input, host) {
    if (!Q || !host || document.activeElement !== input) {
      if (host) host.hidden = true;
      return;
    }
    const caret = input.selectionStart == null ? input.value.length : input.selectionStart;
    const items = Q.suggest(input.value, caret, null).slice(0, 8);
    Object.assign(suggestion, { items, index: -1, input, host });
    host.innerHTML = items.map((s, i) => `<div class="sg-item" role="option" data-si="${i}"><span class="sg-label">${esc(s.label)}</span><span class="sg-detail">${esc(s.detail || "")}</span></div>`).join("");
    host.hidden = !items.length;
  }

  function moveSuggest(delta) {
    const n = suggestion.items.length;
    if (!n || !suggestion.host) return;
    suggestion.index = suggestion.index < 0 ? (delta > 0 ? 0 : n - 1) : (suggestion.index + delta + n) % n;
    $$(".sg-item", suggestion.host).forEach((x) => {
      const on = +x.dataset.si === suggestion.index;
      x.classList.toggle("active", on);
      x.setAttribute("aria-selected", on);
      if (on) x.scrollIntoView({ block: "nearest" });
    });
  }

  function acceptSuggest(i) {
    const s = suggestion.items[i];
    const input = suggestion.input;
    if (!s || !input) return;
    const v = input.value;
    input.value = v.slice(0, s.start) + s.insert + v.slice(s.end);
    const caret = s.start + s.insert.length;
    input.setSelectionRange(caret, caret);
    input.dispatchEvent(new Event("input"));
  }

  function hideSuggest() {
    if (suggestion.host) suggestion.host.hidden = true;
    suggestion.items = [];
    suggestion.index = -1;
  }

  // Arrow keys, Tab, Enter and Escape for an open completion list. True when the key was used.
  function suggestKeys(e, input) {
    const open = suggestion.input === input && suggestion.host && !suggestion.host.hidden && suggestion.items.length;
    if (!open) return false;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") moveSuggest(e.key === "ArrowDown" ? 1 : -1);
    else if (e.key === "Tab") acceptSuggest(Math.max(0, suggestion.index));
    else if (e.key === "Enter" && suggestion.index >= 0) acceptSuggest(suggestion.index);
    else if (e.key === "Escape") { e.stopPropagation(); hideSuggest(); }
    else return false;
    e.preventDefault();
    return true;
  }

  const SEARCH_TYPES = [["process", "Programs"], ["service", "Services"], ["driver", "Drivers"], ["startup", "Startup entries"], ["account", "Accounts"], ["group", "Groups"], ["file", "Files"], ["folder", "Folders"], ["drive", "Drives"], ["event", "Live watch events"]];
  const SEARCH_SYNTAX = [
    ["chrome", "The name (or description, company, path) contains the word."],
    ["signedby=\"Microsoft\"  name:svc*", "A field contains the value (: and = mean the same); * and ? are wildcards; == is exact."],
    ["size>100  size>1gb  mem>=500mb  cpu>5", "Compare numbers. A size without a unit is in MB; kb, mb, gb and tb work too."],
    ["occupies>2gb", "Memory for programs, disk space for files, folders and drives."],
    ["modified<7d  started<10m", "Newer than; > means older. Units: s, m, h, d, w, mo, y."],
    ["modified>2026-12-01  created:today", "Dates: 2026, 2026-12, 2026-12-01, today, yesterday."],
    ["is:unsigned  is:hidden  is:running", "Flags. Each kind of item has its own, listed below."],
    ["signedby:microsoft  is:microsoft", "Who signed the file. BTA checks signatures as needed."],
    ["in:downloads  in:\"C:\\Program Files\"", "Inside a folder: downloads, desktop, documents, temp, appdata, programfiles, windows, system32, startup…"],
    ["-word  -is:signed  NOT x", "Leave matches out."],
    ["a OR b  (a OR b) c", "Either one. Spaces mean all of them; parentheses group."],
    ["company=  signedby:", "company= finds an empty field; signedby: finds any value."],
  ];

  function searchHelp() {
    if (!Q) return;
    const syntax = kvList(SEARCH_SYNTAX.map(([k, v]) => [`<code>${esc(k)}</code>`, esc(v)]));
    const types = SEARCH_TYPES.map(([t, label]) => {
      const fields = Q.fields(t).map((f) => `<dt><code>${esc(f.name)}</code></dt><dd>${esc(f.desc || "")}${f.aliases && f.aliases.length ? ` <span class="faint">· also ${f.aliases.map(esc).join(", ")}</span>` : ""}</dd>`).join("");
      const flags = Q.flags(t).map((f) => `<code title="${esc(f.desc || "")}">is:${esc(f.name)}</code>`).join(" ");
      return `<details class="help-type"><summary>${esc(label)}</summary><dl class="help-fields">${fields}</dl>${flags ? `<p class="help-flags">${flags}</p>` : ""}</details>`;
    }).join("");
    const examples = ["is:unsigned in:downloads", "signedby:microsoft -is:running", "occupies>1gb", "ext:exe modified<1d", "user:system cpu>10", "is:alert time<1h"];
    modal({
      title: "Searching in BTA",
      wide: true,
      body: `<p class="help-lead">The same search works in the navigator, on list pages, in folders, in the Ctrl+K palette and in Find files. Text is matched without regard to case.</p>${syntax}<p class="help-lead">Try: ${examples.map((x) => `<a href="#" data-action="tryQuery" data-arg="${esc(x)}"><code>${esc(x)}</code></a>`).join(" · ")}</p>${types}`,
      actions: [{ label: "Close", value: true, primary: true }],
    });
  }

  function tryQuery(text) {
    const m = $("#modal");
    if (!m.hidden) m.click();
    app.classList.remove("no-nav");
    const input = $("#navFilter");
    input.value = text;
    setFilter(text);
    input.focus();
  }

  function startFind(text) {
    const query = parseQuery(text);
    const ast = query && Q ? Q.toBackend(query) : null;
    if (state.find && !state.find.done) api.cancelSearch(state.find.id).catch(() => {});
    const id = ++finder.findSeq;
    state.find = { id, text, items: [], scanned: 0, matched: 0, dirs: 0, current: "", done: !ast, truncated: false, error: "", warnings: query ? query.warnings : [], started: Date.now() };
    if (!ast) state.find.error = text.trim() ? "Nothing in this search applies to files." : "";
    go({ id: "find" });
    if (ast) {
      api.searchFiles(id, [], ast, FIND_LIMIT).catch((e) => {
        if (!state.find || state.find.id !== id) return;
        Object.assign(state.find, { error: String(e), done: true });
        renderFindSoon();
      });
    }
  }

  function stopFind() {
    if (!state.find || state.find.done) return;
    api.cancelSearch(state.find.id).catch(() => {});
    state.find.done = true;
    state.find.stopped = true;
    renderFindSoon();
  }

  function onSearchResults(e) {
    const f = state.find;
    if (!f || !e || e.id !== f.id) return;
    if (e.items && e.items.length && f.items.length < FIND_KEEP) f.items.push(...e.items.slice(0, FIND_KEEP - f.items.length));
    Object.assign(f, { scanned: e.scanned || f.scanned, matched: e.matched || f.matched, dirs: e.dirs || f.dirs, current: e.current || f.current, truncated: !!e.truncated || f.truncated });
    if (e.done) f.done = true;
    renderFindSoon();
  }

  // Updates the running search in place, so the search box keeps its focus and caret.
  function renderFindSoon() {
    if (finder.findTimer) return;
    finder.findTimer = setTimeout(() => {
      finder.findTimer = 0;
      if (state.page.id !== "find") return;
      const status = $("#findStatus"), results = $("#findResults"), action = $("#findAction");
      if (!status || !results || !action) return renderPage();
      status.innerHTML = findStatusHtml();
      results.innerHTML = findResultsHtml();
      action.outerHTML = findActionHtml();
    }, 200);
  }

  const findActionHtml = () => {
    const running = !!state.find && !state.find.done;
    return `<span id="findAction">${running ? btn("Stop", "stop", 'data-action="stopFind"') : btn("Search", "search", 'data-action="runFind"', " btn-primary")}</span>`;
  };

  function findStatusHtml() {
    const f = state.find;
    if (!f) return '<span class="faint">Searches every file and folder on this PC, or only where in: points. Examples: <code>occupies>1gb</code> · <code>ext:exe is:unsigned in:downloads</code> · <code>modified<1d -in:temp</code></span>';
    const secs = Math.max(0, (Date.now() - f.started) / 1000);
    const counts = `${num(f.scanned)} items in ${num(f.dirs)} folders · ${num(f.matched)} ${f.matched === 1 ? "match" : "matches"}`;
    let status;
    if (f.error) status = `<span class="tone-warn">${esc(f.error)}</span>`;
    else if (!f.done) status = `Searching… ${counts}${f.current ? ` · <span class="mono">${esc(f.current)}</span>` : ""}`;
    else status = `${f.stopped ? "Stopped" : "Done"} after ${secs.toFixed(1)} s · ${counts}${f.truncated ? ` · stopped at ${num(FIND_LIMIT)} matches` : ""}`;
    if (f.warnings && f.warnings.length) status += ` · <span class="tone-warn">${esc(f.warnings[0].message)}</span>`;
    return status;
  }

  function findResultsHtml() {
    const f = state.find;
    if (!f) return "";
    const rows = f.items.map((n) => {
      const [ic, c] = fsIcon(n, false);
      const size = n.bytes != null ? bytesText(n.bytes) : n.size || "";
      const when = n.modified ? new Date(n.modified).toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "";
      return { open: (n.kind === "file" ? "file:" : "dir:") + n.path, title: n.path, cls: hidden(n) ? "dim" : "", cells: [`${icon(ic, c)}${esc(n.name)}`, esc(size), esc(when), `<span class="muted">${esc(parentOf(n.path))}</span>`] };
    });
    const table = grid([["Name", "nw"], ["Size", "nw r"], ["Modified", "nw"], ["Folder", "clip mono"]], rows, f.done ? "Nothing found." : "Searching…");
    return box("Matches", table, { count: `${num(f.items.length)}${f.matched > f.items.length ? ` of ${num(f.matched)}` : ""}` });
  }

  function pageFind() {
    const text = state.find ? state.find.text : state.filter;
    const bar = `<div class="find-bar"><label class="input-wrap">${icon("search")}<input class="input" id="findInput" value="${esc(text)}" placeholder="e.g. ext:exe is:unsigned in:downloads" aria-label="What to find" aria-autocomplete="list" aria-controls="findSuggest" autocomplete="off" spellcheck="false"></label>${findActionHtml()}${btn("How to search", "info", 'data-action="searchHelp"')}<div class="suggest" id="findSuggest" role="listbox" hidden></div></div>`;
    return `<div class="pg">${pageHead("Find files", "Every file and folder that matches a search, found by walking the disk.")}${bar}<p class="find-status" id="findStatus">${findStatusHtml()}</p><div id="findResults">${findResultsHtml()}</div></div>`;
  }

  function go(page) {
    if (page.id === state.page.id) state.page = Object.assign({}, state.page, page);
    else {
      state.page.scroll = $("#page").scrollTop;
      state.back.push(state.page);
      if (state.back.length > 50) state.back.shift();
      state.fwd = [];
      state.page = page;
    }
    afterNav();
  }

  const goBack = () => step(state.back, state.fwd);
  const goForward = () => step(state.fwd, state.back);

  function step(from, to) {
    const next = from.pop();
    if (!next) return;
    state.page.scroll = $("#page").scrollTop;
    to.push(state.page);
    state.page = next;
    afterNav();
  }

  function afterNav() {
    reveal(state.page.id);
    state.navScroll = true;
    renderNav();
    renderPage();
    renderToolbar();
  }

  function leavePage(dead) {
    state.back = state.back.filter((pg) => !dead(pg));
    state.fwd = state.fwd.filter((pg) => !dead(pg));
    if (dead(state.page)) state.page = state.back.pop() || { id: "home" };
  }

  function reveal(id) {
    const [kind, ...rest] = id.split(":");
    const arg = rest.join(":");
    const add = (...keys) => keys.forEach((k) => state.open.add(k));
    if (kind === "pid") {
      const p = state.processes.find((x) => x.pid === +arg);
      if (!p) return;
      add(isKernel(p) ? "sec:kernel" : "sec:programs", isKernel(p) ? "k:procs" : "cat:" + p.category);
      const byPid = new Map(state.processes.map((x) => [x.pid, x]));
      const seen = new Set();
      for (let up = groupParent(p, byPid); up && !seen.has(up.pid); up = groupParent(up, byPid)) { seen.add(up.pid); add("pid:" + up.pid); }
    } else if (kind === "drv") add("sec:kernel", "k:drivers");
    else if (kind === "auto") add("sec:startup", "st:auto");
    else if (kind === "svc") add("sec:startup", "st:svc");
    else if (kind === "group") add("sec:users", "u:groups");
    else if (kind === "user") add("sec:users", isServiceAccount(arg) ? "u:svc" : "u:accounts");
    else if (kind === "file" || kind === "dir") {
      add("sec:files", "fs:PC");
      const parts = arg.split("\\");
      for (let i = 1; i < parts.length; i++) add("fs:" + parts.slice(0, i).join("\\"));
    } else if (kind === "list") {
      const m = arg.startsWith("cat:") ? LIST_META.programs : own(LIST_META, arg);
      if (m) add("sec:" + m[2]);
    } else if (PAGES.has(id) || kind === "scan") add("sec:overview");
  }

  function showSection(name) {
    const target = own(SECTION_PAGE, name);
    if (!target) return;
    app.classList.remove("no-nav");
    state.open.add("sec:" + name);
    go({ id: target });
    const band = $(`#navTree [data-key="sec:${name}"]`);
    if (band) band.scrollIntoView({ block: "start" });
  }

  function setTheme(t) {
    const theme = t === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem("bta-theme", theme); } catch (_) {}
    if (state.page.id === "settings") renderPage();
  }

  function renderToolbar() {
    const busy = !!state.scan;
    const b = (action, ic, title, o = {}) => `<button type="button" class="tb-btn${o.label ? " wl" : ""}" data-action="${action}"${o.arg ? ` data-arg="${o.arg}"` : ""} title="${title}" aria-label="${title}"${o.disabled ? " disabled" : ""}${o.pressed === undefined ? "" : ` aria-pressed="${o.pressed}"`}>${icon(ic, o.c)}${o.label ? `<span>${o.label}</span>` : ""}</button>`;
    const sep = '<span class="tb-sep" role="separator"></span>';
    $("#toolbar").innerHTML = `
      <div class="tb-group">${b("back", "arrowLeft", "Back (Alt+Left)", { disabled: !state.back.length })}${b("forward", "arrowRight", "Forward (Alt+Right)", { disabled: !state.fwd.length })}</div>${sep}
      <div class="tb-group">${b("go", "home", "Home (Alt+1)", { arg: "home" })}${b("go", "clock", "History (Alt+7)", { arg: "history" })}${b("go", "box", "Quarantine (Alt+8)", { arg: "quarantine" })}</div>${sep}
      <div class="tb-group">${b("scan", "play", "Quick scan", { arg: "quick", label: "Quick scan", c: "c-mint", disabled: busy })}${b("scan", "scan", "Full scan", { arg: "full", label: "Full scan", c: "c-accent", disabled: busy })}${b("customScan", "folder", "Scan a file or folder…", { c: "c-amber", disabled: busy })}${b("cancelScan", "stop", "Stop scan", { c: "c-coral", disabled: !busy })}</div>${sep}
      <div class="tb-group">${b("refresh", "refresh", "Refresh (F5)")}</div>${sep}
      <div class="tb-group">${b("toggleNav", "panelLeft", "Navigator (Ctrl+B)", { pressed: !app.classList.contains("no-nav") })}${b("toggleDrawer", "panelBottom", "Activity log (Ctrl+J)", { pressed: app.classList.contains("drawer-open") })}</div>
      <span class="tb-spacer"></span>
      <button type="button" class="command-center" data-action="palette" title="Search (Ctrl+K)">${icon("search")}<span>Search programs, drivers, users, files…</span><kbd>Ctrl+K</kbd></button>
      ${b("go", "gear", "Settings (Ctrl+,)", { arg: "settings" })}`;
  }

  function groupParent(p, byPid) {
    const parent = byPid.get(p.ppid);
    return parent && parent.pid !== p.pid && parent.pid !== 0 && parent.category === p.category && !/^explorer\.exe$/i.test(parent.name) ? parent : null;
  }

  function programTree() {
    const byPid = new Map(state.processes.map((p) => [p.pid, p]));
    const kids = new Map();
    for (const p of state.processes) {
      const parent = groupParent(p, byPid);
      const key = parent ? parent.pid : "root:" + p.category;
      if (!kids.has(key)) kids.set(key, []);
      kids.get(key).push(p);
    }
    for (const list of kids.values()) list.sort(byName);
    return kids;
  }

  function typeOf(n) {
    if (n.kind === "drive") return n.type || "Drive";
    if (n.kind !== "file") return "Folder";
    if (/\.sys$/i.test(n.name) && /\\system32\\drivers\\/i.test(n.path)) return "Driver";
    const m = /\.([a-z0-9]+)$/i.exec(n.name);
    return (m && own(FILE_TYPES, m[1].toLowerCase())) || "File";
  }

  const fsIcon = (n, open) => (n.kind === "pc" ? ["monitor", ""] : n.kind === "drive" ? ["drive", ""] : n.kind === "dir" ? [open ? "folderOpen" : "folder", "c-amber"] : /\.(exe|dll|sys)$/i.test(n.name) ? ["fileBin", "c-accent"] : ["file", ""]);

  function loadFs(path) {
    if (!fsLoading.has(path)) {
      fsLoading.set(path, api.listChildren(path).catch((e) => {
        if (String(e) === "denied") state.denied.add(path);
        return [];
      }).then((list) => {
        state.fsCache.set(path, list);
        fsLoading.delete(path);
        return list;
      }));
    }
    return fsLoading.get(path);
  }

  function fsNode(path) {
    if (path === "PC") return { name: "This PC", path: "PC", kind: "pc" };
    return (state.fsCache.get(parentOf(path)) || []).find((n) => n.path === path) || null;
  }

  const twisty = (has, open) => `<span class="twisty${has ? (open ? " open" : "") : " none"}"${has ? " data-twisty" : ""}>${icon("chevronRight")}</span>`;

  function renderNav() {
    const host = $("#navTree");
    const top = host.scrollTop;
    const a = document.activeElement;
    const refocus = a && host.contains(a) ? (a.dataset.open ? `[data-open="${CSS.escape(a.dataset.open)}"]` : a.dataset.key ? `[data-key="${CSS.escape(a.dataset.key)}"]` : "") : "";
    const q = state.filter.trim().toLowerCase();
    const cur = state.page.id.startsWith("scan:") ? "history" : state.page.id;
    const m = matcherFor(finder.query);
    const test = (item, type) => !m || m(item, type);
    const plain = !structured(state.filter);
    const hit = (...texts) => !q || (plain && texts.some((s) => String(s).toLowerCase().includes(q)));
    const expanded = (key) => !!q || state.open.has(key);
    const loads = [];

    const row = (o) => {
      const sel = o.open === cur;
      const has = !!o.key;
      const open = has && !!o.expanded;
      return `<button type="button" class="row${sel ? " selected" : ""}${o.dim ? " dim" : ""}" style="--depth:${o.depth || 0}" data-open="${esc(o.open)}"${has ? ` data-key="${esc(o.key)}" aria-expanded="${open}"` : ""}${o.title ? ` title="${esc(o.title)}"` : ""}${sel ? ' aria-current="page"' : ""}>${twisty(has, open)}${o.icon ? icon(o.icon[0], o.icon[1]) : ""}<span class="label">${esc(o.label)}</span>${o.end || ""}</button>`;
    };
    const note = (text, depth) => `<div class="tree-note" style="--depth:${depth}">${esc(text)}</div>`;
    const group = (o, children) => {
      if (q && !children.length) return [];
      const open = expanded(o.key);
      return [row(Object.assign({ expanded: open }, o)), ...(open ? children : [])];
    };

    const kids = programTree();
    const visible = (p) => test(p, "process") || (kids.get(p.pid) || []).some(visible);
    const procRows = (list, depth) => list.filter(visible).flatMap((p) => {
      const ch = (kids.get(p.pid) || []).filter(visible);
      const key = ch.length ? "pid:" + p.pid : "";
      const open = !!key && expanded(key);
      return [
        row({ open: "pid:" + p.pid, key, expanded: open, label: p.name, depth, title: p.path || p.name }),
        ...(open ? procRows(ch, depth + 1) : []),
      ];
    });

    const overview = [["home", "Home", "home"], ["live", "Live watch", "eye"], ["shield", "Ransomware shield", "shieldCheck"], ["find", "Find files", "search"], ["history", "History", "clock"], ["quarantine", "Quarantine", "box"], ["settings", "Settings", "gear"]]
      .filter(([, label]) => hit(label)).map(([id, label, ic]) => row({ open: id, label, icon: [ic, ""] }));

    const programs = CATEGORIES.flatMap((c) => {
      const roots = kids.get("root:" + c) || [];
      if (!roots.length) return [];
      return group({ open: "list:cat:" + c, key: "cat:" + c, label: CAT_LABEL[c], end: cnt(state.processes.filter((p) => p.category === c).length) }, procRows(roots, 1));
    });

    const k = state.kernel;
    const kernel = [
      ...group({ open: "list:kprocs", key: "k:procs", label: "Processes", end: cnt(state.processes.filter(isKernel).length) }, procRows(kids.get("root:kernel") || [], 1)),
      ...group({ open: "list:drivers", key: "k:drivers", label: "Drivers", end: cnt(k.drivers.length) },
        [...k.drivers].sort(byName).filter((d) => test(d, "driver")).map((d) => row({ open: "drv:" + d.name, label: d.name, depth: 1, title: d.desc || d.display }))),
    ];

    const startup = [
      ...group({ open: "list:autostart", key: "st:auto", label: "Starts when you sign in", end: cnt(k.autostart.length) },
        [...k.autostart].sort(byName).filter((x) => test(x, "startup")).map((x) => row({ open: "auto:" + x.name, label: x.name, depth: 1, title: x.location, dim: !x.enabled, end: x.enabled ? "" : endWord("off") }))),
      ...group({ open: "list:services", key: "st:svc", label: "Services", end: cnt(k.services.length) },
        [...k.services].sort((x, y) => x.display.localeCompare(y.display)).filter((s) => test(s, "service")).map((s) => row({ open: "svc:" + s.name, label: s.display || s.name, depth: 1, title: s.name, dim: s.status !== "Running" }))),
    ];

    const ac = state.accounts;
    const users = [
      ...group({ open: "list:accounts", key: "u:accounts", label: "Accounts", end: cnt(ac.users.length) },
        ac.users.filter((u) => test(u, "account")).map((u) => row({ open: "user:" + u.name, label: u.name, depth: 1, dim: !u.enabled, end: u.you ? endWord("you") : u.enabled ? "" : endWord("disabled") }))),
      ...group({ open: "list:groups", key: "u:groups", label: "Groups", end: cnt(ac.groups.length) },
        ac.groups.filter((g) => test(g, "group")).map((g) => row({ open: "group:" + g.name, label: g.name, depth: 1, title: g.desc }))),
      ...group({ open: "list:svcaccts", key: "u:svc", label: "Service accounts", end: cnt(ac.service.length) },
        ac.service.filter((s) => test(s, "svcaccount")).map((s) => row({ open: "user:" + s.name, label: s.name, depth: 1, title: s.desc }))),
    ];

    const files = [];
    const shown = (x) => state.showHidden || !hidden(x);
    const memo = new Map();
    const fsHit = (x) => {
      if (!memo.has(x.path)) {
        memo.set(x.path, false);
        const list = x.kind === "file" ? null : state.fsCache.get(x.path);
        memo.set(x.path, (x.kind !== "pc" && test(x, fsType(x))) || !!(list && list.some((c) => shown(c) && fsHit(c))));
      }
      return memo.get(x.path);
    };
    const walk = (path, depth) => {
      const list = state.fsCache.get(path);
      if (!list) {
        if (!q) { files.push(note("Loading…", depth)); loads.push(loadFs(path)); }
        return;
      }
      const items = list.filter((x) => shown(x) && (!q || fsHit(x)));
      if (!items.length && !q) files.push(note(state.denied.has(path) ? "Access denied" : "Empty", depth));
      for (const x of items.slice(0, NAV_CAP)) {
        const dir = x.kind !== "file";
        const key = dir ? "fs:" + x.path : "";
        const open = dir && (q ? (state.fsCache.get(x.path) || []).some((c) => shown(c) && fsHit(c)) : state.open.has(key));
        files.push(row({ open: (dir ? "dir:" : "file:") + x.path, key, expanded: open, label: x.name, icon: fsIcon(x, open), depth, dim: hidden(x), title: x.note || x.path }));
        if (open) walk(x.path, depth + 1);
      }
      if (items.length > NAV_CAP) files.push(note(`${items.length - NAV_CAP} more. Open the folder to see everything.`, depth));
    };
    const pc = { name: "This PC", path: "PC", kind: "pc" };
    if (expanded("sec:files") && (!q || fsHit(pc))) {
      const open = expanded("fs:PC");
      files.push(row({ open: "dir:PC", key: "fs:PC", expanded: open, label: "This PC", icon: ["monitor", ""] }));
      if (open) walk("PC", 1);
    }

    const sections = [["overview", "Overview", overview], ["programs", "Programs", programs], ["kernel", "Kernel", kernel], ["startup", "Startup", startup], ["users", "Users", users], ["files", "Files", files]];
    let html = "";
    for (const [id, label, rows] of sections) {
      if (q && !rows.length) continue;
      const open = expanded("sec:" + id);
      html += `<button type="button" class="nav-sec" data-key="sec:${id}" aria-expanded="${open}">${twisty(true, open)}<span>${label}</span></button>${open ? rows.join("") : ""}`;
    }
    host.innerHTML = html || `<div class="nav-empty">Nothing matches “${esc(state.filter.trim())}”.</div>`;
    host.scrollTop = top;
    if (refocus) { const f = host.querySelector(refocus); if (f) f.focus({ preventScroll: true }); }
    if (state.navScroll) {
      const s = host.querySelector(".row.selected");
      if (s) s.scrollIntoView({ block: "nearest" });
      if (s || !loads.length) state.navScroll = false;
    }
    if (loads.length) Promise.all(loads).then(() => renderNav());
  }

  function toggleKey(key) {
    if (state.open.has(key)) state.open.delete(key);
    else state.open.add(key);
    renderNav();
  }

  const VIEWS = {
    home: () => pageHome(),
    live: () => pageLive(),
    shield: () => pageShield(),
    history: () => pageHistory(),
    quarantine: () => pageQuarantine(),
    settings: () => pageSettings(),
    find: () => pageFind(),
    pid: (arg) => pageProcess(+arg),
    file: (arg, pg) => pageInspect(arg, pg.sub),
    dir: (arg) => pageDir(arg),
    drv: (arg) => pageDriver(arg),
    auto: (arg) => pageAutostart(arg),
    svc: (arg) => pageService(arg),
    user: (arg) => pageUser(arg),
    group: (arg) => pageGroup(arg),
    list: (arg) => pageList(arg),
    scan: (arg) => pageScan(arg),
  };

  async function renderPage() {
    const host = $("#page");
    const pg = state.page;
    const id = pg.id;
    const token = (renderPage.token = (renderPage.token || 0) + 1);
    renderViewTab();
    const [kind, ...rest] = id.split(":");
    const view = own(VIEWS, kind);
    let html;
    try { html = view ? await view(rest.join(":"), pg) : gone("Nothing to show here."); }
    catch (e) { html = gone(String(e && e.message ? e.message : e)); }
    if (token !== renderPage.token) return;
    const keep = renderPage.shown === id ? host.scrollTop : pg.scroll || 0;
    host.innerHTML = html;
    host.scrollTop = keep;
    renderPage.shown = id;
    delete pg.scroll;
    renderViewTab();
  }

  function viewInfo(id) {
    const [kind, ...rest] = id.split(":");
    const arg = rest.join(":");
    const fixed = { home: ["home", "Home"], live: ["eye", "Live watch"], shield: ["shieldCheck", "Ransomware shield"], history: ["clock", "History"], quarantine: ["box", "Quarantine"], settings: ["gear", "Settings"], find: ["search", "Find files"] };
    const f = own(fixed, id);
    if (f) return { icon: f[0], title: f[1], kind: "" };
    if (kind === "pid") {
      const p = state.processes.find((x) => x.pid === +arg);
      const kern = !!p && isKernel(p);
      return { icon: kern ? "kernel" : "cpu", title: p ? p.name : "Process " + arg, kind: kern ? "Kernel process" : "Process" };
    }
    if (kind === "file") return { icon: /\.(exe|dll|sys)$/i.test(arg) ? "fileBin" : "file", title: arg.split("\\").pop(), kind: "File" };
    if (kind === "dir") {
      const n = fsNode(arg);
      const drive = /^[A-Z]:$/i.test(arg);
      return { icon: arg === "PC" ? "monitor" : drive ? "drive" : "folder", title: n ? n.name : arg.split("\\").pop(), kind: arg === "PC" ? "Files" : drive ? "Drive" : "Folder" };
    }
    if (kind === "scan") { const e = state.history.find((x) => x.id === arg); return { icon: "scan", title: e ? e.title : "Scan", kind: "Scan result" }; }
    if (kind === "drv") return { icon: "kernel", title: arg, kind: "Driver" };
    if (kind === "auto") return { icon: "power", title: arg, kind: "Startup entry" };
    if (kind === "svc") { const s = state.kernel.services.find((x) => x.name === arg); return { icon: "gear", title: s ? s.display || s.name : arg, kind: "Service" }; }
    if (kind === "user") return { icon: "user", title: arg, kind: isServiceAccount(arg) ? "Service account" : "Account" };
    if (kind === "group") return { icon: "user", title: arg, kind: "Group" };
    if (kind === "list") {
      if (arg.startsWith("cat:")) return { icon: "cpu", title: own(CAT_LABEL, arg.slice(4)) || "Programs", kind: "Programs" };
      const m = own(LIST_META, arg);
      if (m) return { icon: m[1], title: m[0], kind: "" };
    }
    return { icon: "info", title: "BTA", kind: "" };
  }

  function renderViewTab() {
    const v = viewInfo(state.page.id);
    const tab = $("#viewTab");
    tab.innerHTML = `${icon(v.icon)}<span class="vt-title">${esc(v.title)}</span>${v.kind ? `<span class="vt-kind">${esc(v.kind)}</span>` : ""}`;
    tab.title = v.title;
    $("#winTitle").textContent = document.title = `${v.title} - BTA`;
  }

  const pageHead = (title, sub, actions = "", aside = "") => `<header class="ph"><div class="ph-main"><h1 class="ph-title">${title}</h1>${sub ? `<p class="ph-sub">${sub}</p>` : ""}</div>${aside}${actions ? `<div class="ph-actions">${actions}</div>` : ""}</header>`;

  const box = (title, body, o = {}) => `<section class="sec${o.cls ? " " + o.cls : ""}"><h2 class="sec-h"><span>${title}</span>${o.count !== undefined ? `<span class="count">${esc(o.count)}</span>` : ""}${o.actions ? `<span class="sec-actions">${o.actions}</span>` : ""}</h2>${body}</section>`;

  function grid(cols, rows, emptyText) {
    if (!rows.length) return `<p class="empty">${esc(emptyText || "Nothing here.")}</p>`;
    const c = (i) => (cols[i][1] ? ` class="${cols[i][1]}"` : "");
    const capped = rows.length > GRID_CAP ? rows.slice(0, GRID_CAP) : rows;
    return `<div class="tbl-wrap"><table class="tbl"><thead><tr>${cols.map((col, i) => `<th${c(i)}>${col[0]}</th>`).join("")}</tr></thead><tbody>${capped.map((r) =>
      `<tr${r.open ? ` data-open="${esc(r.open)}" tabindex="0"` : ""}${r.cls ? ` class="${r.cls}"` : ""}${r.title ? ` title="${esc(r.title)}"` : ""}>${r.cells.map((v, i) => `<td${c(i)}>${v}</td>`).join("")}</tr>`).join("")}</tbody></table></div>` +
      (rows.length > GRID_CAP ? `<p class="empty">Showing the first ${GRID_CAP} of ${rows.length}.</p>` : "");
  }

  const btn = (label, ic, attrs, cls = "") => `<button type="button" class="btn${cls}" ${attrs}>${ic ? icon(ic) : ""}${label}</button>`;
  const openBtn = (label, ic, id) => btn(label, ic, `data-action="open" data-arg="${esc(id)}"`);
  const copyBtn = (label, value) => btn(label, "copy", `data-action="copy" data-arg="${esc(value)}"`);
  const moreBtn = (key) => `<button type="button" class="btn" data-action="more" data-arg="${esc(key)}" aria-haspopup="menu" aria-expanded="false">More${icon("chevronDown", "caret")}</button>`;
  const protectionNote = () => (state.live && state.live.enabled
    ? '<div class="note">Live watch scans new programs and files the moment they appear and alerts you. It can\'t block anything yet: that needs BTA\'s service and driver. Everything in this window is read live from this PC.</div>'
    : '<div class="note warn">Live watch is off, so BTA only checks files when you scan them. Turn it on in Settings.</div>');
  const scanCard = () => box(esc(own(SCAN_LABEL, state.scan.kind) || "Scan"), `
      <div class="sc-top"><span id="scCount">${esc(scanCount(state.scan.progress))}</span><button type="button" class="btn btn-sm" data-action="cancelScan">${icon("stop", "c-coral")}Stop</button></div>
      <div class="bar indeterminate"><i></i></div>
      <div class="sc-file mono" id="scFile">${esc(state.scan.progress.current || "Starting…")}</div>`, { cls: "scan-card" });

  function pageHome() {
    const s = state.info;
    const k = state.kernel, ac = state.accounts;
    const running = k.services.filter((x) => x.status === "Running").length;
    const off = k.autostart.filter((x) => !x.enabled).length;
    const apps = state.processes.filter((p) => p.category === "apps").length;
    const glance = [
      ["Programs running", state.processes.filter((p) => !isKernel(p)).length, `${apps} with a window`, "list:programs"],
      ["Kernel drivers loaded", k.drivers.length, "", "list:drivers"],
      ["Services", `${running} of ${k.services.length}`, "running", "list:services"],
      ["Starts when you sign in", k.autostart.length, off ? `${off} turned off` : "", "list:autostart"],
      ["Accounts", ac.users.length, `${ac.users.filter((u) => u.enabled).length} enabled`, "list:accounts"],
      ["Groups", ac.groups.length, "", "list:groups"],
    ];
    const drives = state.fsCache.get("PC") || [];
    const left = box("At a glance", grid([["Item", "nw"], ["Count", "nw r"], ["", "clip"]], glance.map(([item, n, more, open]) => ({
      open, cells: [esc(item), esc(n), `<span class="muted">${esc(more)}</span>`],
    })))) + box("Drives", grid([["Drive", "nw"], ["Type", "nw"], ["Space", "clip"]], drives.map((d) => ({
      open: "dir:" + d.path, cells: [`${icon("drive")}${esc(d.name)}`, esc(d.type || ""), `<span class="muted">${esc(d.note || "")}</span>`],
    })), "Reading drives…"), { count: drives.length });
    const last = state.history.find((e) => e.kind === "scan");
    const busy = state.scan ? " disabled" : "";
    const protection = box("Protection", kvList([
      ["Live watch", !state.live ? unknown : state.live.enabled ? `<span class="tone-ok">On</span> <span class="faint">· ${num(state.live.checked)} checked, ${num(state.live.found)} found since BTA started</span>` : '<span class="tone-warn">Off</span>'],
      ["Ransomware shield", shieldText()],
      ["Real-time blocking", '<span class="faint">Not built yet. Stopping a program before its first write needs BTA\'s driver.</span>'],
      ["Last scan", last ? `<a href="#" data-open="scan:${esc(last.id)}">${esc(last.title)}</a> <span class="faint">· ${esc(dateText(last.time))}</span>` : '<span class="faint">Never</span>'],
      ["Threat data", threatText()],
      ["Quarantine", esc(plural(state.quarantine.length, "file", "files"))],
      ["Developer mode", state.settings.developerMode ? 'On <span class="faint">· changes are simulated</span>' : "Off"],
    ]));
    const right = s ? box("This PC", kvList([
      ["Computer", esc(s.computer)],
      ["Windows", esc(s.os)],
      ["Build", esc(s.build), "mono"],
      ["Up for", esc(uptimeText(s.uptime))],
      ["Processor", `${esc(s.cpu)} · ${esc(s.cores)} threads`],
      ["Memory", `${esc(bytesText(s.memUsed))} used of ${esc(bytesText(s.memTotal))}`],
      ["Signed in as", acctLink(s.user)],
      ["BTA runs as admin", s.elevated ? "Yes" : 'No <span class="faint">· some system details stay hidden</span>'],
      ["BTA version", esc(s.version), "mono"],
    ])) : "";
    const title = `${icon("monitor")}<span>${esc(s ? s.computer : "This PC")}</span>`;
    const actions = btn("Quick scan", "play", `data-action="scan" data-arg="quick"${busy}`, " btn-primary") + btn("Full scan", "scan", `data-action="scan" data-arg="full"${busy}`) + btn("Scan a file or folder…", "folder", `data-action="customScan"${busy}`);
    return `<div class="pg">${pageHead(title, s ? `${esc(s.os)} · up ${esc(uptimeText(s.uptime))}` : "", actions)}${protectionNote()}${state.scan ? scanCard() : ""}
      <div class="cols home"><div class="col">${left}</div><div class="col">${protection}${right}</div></div></div>`;
  }

  function shieldText() {
    const s = state.shield;
    if (!state.live || !state.live.service) return '<a href="#" data-open="shield">Needs the BTA service</a>';
    if (!s) return unknown;
    if (!s.enabled) return '<a href="#" data-open="shield" class="tone-warn">Off</a>';
    const where = s.real ? `${plural(s.decoys, "bait file", "bait files")} in ${plural(s.folders, "folder", "folders")}` : "test folder only, developer mode";
    return `<a href="#" data-open="shield" class="tone-ok">On</a> <span class="faint">· ${esc(where)}${s.hits ? ` · ${esc(plural(s.hits, "attack", "attacks"))} stopped` : ""}</span>`;
  }

  function pageShield() {
    const s = state.shield;
    const service = state.live && state.live.service;
    const dev = state.settings.developerMode;
    const enabled = state.settings.shield !== false;
    const sw = `<label class="switch"><input type="checkbox" data-setting="shield"${enabled ? " checked" : ""} aria-label="Ransomware shield"><span class="track"></span></label>`;
    const text = (name, desc) => `<div class="set-text"><div class="set-name">${name}</div><div class="set-desc">${desc}</div></div>`;
    const status = !service
      ? `<div class="set-row">${text("The BTA service isn't running", "The shield runs inside BTA's service, which plants the bait files and watches them.")}${btn("Start the BTA service", "shieldCheck", 'data-action="startService"', " btn-primary")}</div>`
      : !s
        ? '<p class="empty">Waiting for the service to report…</p>'
        : kvList([
          ["Bait files", s.real ? `${num(s.decoys)} in ${esc(plural(s.folders, "folder", "folders"))}${s.waiting ? ` <span class="faint">· ${num(s.waiting)} more planted over the next hours</span>` : ""}` : '<span class="faint">None in your folders while developer mode is on</span>'],
          ["Test folder", `${num(s.test)} bait files <span class="faint">· in BTA's own folder, for the test below</span>`],
          ["Attacks stopped", s.hits ? `${num(s.hits)} <span class="faint">· last ${esc(dateText(Math.floor(s.lastHit / 1000)))}</span>` : '<span class="faint">None since the service started</span>'],
          ["When it catches one", dev ? 'Says what it would do <span class="faint">· developer mode is on, so nothing is paused</span>' : "Pauses the program and everything it started"],
        ]);
    const t = state.shieldTest;
    const result = state.shieldBusy
      ? '<div class="note">bta-sim is scrambling fake files in BTA\'s test folder. This takes a few seconds.</div>'
      : t ? `<div class="note ${t.detected ? "" : "danger"}">${esc(t.message)}</div>` : "";
    const test = box("Test the shield",
      `<div class="set-row">${text("Run a pretend attack", `bta-sim, BTA's ransomware stand-in, scrambles ${t ? t.files : 40} fake files in BTA's own test folder, where the shield keeps test bait, and BTA times how long it takes to catch it. Only fake files are touched, and they are deleted afterwards.`)}${btn(state.shieldBusy ? "Running…" : "Run the test", "play", `data-action="shieldTest"${state.shieldBusy || !service || !enabled ? " disabled" : ""}`, " btn-primary")}</div>${result}`);
    const how = box("How it works", `<ul class="plain">
        <li>BTA plants a few ordinary-looking files, such as documents, spreadsheets, PDFs and screenshots, where ransomware looks first: your user folder, Documents, Pictures, Music, Videos and the top of each drive. In the folders you browse they are hidden.</li>
        <li>Every PC gets different names and contents, made from a secret key, so ransomware can't learn to skip them. Some sort first in their folder and some last, because ransomware goes through folders in name order.</li>
        <li>Scrambling, encrypting or marking a bait file with a new extension counts as an attack. BTA pauses the program and everything it started. Pausing can be undone, unlike ending it.</li>
        <li>Deleting or moving bait yourself, or with OneDrive, a backup tool, an archiver or a file manager, isn't an attack. BTA replaces it later, and leaves a folder alone once you've removed bait from it twice.</li>
        <li>Folders synced with OneDrive or other cloud storage, code projects, AppData and program folders never get bait.</li>
        <li>Not even this window knows where the bait is. Only the service does, and it keeps the list in a folder only administrators can open.</li>
        <li>Switching the shield off asks for administrator approval. Programs that rewrite BTA's settings file to switch it off are ignored and reported.</li>
        <li>Ransomware may scramble some files before it reaches bait. Stopping it at its first write needs BTA's driver, which comes later.</li>
      </ul>`);
    const devNote = dev ? '<div class="note">Developer mode is on, so the shield only plants bait in BTA\'s own test folder and only says what it would do. Turn developer mode off in Settings to protect your folders.</div>' : "";
    return `<div class="pg">${pageHead(`${icon("shieldCheck")}<span>Ransomware shield</span>`, "Bait files that look like your documents. Nothing but ransomware has a reason to scramble them, so BTA stops the program that does.", "", sw)}${devNote}
      <div class="cols"><div class="col">${box("Status", status)}${test}</div><div class="col">${how}</div></div></div>`;
  }

  async function runShieldTest() {
    if (state.shieldBusy) return;
    state.shieldBusy = true;
    state.shieldTest = null;
    if (state.page.id === "shield") renderPage();
    else go({ id: "shield" });
    try {
      state.shieldTest = await api.shieldTest();
      toast({ title: state.shieldTest.detected ? "Shield test passed" : "Shield test: not caught", msg: state.shieldTest.message, tone: state.shieldTest.detected ? "ok" : "danger", timeout: 8000 });
    } catch (e) {
      toast({ title: "The shield test didn't run", msg: String(e), tone: "warn" });
    }
    state.shieldBusy = false;
    await refreshStores();
  }

  function trustBits(p, sig) {
    const bits = [];
    const phrase = own(TRUST_PHRASE, p.trust);
    if (phrase) bits.push(phrase);
    if (sig) bits.push(sig.detail);
    else if (p.company) bits.push(p.company);
    bits.push(p.you ? "Runs as you" : "Runs as " + p.user);
    return bits;
  }

  const chainHtml = (p) => `<ol class="chain">${p.provenance.map((x) => `<li>${esc(x)}</li>`).join("")}<li class="self">${esc(p.name)}</li></ol>`;

  async function pageProcess(pid) {
    const p = state.processes.find((x) => x.pid === pid);
    if (!p) return gone("This program has exited.");
    const [d, sig] = await Promise.all([api.processDetail(pid).catch(() => null), hasFile(p) ? api.signature(p.path).catch(() => null) : null]);
    if (d) procDetail.set(pid, d);
    const parent = p.ppid !== p.pid ? state.processes.find((x) => x.pid === p.ppid && x.pid !== 0) : null;
    const kids = p.pid === 0 ? [] : state.processes.filter((x) => x.ppid === p.pid && x.pid !== p.pid);
    const file = hasFile(p);
    const actions = file ? openBtn("Inspect file", "eye", "file:" + p.path) + openBtn("Open file location", "folderOpen", "dir:" + parentOf(p.path)) + moreBtn("proc:" + p.pid) : "";
    const general = box("General", kvList([
      ["Description", orNone(p.desc)],
      ["Company", verified(p.company)],
      ["Version", orNone(p.version)],
      ["Signature", hasFile(p) ? sigHtml(sig) : '<span class="faint">No file to check</span>'],
      ["Running as", p.you ? acctLink(p.user, `You (${p.user})`) : acctLink(p.user)],
      ["Started", esc(p.started)],
      ["CPU and memory", `${esc(p.cpu.toFixed(1))}% · ${esc(memText(p.mem))}`],
      ["Location", file ? dirLink(p.path) : `<span class="faint">${isKernel(p) ? "No file on disk. It lives in kernel memory." : "Windows didn't let BTA read this. Run BTA as administrator to see it."}</span>`],
      ["Started by", parent ? pidLink(parent) : none],
      ["Programs it started", kids.length ? kids.map(pidLink).join(", ") : none],
    ]));
    return `<div class="pg">
      ${pageHead(esc(p.name), trustBits(p, sig).map(esc).join(" · "), actions)}
      <div class="cols"><div class="col">${general}</div><div class="col">${box("Where it came from", chainHtml(p))}</div></div>
      ${d ? techHtml(p, d) : ""}
    </div>`;
  }

  const TECH_TABS = [["process", "Process"], ["modules", "Modules"], ["privileges", "Privileges"]];
  const deniedMsg = (what) => `<p class="empty">Windows didn't let BTA read this process's ${what}. Run BTA as administrator to see more.</p>`;
  const opt = (v) => (v === null || v === undefined || v === "" ? unknown : esc(v));
  const yesNo = (v) => (v === null || v === undefined ? unknown : v ? "Yes" : "No");

  function techHtml(p, d) {
    const open = state.techOpen;
    return `<section class="sec tech"><h2 class="sec-h"><button type="button" class="disclosure" data-action="toggleTech" aria-expanded="${open}">${icon("chevronRight", "chev")}Technical details</button></h2>
      ${open ? `<div class="subtabs" role="tablist" aria-label="Technical details">${TECH_TABS.map(([id, label]) => `<button type="button" class="subtab" role="tab" aria-selected="${state.techTab === id}" data-subtab="${id}">${label}</button>`).join("")}</div>
      <div class="subpane" role="tabpanel">${techPane(p, d, state.techTab)}</div>` : ""}</section>`;
  }

  function techPane(p, d, t) {
    if (t === "modules") {
      if (!d.modules) return isKernel(p) ? '<p class="empty">It runs inside the kernel, so it has no user-mode modules.</p>' : deniedMsg("modules");
      return grid([["Module", "nw"], ["Base address", "nw mono"], ["Size", "nw r"], ["Path", "clip mono"]], d.modules.map((m) => ({
        open: m.path.includes("\\") ? "file:" + m.path : "", title: m.path, cells: [esc(m.name), esc(m.base), esc(m.size), esc(m.path)],
      })), "No modules.");
    }
    if (t === "privileges") {
      if (!d.privileges) return deniedMsg("privileges");
      return kvList([["Integrity", opt(d.integrity)], ["Elevated", yesNo(d.elevated)]]) +
        '<h3 class="sp-h">Token privileges</h3>' +
        grid([["Privilege", "nw mono"], ["What it allows", "clip"], ["State", "nw"]], d.privileges.map((x) => ({
          cells: [esc(x.name), `<span class="muted">${esc(x.desc)}</span>`, `<span class="${x.state === "off" ? "faint" : POWERFUL.has(x.name) ? "tone-warn" : ""}">${esc(own(PRIV_STATE, x.state) || x.state)}</span>`],
        })), "No privileges.");
    }
    return kvList([
      ["Description", orNone(p.desc)],
      ["Company", orNone(p.company)],
      ["Version", orNone(p.version), "mono"],
      ["Process ID", esc(p.pid), "mono"],
      ["Parent ID", esc(p.ppid), "mono"],
      ["Command line", p.cmd ? esc(p.cmd) : unknown, "mono"],
      ["Working folder", opt(d.cwd), "mono"],
      ["Integrity", opt(d.integrity)],
      ["Elevated", yesNo(d.elevated)],
      ["Session", opt(d.session)],
      ["Architecture", opt(d.arch)],
      ["Threads", opt(d.threads)],
      ["Handles", opt(d.handles)],
      ["Working set", esc(memText(p.mem))],
    ]);
  }

  function renderTech(focusSel) {
    const sec = $("#page .tech");
    const pid = state.page.id.startsWith("pid:") ? +state.page.id.slice(4) : NaN;
    const p = state.processes.find((x) => x.pid === pid), d = procDetail.get(pid);
    if (!sec || !p || !d) return renderPage();
    sec.outerHTML = techHtml(p, d);
    const f = focusSel && $("#page .tech " + focusSel);
    if (f) f.focus();
  }

  const INSPECT_TABS = [["why", "Why"], ["summary", "Summary"], ["headers", "Sections"], ["imports", "Imports"], ["strings", "Strings"], ["entropy", "Entropy"], ["hex", "Hex"], ["disasm", "Disassembly"]];
  const emptyMsg = (m) => `<p class="empty">${esc(m)}</p>`;

  async function pageInspect(path, sub) {
    let f, r, sig;
    try { [f, r, sig] = await Promise.all([api.inspectFile(path), api.scanFile(path).catch(() => null), api.signature(path).catch(() => null)]); }
    catch (e) { return `<div class="pg">${pageHead(esc(path.split("\\").pop()), `<span class="mono">${esc(path)}</span>`, openBtn("Open file location", "folderOpen", "dir:" + parentOf(path)))}<p class="empty">${esc(e)}</p></div>`; }
    fileInfo.set(path, f);
    const v = r ? r.verdict : null;
    sub = sub || (v && v.status === "detected" ? "why" : "summary");
    const pe = f.sections.length > 0;
    let content;
    if (sub === "why") {
      const ms = v ? v.matches : [];
      content = ms.length ? `<div class="rules">${ms.map((m) => `<div class="rule"><div class="w${m.severity === "info" ? " low" : m.severity === "test" ? " mid" : ""}">${esc(m.severity)}</div><div><div class="rt">${esc(m.title)}${m.inside ? ` <span class="faint">in ${esc(m.inside)}</span>` : ""}</div><div class="rw">${esc(m.description)}</div></div><div class="rl mono">${esc(m.rule)}</div></div>`).join("")}</div>`
        : emptyMsg(!v ? "BTA couldn't scan this file." : v.status === "clean" ? "No rule matched this file." : v.note || "Not scanned.");
    } else if (sub === "headers") {
      content = pe ? grid([["Section", "nw mono"], ["Virtual address", "nw mono"], ["Virtual size", "nw mono"], ["Raw size", "nw mono"], ["Entropy", "nw mono r"], ["Flags", "nw mono"]], f.sections.map((s) => ({
        cells: [esc(s.name), esc(s.vaddr), esc(s.vsize), esc(s.raw), `<span class="${s.entropy > 7.2 ? "tone-warn" : ""}">${esc(s.entropy.toFixed(2))}</span>`,
          `<span class="${s.flags.includes("W") && s.flags.includes("X") ? "tone-warn" : ""}">${esc(s.flags)}</span>`],
      }))) : emptyMsg("This isn't a Windows program file, so it has no sections.");
    } else if (sub === "imports") {
      content = f.imports.length ? grid([["Library", "nw mono"], ["Function", "clip mono"]], f.imports.flatMap((lib) => lib.fns.map((fn, i) => ({
        cells: [`<span class="faint">${i ? "" : esc(lib.dll)}</span>`, esc(fn)],
      })))) : emptyMsg(pe ? "It doesn't import any functions." : "This isn't a Windows program file, so it has no imports.");
    } else if (sub === "strings") {
      content = grid([["Offset", "nw mono"], ["String", "clip mono"]], f.strings.map((s) => ({ cells: [`<span class="faint">${esc(s.off)}</span>`, esc(s.s)] })), "No readable text found.");
    } else if (sub === "entropy") {
      content = f.bars.length ? `<div class="entropy"><div class="entropy-plot" role="img" aria-label="Entropy across the file">${f.bars.map((e) => `<i class="${e > 7.2 ? "high" : ""}" style="height:${(e / 8) * 100}%" title="${e.toFixed(2)}"></i>`).join("")}<span class="entropy-th" style="bottom:${(7.2 / 8) * 100}%"><em>7.2</em></span></div>
        <div class="entropy-legend"><span>Start of file</span><span>Above 7.2 bits per byte usually means packed or encrypted</span><span>End of file</span></div></div>` : emptyMsg("The file is empty.");
    } else if (sub === "hex") {
      content = f.head.length ? `<div class="code hex">${hexRows(f.head).join("")}</div>` : emptyMsg("The file is empty.");
    } else if (sub === "disasm") {
      content = f.disasm.length ? `<div class="code">${f.disasm.map(disasmLine).join("")}</div>` : emptyMsg(pe ? "BTA couldn't find code at the entry point." : "This isn't a Windows program file, so there's no code to show.");
    } else {
      content = kvList([
        ["Path", dirLink(f.path)],
        ["Type", esc(f.kind)],
        ["Size", esc(f.size)],
        ["SHA-256", f.sha256 ? esc(f.sha256) : unknown, "mono"],
        ["Description", orNone(f.desc)],
        ["Company", f.company ? verified(f.company) : none],
        ["Version", orNone(f.version), "mono"],
        ["Compiled", f.compiled ? esc(dateText(f.compiled)) : none],
        ["Signature", sigHtml(sig)],
        ["Entropy", `${esc(f.entropy.toFixed(2))} of 8`],
      ]) + (f.partial ? '<div class="note">Only the first 64 MB were analysed.</div>' : "");
    }
    const drv = findDriver(f.path);
    const proc = state.processes.find((p) => p.path && sameFile(p.path, f.path));
    const detected = !!v && v.status === "detected";
    const actions = (detected ? btn("Quarantine…", "box", `data-action="quarantine" data-arg="${esc(f.path)}"`, " btn-danger") : "") +
      (drv ? openBtn("Open driver", "kernel", "drv:" + drv.name) : "") + (proc ? openBtn("Open process", "cpu", "pid:" + proc.pid) : "") +
      openBtn("Open file location", "folderOpen", "dir:" + parentOf(f.path)) + moreBtn("file:" + f.path);
    const hits = v ? v.matches.filter((m) => m.severity !== "info") : [];
    const notes = v ? v.matches.length - hits.length : 0;
    const tone = !v ? "info" : detected ? (hits.some((m) => m.severity === "malicious") ? "danger" : "warn") : v.status === "clean" ? "ok" : "info";
    const label = !v ? "Not scanned" : detected ? hits.map((m) => (m.inside ? `${m.title} (in ${m.inside})` : m.title)).join(", ") : v.status === "clean" ? "No threats found" : v.status === "skipped" ? "Not scanned" : "Couldn't scan";
    const note = !v ? "" : v.status === "clean" ? (notes ? `${plural(notes, "note", "notes")}, see Why` : r.cached ? "From the scan cache" : "Checked just now") : v.note;
    const aside = `<div class="verdict"><b class="tone-${tone}">${esc(label)}</b><span>${esc(note)}</span></div>`;
    return `<div class="pg">${pageHead(esc(f.name), [f.kind, f.size, f.company].filter(Boolean).map(esc).join(" · "), actions, aside)}
      <section class="sec"><div class="subtabs" role="tablist" aria-label="File analysis">${INSPECT_TABS.map(([id, label]) => `<button type="button" class="subtab" role="tab" aria-selected="${sub === id}" data-subtab="${id}">${label}</button>`).join("")}</div>
      <div class="subpane" role="tabpanel">${content}</div></section></div>`;
  }

  function hexRows(bytes) {
    const lfanew = bytes.length >= 64 ? bytes[60] | (bytes[61] << 8) : -1;
    const peAt = lfanew >= 0 && bytes[lfanew] === 0x50 && bytes[lfanew + 1] === 0x45 ? lfanew : -1;
    const mz = bytes[0] === 0x4d && bytes[1] === 0x5a;
    const rows = [];
    for (let o = 0; o < bytes.length; o += 16) {
      const chunk = bytes.slice(o, o + 16);
      const hex = chunk.map((b, i) => {
        const at = o + i;
        const cls = (mz && at < 2) || (peAt >= 0 && at >= peAt && at < peAt + 4) ? "hb" : b === 0 ? "z" : "";
        return `<span class="${cls}">${b.toString(16).padStart(2, "0").toUpperCase()}</span>`;
      }).join(" ");
      const ascii = chunk.map((b) => (b >= 32 && b < 127 ? esc(String.fromCharCode(b)) : ".")).join("");
      rows.push(`<div class="ln"><span class="off">${o.toString(16).padStart(8, "0").toUpperCase()}</span><span class="bytes">${hex}</span><span class="ascii">${ascii}</span></div>`);
    }
    return rows;
  }

  function disasmLine(d) {
    const regs = /\b(r[a-d]x|r[sd]i|r[sb]p|r\d+[dwb]?|e[a-d]x|e[sd]i|e[sb]p|[a-d]l|rip|xmm\d+)\b/g;
    const op = esc(d.o)
      .replace(regs, '<span class="syn-reg">$1</span>')
      .replace(/\b([0-9A-F]+h|0x[0-9A-Fa-f]+)\b/g, '<span class="syn-num">$1</span>');
    const label = d.label ? `<div class="ln label-ln"><span class="syn-addr">${esc(d.a)}</span>${esc(d.label)}</div>` : "";
    return `${label}<div class="ln"><span class="syn-addr">${esc(d.a)}</span><span class="syn-bytes">${esc(d.b)}</span><span class="syn-mn">${esc(d.m)}</span><span class="syn-op">${op}</span></div>`;
  }

  function pageHistory() {
    const rows = state.history.map((e) => ({
      open: e.scan ? "scan:" + e.id : e.kind === "live" && e.detail ? "file:" + e.detail : "",
      cells: [esc(dateText(e.time)), `<span class="${e.tone === "danger" ? "tone-danger" : ""}">${esc(e.title)}</span><span class="sub">${esc(e.detail)}</span>`, e.simulated ? word("simulated", "info") : ""],
    }));
    return `<div class="pg">${pageHead("History", "Scans and actions, newest first. Entries marked simulated come from developer mode and changed nothing.")}
      ${box("Events", grid([["Time", "nw"], ["Event", "clip"], ["", "nw"]], rows, "Nothing recorded yet. Run a scan to start."), { count: state.history.length })}</div>`;
  }

  function pageScan(id) {
    const e = state.history.find((x) => x.id === id && x.scan);
    if (!e) return gone("This scan isn't in the history anymore.");
    const s = e.scan.summary;
    const n = (x) => esc(x.toLocaleString("en-US"));
    const rows = s.detections.map((d) => ({
      open: "file:" + d.path,
      title: d.description,
      cells: [`<span class="tone-${own(SEVERITY_TONE, d.severity) || "warn"}">${esc(d.title)}</span>${d.inside ? ` <span class="faint">in ${esc(d.inside)}</span>` : ""}`, esc(d.path), btn("Quarantine…", "box", `data-action="quarantine" data-arg="${esc(d.path)}"`, " btn-sm")],
    }));
    const roots = e.scan.roots;
    return `<div class="pg">${pageHead(esc(e.title), `${esc(dateText(e.time))} · ${esc(e.detail)}`)}
      ${rows.length ? box("Found", grid([["Detection", "nw"], ["File", "clip mono"], ["", "nw r"]], rows), { count: rows.length }) : ""}
      ${box("Details", kvList([
        ["Scan", esc(own(SCAN_LABEL, e.scan.kind) || e.scan.kind)],
        ["Files checked", n(s.scanned)],
        ["Answered from the cache", n(s.cached)],
        ["Skipped", `${n(s.skipped)} <span class="faint">· over 64 MB, large files that can't run code, or cloud-only files</span>`],
        ["Couldn't open", `${n(s.errors)} <span class="faint">· in use or protected by Windows</span>`],
        ["Time taken", esc(durText(s.seconds))],
        ["Stopped early", s.cancelled ? "Yes" : "No"],
        ["Where", esc(roots.slice(0, 12).join(", ")) + (roots.length > 12 ? ` <span class="faint">and ${roots.length - 12} more</span>` : ""), "mono"],
      ]))}
    </div>`;
  }

  function pageQuarantine() {
    const rows = state.quarantine.map((q) => ({
      title: q.path,
      cells: [esc(q.name), `<span class="tone-warn">${esc(q.title)}</span>`, `<span class="mono">${esc(q.path)}</span>`, esc(dateText(q.time)),
        btn("Restore", "restore", `data-action="restoreQ" data-arg="${esc(q.id)}"`, " btn-sm") + btn("Delete", "trash", `data-action="deleteQ" data-arg="${esc(q.id)}"`, " btn-sm")],
    }));
    return `<div class="pg">${pageHead("Quarantine", "Files BTA moved out of the way, stored encoded so they can't run.")}
      ${state.settings.developerMode ? '<div class="note">Developer mode is on, so quarantine is only simulated and nothing lands here. Simulated actions are listed in History.</div>' : ""}
      ${box("Quarantined files", grid([["Name", "nw"], ["Detection", "nw"], ["Original location", "clip"], ["When", "nw"], ["", "nw r"]], rows, "Quarantine is empty."), { count: rows.length })}</div>`;
  }

  function pageSettings() {
    const s = state.info;
    const text = (name, desc) => `<div class="set-text"><div class="set-name">${name}</div><div class="set-desc">${desc}</div></div>`;
    const theme = document.documentElement.dataset.theme === "light" ? "Light" : "Dark";
    return `<div class="pg narrow">${pageHead("Settings", "Only settings BTA can apply today.")}
      ${box("Appearance",
        `<div class="set-row">${text("Theme", "Dark is the default.")}<select class="input" data-setting="theme" aria-label="Theme">${["Dark", "Light"].map((o) => `<option${o === theme ? " selected" : ""}>${o}</option>`).join("")}</select></div>`)}
      ${box("Files",
        `<div class="set-row">${text("Show hidden files", "Show files and folders Windows marks as hidden or system, dimmed.")}<label class="switch"><input type="checkbox" data-setting="hidden"${state.showHidden ? " checked" : ""} aria-label="Show hidden files"><span class="track"></span></label></div>`)}
      ${box("Background",
        `<div class="set-row">${text("Keep running in the tray", "Closing the window keeps BTA running next to the clock, so Live watch keeps working. Quit from the tray icon or File › Quit.")}<label class="switch"><input type="checkbox" data-setting="keepRunning"${state.settings.keepRunning ? " checked" : ""} aria-label="Keep running in the tray"><span class="track"></span></label></div>
        <div class="set-row">${text("Windows notifications", "Live watch alerts appear as Windows notifications, even while BTA is in the tray.")}<label class="switch"><input type="checkbox" data-setting="notifications"${state.settings.notifications ? " checked" : ""} aria-label="Windows notifications"><span class="track"></span></label></div>
        <div class="set-row">${text("Test", "Shows a sample notification.")}${btn("Show a test notification", "info", 'data-action="testNotification"')}</div>`)}
      ${box("Ransomware shield",
        `<div class="set-row">${text("Ransomware shield", "The service plants bait files that look like your documents and pauses any program that scrambles one. With developer mode on, bait goes only into BTA's test folder. Turning it off asks for administrator approval, so no program can do it quietly.")}<label class="switch"><input type="checkbox" data-setting="shield"${state.settings.shield !== false ? " checked" : ""} aria-label="Ransomware shield"><span class="track"></span></label></div>
        <div class="set-row">${text("Status and test", "See how many bait files are watched, and run a pretend attack.")}${openBtn("Open the shield", "shieldCheck", "shield")}</div>`)}
      ${box("BTA service",
        `<div class="set-row">${text(state.live && state.live.service ? "Running and connected" : "Not running", "The service watches the whole PC with Windows event tracing: which program created, renamed or deleted each file and folder, every program however short-lived, registry persistence, and behaviour rules. It needs administrator rights, so Windows asks first. For now it runs in a small console window you can close; installing it as a permanent Windows service comes later.")}${state.live && state.live.service ? "" : btn("Start the BTA service", "shieldCheck", 'data-action="startService"', " btn-primary")}</div>`)}
      ${box("Live watch",
        `<div class="set-row">${text("Live watch", "Scans new programs, new startup entries, and new or changed files in these folders as soon as they appear. It only reads files and alerts you; it never changes anything.")}<label class="switch"><input type="checkbox" data-setting="live"${state.live && state.live.enabled ? " checked" : ""} aria-label="Live watch"><span class="track"></span></label></div>` +
        (state.live ? kvList(state.live.watching.map((p) => ["Watching", esc(p), "mono"])) : ""))}
      ${box("Threat data",
        `<div class="set-row">${text("Rules and hashes", threatText())}${btn(state.updating ? "Updating…" : "Update now", "refresh", `data-action="updateData"${state.updating ? " disabled" : ""}`)}</div>` +
        (state.threat ? kvList([
          ["Built in", `${num(state.threat.builtinRules)} rules <span class="faint">· test files and notes</span>`],
          ["Downloaded", `${num(state.threat.externalRules)} rules${state.threat.failedRules ? ` <span class="faint">· ${num(state.threat.failedRules)} couldn't be compiled</span>` : ""}`],
          ["Switched off", state.threat.disabled ? `${num(state.threat.disabled)} rules fired on clean files in the false-positive check` : '<span class="faint">None yet. bta-cli fpcheck tests the rules against clean files.</span>'],
          ["Known-malware hashes", state.threat.hashes ? num(state.threat.hashes) : '<span class="faint">None yet. Needs a free abuse.ch key (below).</span>'],
          ...state.threat.sources.map((src) => [esc(src.name), `${num(src.count)} ${src.kind === "hashes" ? "hashes" : "rules"} · updated ${esc(dateText(src.updated))}<br><span class="faint">${esc(src.license)}</span>`]),
          ["Data folder", esc(state.threat.dataDir), "mono"],
        ]) : "") +
        `<div class="set-row">${text("abuse.ch Auth-Key", `Free key from <span class="mono">auth.abuse.ch</span>. It lets BTA download MalwareBazaar's list of known-malware hashes. ${state.settings.hasAbuseKey ? "A key is saved." : "No key saved yet."}`)}<input class="input" type="password" id="abuseKey" autocomplete="off" aria-label="abuse.ch Auth-Key" placeholder="${state.settings.hasAbuseKey ? "Saved. Paste a new one to replace it" : "Paste your key"}">${btn("Save", "check", 'data-action="saveKey"')}</div>`)}
      ${box("Developer",
        `<div class="set-row">${text("Developer mode", "BTA only pretends to act: quarantine, restore, delete and pausing programs are simulated and written to History, the ransomware shield plants bait only in BTA's test folder, and nothing on this PC changes. Scans still run for real, because they only read files. Turning it on asks for administrator approval, because it stops BTA from acting on threats.")}<label class="switch"><input type="checkbox" data-setting="developer"${state.settings.developerMode ? " checked" : ""} aria-label="Developer mode"><span class="track"></span></label></div>` +
        (state.settings.developerMode ? `<div class="set-row">${text("Test file", "Writes a harmless file that BTA detects into BTA's own folder, then opens it.")}${btn("Create test file", "file", 'data-action="testFile"')}</div>
        <div class="set-row">${text("Scan cache", "Forgets earlier verdicts, so the next scan reads every file again.")}${btn("Clear cache", "trash", 'data-action="clearCache"')}</div>` : ""))}
      ${s ? box("About", kvList([["BTA", esc(s.version), "mono"], ["Engine", state.engine ? `${esc(state.engine.engine)} · rules ${esc(state.engine.rules)}` : unknown, "mono"], ["Running as administrator", s.elevated ? "Yes" : "No. Some system processes and folders stay hidden."], ["Real-time protection", "Not running. The protection service isn't built yet."]])) : ""}
    </div>`;
  }

  function procGrid(list, mode) {
    const kernel = mode === "kernel";
    const cols = kernel
      ? [["Name", "nw"], ["PID", "nw r"], ["Description", "clip"], ["CPU %", "nw r"], ["Memory", "nw r"]]
      : [["Name", "nw"], ["PID", "nw r"], ["Company", "clip"], ...(mode === "account" ? [] : [["Runs as", "nw"]]), ["CPU %", "nw r"], ["Memory", "nw r"]];
    return grid(cols, [...list].sort(byName).map((p) => {
      const cells = kernel
        ? [esc(p.name), esc(p.pid), esc(p.desc || ""), esc(p.cpu.toFixed(1)), esc(memText(p.mem))]
        : [esc(p.name), esc(p.pid), `<span class="muted">${esc(p.company || "")}</span>`, ...(mode === "account" ? [] : [esc(p.you ? "You" : p.user)]), esc(p.cpu.toFixed(1)), esc(memText(p.mem))];
      return { open: "pid:" + p.pid, title: p.path, cells };
    }), "Nothing running.");
  }

  const driverGrid = (list) => grid([["Name", "nw"], ["Description", "clip"], ["Company", "nw"], ["Start", "nw"], ["Size", "nw r"]], [...list].sort(byName).map((d) => ({
    open: "drv:" + d.name, title: d.path, cells: [esc(d.name), `<span class="muted">${esc(d.desc || d.display)}</span>`, esc(d.company), esc(d.start), esc(d.size)],
  })), "No drivers.");

  const autostartGrid = (list) => grid([["Name", "nw"], ["Location", "nw"], ["Command", "clip mono"], ["Status", "nw"]], [...list].sort(byName).map((a) => ({
    open: "auto:" + a.name, title: a.cmd, cls: a.enabled ? "" : "dim", cells: [esc(a.name), esc(a.location), esc(a.cmd), a.enabled ? "On" : word("off")],
  })), "Nothing starts by itself.");

  const serviceGrid = (list) => grid([["Name", "clip"], ["Service", "nw mono"], ["Runs as", "nw"], ["Start", "nw"], ["Status", "nw"]], [...list].sort((a, b) => a.display.localeCompare(b.display)).map((s) => ({
    open: "svc:" + s.name, cls: s.status === "Running" ? "" : "dim", cells: [esc(s.display || s.name), esc(s.name), esc(s.account), esc(s.start), esc(s.status)],
  })), "No services.");

  const accountGrid = (list) => grid([["Name", "nw"], ["Type", "nw"], ["Status", "nw"], ["Last sign-in", "nw"], ["Groups", "clip"]], list.map((u) => ({
    open: "user:" + u.name, cls: u.enabled ? "" : "dim",
    cells: [esc(u.name) + (u.you ? ' <span class="faint">(you)</span>' : ""), esc(u.type), u.enabled ? "Enabled" : "Disabled", u.lastLogon ? esc(dateText(u.lastLogon)) : '<span class="faint">Never</span>', esc(u.groups.join(", "))],
  })), "No accounts.");

  const groupGrid = (list) => grid([["Name", "nw"], ["Members", "nw r"], ["Description", "clip"]], list.map((g) => ({
    open: "group:" + g.name, cells: [esc(g.name), esc(g.members.length), `<span class="muted">${esc(g.desc)}</span>`],
  })), "No groups.");

  const svcAcctGrid = (list) => grid([["Name", "nw"], ["SID", "nw mono"], ["What it is", "clip"]], list.map((s) => ({
    open: "user:" + s.name, cells: [esc(s.name), esc(s.sid), `<span class="muted">${esc(s.desc)}</span>`],
  })), "No service accounts.");

  function pageList(key) {
    const k = state.kernel, ac = state.accounts;
    const match = matcherFor(finder.query);
    const only = (list, type) => (match ? list.filter((x) => match(x, type)) : list);
    const counted = (shown, all) => (match ? `${shown.length} of ${all.length}` : all.length);
    const noMatch = `<p class="empty">Nothing here matches “${esc(state.filter.trim())}”.</p>`;
    const boxOf = (title, all, type, render) => {
      const list = only(all, type);
      return box(title, match && !list.length ? noMatch : render(list), { count: counted(list, all) });
    };
    const kprocsAll = state.processes.filter(isKernel);
    const kprocs = only(kprocsAll, "process");
    const catBox = (c) => {
      const all = state.processes.filter((p) => p.category === c);
      const list = only(all, "process");
      return list.length ? box(esc(CAT_LABEL[c]), procGrid(list), { count: counted(list, all) }) : "";
    };
    const boxes = {
      kprocs: () => box("Kernel processes", match && !kprocs.length ? noMatch : procGrid(kprocs, "kernel"), { count: counted(kprocs, kprocsAll) }),
      drivers: () => boxOf("Drivers", k.drivers, "driver", driverGrid),
      autostart: () => boxOf("Starts when you sign in", k.autostart, "startup", autostartGrid),
      services: () => boxOf("Services", k.services, "service", serviceGrid),
      accounts: () => boxOf("Accounts", ac.users, "account", accountGrid),
      groups: () => boxOf("Groups", ac.groups, "group", groupGrid),
      svcaccts: () => boxOf("Service accounts", ac.service, "svcaccount", svcAcctGrid),
      programs: () => CATEGORIES.map(catBox).join("") || (match ? noMatch : ""),
      kernel: () => boxes.kprocs() + boxes.drivers(),
      startup: () => boxes.autostart() + boxes.services(),
      users: () => boxes.accounts() + boxes.groups() + boxes.svcaccts(),
    };
    if (key.startsWith("cat:")) {
      const c = key.slice(4);
      if (!CATEGORIES.includes(c)) return gone("Nothing to show here.");
      return `<div class="pg">${pageHead(esc(CAT_LABEL[c]), esc(CAT_SUB[c]))}${catBox(c) || (match ? noMatch : '<p class="empty">Nothing is running in this group.</p>')}</div>`;
    }
    const m = own(LIST_META, key);
    if (!m) return gone("Nothing to show here.");
    return `<div class="pg">${pageHead(m[0], m[3])}${boxes[key]()}</div>`;
  }

  async function pageDir(path) {
    const pc = path === "PC";
    if (!pc && !state.fsCache.has(parentOf(path))) await loadFs(parentOf(path));
    const list = state.fsCache.get(path) || (await loadFs(path));
    const node = fsNode(path);
    const name = node ? node.name : path.split("\\").pop();
    const visible = list.filter((n) => state.showHidden || !hidden(n));
    const hiddenN = list.length - visible.length;
    const m = matcherFor(finder.query);
    const shown = m ? visible.filter((n) => m(n, fsType(n))) : visible;
    const measured = (n) => (n.kind === "dir" && finder.sizes.has(n.path.toLowerCase()) ? bytesText(finder.sizes.get(n.path.toLowerCase())) : "");
    const actions = pc ? "" : btn(/^[A-Z]:$/i.test(path) ? "Scan this drive" : "Scan this folder", "scan", `data-action="scanPath" data-arg="${esc(path)}"${state.scan ? " disabled" : ""}`) + copyBtn("Copy path", path);
    const rows = shown.map((n) => {
      const [ic, c] = fsIcon(n, false);
      return {
        open: (n.kind === "file" ? "file:" : "dir:") + n.path,
        cls: hidden(n) ? "dim" : "",
        title: n.path,
        cells: [`${icon(ic, c)}${esc(n.name)}`, esc(typeOf(n)), esc(n.size || measured(n)), esc(n.attr || ""), `<span class="muted">${esc(n.note || "")}</span>`],
      };
    });
    const all = pc ? rows : [{ open: "dir:" + parentOf(path), title: "Parent folder", cells: [`${icon("folder", "c-amber")}..`, "Parent folder", "", "", ""] }, ...rows];
    const empty = m && visible.length ? `Nothing here matches “${state.filter.trim()}”.` : hiddenN ? "Only hidden items here. Turn on View › Hidden files to see them." : "This folder is empty.";
    const body = state.denied.has(path)
      ? '<p class="empty">Windows doesn\'t let BTA open this folder. Some need administrator rights; others only Windows itself can open.</p>'
      : grid([["Name", "nw"], ["Type", "nw"], ["Size", "nw r"], ["Attributes", "nw mono"], ["Notes", "clip"]], all, empty) + (all.length && !shown.length ? `<p class="empty">${esc(empty)}</p>` : "");
    return `<div class="pg">${pageHead(esc(name), pc ? "Drives on this PC." : `<span class="mono">${esc(path)}</span>`, actions)}
      ${box(pc ? "Drives" : "Contents", body, { count: `${m ? `${shown.length} of ${visible.length}` : shown.length} items${hiddenN ? ` · ${hiddenN} hidden` : ""}` })}
    </div>`;
  }

  async function pageDriver(name) {
    const d = state.kernel.drivers.find((x) => x.name === name);
    if (!d) return gone("This driver isn't loaded anymore.");
    const START = { Boot: "Boot: loads while Windows boots, before anything else", System: "System: loads early during startup", Auto: "Automatic: loads when Windows starts", Manual: "Manual: loads when a device or program needs it", Disabled: "Disabled" };
    const sig = await api.signature(d.path).catch(() => null);
    const actions = openBtn("Inspect file", "eye", "file:" + d.path) + openBtn("Open file location", "folderOpen", "dir:" + parentOf(d.path)) + copyBtn("Copy path", d.path);
    return `<div class="pg">${pageHead(esc(d.name), [d.desc || d.display, d.kind, d.company].filter(Boolean).map(esc).join(" · "), actions)}
      ${box("General", kvList([
        ["Description", orNone(d.desc)],
        ["Company", verified(d.company)],
        ["Version", orNone(d.version), "mono"],
        ["File", fileLink(d.path)],
        ["Size", orNone(d.size)],
        ["Kind", esc(d.kind)],
        ["Service name", esc(d.service), "mono"],
        ["Display name", orNone(d.display)],
        ["Start type", esc(own(START, d.start) || d.start)],
        ["Signature", sigHtml(sig)],
      ]))}
    </div>`;
  }

  function pageAutostart(name) {
    const a = state.kernel.autostart.find((x) => x.name === name);
    if (!a) return gone("This startup entry is gone.");
    const exe = exePath(a.cmd);
    const actions = (exe ? openBtn("Inspect file", "eye", "file:" + exe) + openBtn("Open file location", "folderOpen", "dir:" + parentOf(exe)) : "") + copyBtn("Copy command", a.cmd);
    return `<div class="pg">${pageHead(esc(a.name) + (a.enabled ? "" : word("off")), esc(a.location), actions)}
      ${a.enabled ? "" : '<div class="note">Turned off in Task Manager, so Windows skips it at sign-in.</div>'}
      ${box("General", kvList([
        ["Name", esc(a.name)],
        ["Location", esc(a.location)],
        ["Command", esc(a.cmd), "mono"],
        ["Program", exe ? fileLink(exe) : unknown],
        ["Status", a.enabled ? "Starts when you sign in" : "Turned off"],
      ]))}
    </div>`;
  }

  function pageService(name) {
    const s = state.kernel.services.find((x) => x.name === name);
    if (!s) return gone("This service is gone.");
    const proc = s.pid != null ? state.processes.find((p) => p.pid === s.pid) : null;
    const exe = exePath(s.bin);
    const actions = (proc ? openBtn("Open process", "cpu", "pid:" + proc.pid) : "") + (exe ? openBtn("Inspect file", "eye", "file:" + exe) : "");
    const running = s.status === "Running";
    return `<div class="pg">${pageHead(esc(s.display || s.name) + (running ? "" : word(s.status.toLowerCase())), `${esc(s.name)} · Windows service${s.account ? " · Runs as " + esc(s.account) : ""}`, actions)}
      ${box("General", kvList([
        ["Display name", orNone(s.display)],
        ["Service name", esc(s.name), "mono"],
        ["Status", running ? "Running" : `<span class="faint">${esc(s.status)}</span>`],
        ["Start type", esc(s.start)],
        ["Runs as", s.account ? acctLink(s.account) : unknown],
        ["Command", orNone(s.bin), "mono"],
        ["Program", exe ? fileLink(exe) : unknown],
        ["Process", proc ? `${pidLink(proc)} <span class="faint">PID ${esc(proc.pid)}</span>` : none],
      ]))}
    </div>`;
  }

  function pageUser(name) {
    const ac = state.accounts;
    const u = ac.users.find((x) => x.name === name);
    const sa = u ? null : ac.service.find((x) => x.name === name);
    if (!u && !sa) return gone("This account doesn't exist.");
    const procs = state.processes.filter((p) => sameFile(p.user, name));
    const svcs = state.kernel.services.filter((x) => sameFile(x.account, name));
    const sid = (u || sa).sid;
    const actions = sid ? copyBtn("Copy SID", sid) : "";
    const groupLinks = (list) => (list.length ? list.map((g) => (ac.groups.some((x) => x.name === g) ? `<a href="#" data-open="group:${esc(g)}">${esc(g)}</a>` : esc(g))).join(", ") : none);
    const head = u
      ? pageHead(esc(u.name) + (u.you ? word("you") : "") + (u.enabled ? "" : word("disabled")), [u.type, "Local account", u.builtin ? "Built in" : ""].filter(Boolean).map(esc).join(" · "), actions)
      : pageHead(esc(sa.name), "Built-in service account", actions);
    const general = u
      ? kvList([
        ["Name", esc(u.name)], ["Full name", orNone(u.fullName)], ["Type", esc(u.type)], ["Status", u.enabled ? "Enabled" : '<span class="faint">Disabled</span>'], ["SID", orNone(u.sid), "mono"],
        ["Member of", groupLinks(u.groups)], ["Last sign-in", u.lastLogon ? esc(dateText(u.lastLogon)) : '<span class="faint">Never</span>'],
        ["Password set", esc(agoText(u.passwordAge))], ...(u.note ? [["Note", esc(u.note)]] : []),
      ])
      : kvList([["Name", esc(sa.name)], ["SID", esc(sa.sid), "mono"], ["What it is", esc(sa.desc)]]);
    return `<div class="pg">${head}
      ${box("General", general)}
      ${box("Programs running as this account", procGrid(procs, "account"), { count: procs.length })}
      ${svcs.length ? box("Services that run as this account", serviceGrid(svcs), { count: svcs.length }) : ""}
    </div>`;
  }

  function pageGroup(name) {
    const ac = state.accounts;
    const g = ac.groups.find((x) => x.name === name);
    if (!g) return gone("This group doesn't exist.");
    const rows = g.members.map((m) => {
      const u = ac.users.find((x) => sameFile(x.name, m));
      return { open: u ? "user:" + u.name : "", cls: u && !u.enabled ? "dim" : "", cells: [esc(m), u ? esc(u.type) : '<span class="faint">Other account or group</span>', u ? (u.enabled ? "Enabled" : "Disabled") : ""] };
    });
    return `<div class="pg">${pageHead(esc(g.name), esc(g.desc), g.sid ? copyBtn("Copy SID", g.sid) : "")}
      ${g.admin ? '<div class="note warn">Members have full control of this PC. Anything they approve in the Windows admin prompt can turn off protection.</div>' : ""}
      ${box("General", kvList([["Name", esc(g.name)], ["SID", orNone(g.sid), "mono"], ["Description", orNone(g.desc)]]))}
      ${box("Members", grid([["Name", "nw"], ["Type", "nw"], ["Status", "clip"]], rows, "This group has no members."), { count: g.members.length })}
    </div>`;
  }

  function renderDrawer() {
    const tabs = [["scan", "Scan log"], ["events", "Live events"]];
    $("#drawerTabs").innerHTML = tabs.map(([id, label]) => `<button type="button" class="drawer-tab" role="tab" aria-selected="${state.drawerTab === id}" data-dtab="${id}">${label}</button>`).join("");
    $("#drawerActions").innerHTML = `<button type="button" class="icon-btn sm" data-action="toggleDrawer" title="Close (Ctrl+J)" aria-label="Close (Ctrl+J)">${icon("x")}</button>`;
    renderDrawerBody();
  }

  const LIVE_LABEL = {
    "process:started": "Program started", "process:exited": "Program exited",
    "file:created": "File created", "file:changed": "File changed", "file:renamed": "File renamed",
    "folder:created": "Folder created", "folder:renamed": "Folder renamed", "item:deleted": "Deleted",
    "startup:added": "Startup entry added", "startup:removed": "Startup entry removed", "summary:condensed": "More changes",
    "registry:set": "Registry value set", "registry:removed": "Registry value removed", "alert:matched": "Behaviour alert",
    "process:paused": "Program paused", "process:contained": "Would be paused",
  };
  const LIVE_ICON = { process: "cpu", file: "file", folder: "folder", item: "trash", startup: "power", summary: "activity", registry: "key", alert: "shieldAlert" };
  const LIVE_FILTERS = [["all", "All"], ["process", "Programs"], ["files", "Files and folders"], ["startup", "Startup"], ["found", "Alerts"]];
  const isAlert = (e) => e.verdict === "detected" || !!e.rule;
  const actorText = (e) => (e.actor && e.actor.name ? `by ${e.actor.name}` : "");
  const FILE_KINDS = new Set(["file", "folder", "item", "summary"]);
  const liveLabel = (e) => own(LIVE_LABEL, `${e.kind}:${e.action}`) || e.action;

  function liveInfo(e) {
    const p = e.process;
    if (p && e.kind === "process") return e.action === "exited" ? [`PID ${p.pid}`, p.runtime != null ? `ran ${durText(p.runtime)}` : ""].filter(Boolean).join(" · ") : [doing(e) || p.desc, `PID ${p.pid}`, p.parent ? `started by ${p.parent}` : ""].filter(Boolean).join(" · ");
    if (e.kind === "summary") return [`in ${e.folder}`, actorText(e)].filter(Boolean).join(" · ");
    if (e.kind === "alert") return [e.detail, actorText(e)].filter(Boolean).join(" · ");
    if (e.kind === "startup" || e.kind === "registry") return [e.folder, actorText(e)].filter(Boolean).join(" · ");
    if (e.from) return [`was ${e.from.split("\\").pop()}`, e.folder, actorText(e)].filter(Boolean).join(" · ");
    return [e.size != null ? bytesText(e.size) : "", e.kind === "item" ? e.detail : "", e.folder, actorText(e)].filter(Boolean).join(" · ");
  }

  const doing = (e) => (e.kind === "process" && e.verdict !== "detected" && e.verdict !== "skipped" ? e.detail : "");

  function liveResult(e) {
    if (e.rule) return word(e.rule.severity === "malicious" ? "malicious" : "suspicious", e.rule.severity === "malicious" ? "danger" : "warn");
    if (e.verdict === "detected") return word(e.detail || "found", "danger");
    if (e.verdict === "clean") return '<span class="tone-ok">clean</span>';
    if (e.verdict === "skipped") return '<span class="faint">skipped</span>';
    if (e.verdict === "error") return '<span class="faint">couldn\'t read</span>';
    return "";
  }

  const liveMatch = (e) => {
    if (!state.liveExits && e.action === "exited") return false;
    const f = state.liveFilter;
    return f === "all" || (f === "process" && e.kind === "process") || (f === "files" && FILE_KINDS.has(e.kind)) || (f === "startup" && (e.kind === "startup" || e.kind === "registry")) || (f === "found" && isAlert(e));
  };

  const liveRows = (list, compact) => list.map((e) => `<tr data-live="${e.id}" tabindex="0" class="${state.liveSelected === e.id ? "selected" : ""}${e.action === "exited" ? " dim" : ""}" title="${esc(e.path)}">
    <td class="nw mono faint">${esc(new Date(e.time).toLocaleTimeString("en-GB"))}</td><td class="nw">${icon(own(LIVE_ICON, e.kind) || "info")}${esc(liveLabel(e))}</td><td class="nw">${esc(e.name)}</td>
    ${compact ? "" : `<td class="clip"><span class="muted">${esc(liveInfo(e))}</span></td>`}<td class="nw r">${liveResult(e)}</td></tr>`).join("");

  function liveDetails(e) {
    if (!e) return '<p class="empty">Select an event to see everything BTA knows about it.</p>';
    const p = e.process;
    const rows = [
      ["Time", esc(new Date(e.time).toLocaleString("en-GB"))],
      ["Event", esc(liveLabel(e))],
      ["Name", esc(e.name)],
      ...(e.path ? [["Path", esc(e.path), "mono"]] : []),
      ...(e.kind === "startup" ? [["Location", esc(e.folder)], ["Command", esc(e.from), "mono"]]
        : e.kind === "registry" ? [["Key", esc(e.folder), "mono"], ["Data", e.from ? esc(e.from) : unknown, "mono"], ["Meaning", orNone(e.detail)]]
        : [...(e.from ? [["Was", esc(e.from), "mono"]] : []), ...(e.folder ? [["Folder", esc(e.folder), "mono"]] : [])]),
      ...(doing(e) ? [["Doing", esc(doing(e))]] : []),
      ...(e.size != null ? [["Size", esc(bytesText(e.size))]] : []),
      ...(e.rule ? [["Rule", `${esc(e.rule.title)} <span class="faint">· ${esc(e.rule.id)}${e.rule.mitre ? " · MITRE " + esc(e.rule.mitre) : ""}</span>`], ["Why it matters", esc(e.rule.description)]] : []),
      ...(e.actor && e.actor.name ? [["Done by", `${esc(e.actor.name)} <span class="faint">· PID ${esc(e.actor.pid)}</span>`], ...(e.actor.path ? [["Program", esc(e.actor.path), "mono"]] : [])] : []),
      ...(p ? [
        ["Process ID", esc(p.pid), "mono"],
        ["Started by", p.parent ? `${esc(p.parent)} <span class="faint">· PID ${esc(p.ppid)}</span>` : `<span class="faint">PID ${esc(p.ppid)}</span>`],
        ["Command line", p.cmd ? esc(p.cmd) : unknown, "mono"],
        ["Account", p.user ? esc(p.user) : unknown],
        ...(e.action === "started" ? [["Description", orNone(p.desc)], ["Company", p.company ? verified(p.company) : none], ["Signature", p.signer ? esc(p.signer) : unknown]] : []),
        ...(p.runtime != null ? [["Ran for", esc(durText(p.runtime))]] : []),
      ] : []),
      ["Result", e.verdict === "noted" && !e.rule ? '<span class="faint">Nothing to scan</span>' : liveResult(e) + (e.detail && e.verdict !== "detected" && !e.rule && !doing(e) && e.kind !== "registry" ? ` <span class="faint">${esc(e.detail)}</span>` : "")],
      ...(e.rule && e.detail ? [["Evidence", esc(e.detail)]] : []),
      ["Seen by", e.source === "service" ? "BTA service (Windows event tracing)" : "This app"],
    ];
    const canInspect = e.path && ["file", "process", "startup", "registry", "alert"].includes(e.kind) && e.action !== "removed";
    const actions = [
      canInspect ? btn("Inspect", "eye", `data-action="open" data-arg="file:${esc(e.path)}"`) : "",
      e.kind === "folder" ? btn("Open folder", "folderOpen", `data-action="open" data-arg="dir:${esc(e.path)}"`) : e.folder && e.kind !== "startup" ? btn("Open location", "folderOpen", `data-action="open" data-arg="dir:${esc(e.folder)}"`) : "",
      p && e.action === "started" ? btn("Open program", "cpu", `data-action="openProcess" data-arg="${p.pid}"`) : "",
      e.verdict === "detected" ? btn("Quarantine…", "box", `data-action="quarantine" data-arg="${esc(e.path)}"`, " btn-danger") : "",
      e.actor && e.actor.pid && e.kind !== "process" ? btn(`Open ${e.actor.name || "program"}`, "cpu", `data-action="openProcess" data-arg="${e.actor.pid}"`) : "",
    ].join("");
    return kvList(rows) + (actions ? `<div class="toolbar live-actions">${actions}</div>` : "");
  }

  function pageLive() {
    const lm = matcherFor(finder.query);
    const list = state.liveEvents.filter((e) => liveMatch(e) && (!lm || lm(e, "event")));
    const on = state.live && state.live.enabled;
    const seg = `<div class="seg" role="group" aria-label="Show">${LIVE_FILTERS.map(([id, label]) => `<button type="button" data-action="liveFilter" data-arg="${id}" aria-pressed="${state.liveFilter === id}">${label}</button>`).join("")}</div>`;
    const actions = seg + `<label class="check-inline"><input type="checkbox" data-setting="liveExits"${state.liveExits ? " checked" : ""}>Show exits</label>` + btn("Clear", "trash", 'data-action="clearLive"');
    const sub = !on
      ? "Live watch is off. Turn it on in Settings."
      : state.live.service
        ? `System-wide through the BTA service: every program, every file and folder change with the program that made it, registry persistence and behaviour rules. ${num(state.live.checked)} checked, ${num(state.live.found)} alerts.`
        : `Watching new programs, startup entries and ${num(state.live.watching.length)} folders from this app. Start the BTA service in Settings to see everything system-wide, with who did what. ${num(state.live.checked)} checked, ${num(state.live.found)} found.`;
    const table = `<div class="tbl-wrap"><table class="tbl"><thead><tr><th class="nw">Time</th><th class="nw">Event</th><th class="nw">Name</th><th class="clip">Details</th><th class="nw r">Result</th></tr></thead><tbody>${liveRows(list, false)}</tbody></table></div>` +
      (list.length ? "" : `<p class="empty">${on ? "Nothing yet. Events show up here as they happen." : "Live watch is off."}</p>`);
    const sel = state.liveEvents.find((e) => e.id === state.liveSelected);
    return `<div class="pg">${pageHead("Live watch", sub, actions)}
      <div class="cols"><div class="col">${box("Events", table, { count: list.length })}</div><div class="col">${box("Details", liveDetails(sel))}</div></div></div>`;
  }

  function renderDrawerBody() {
    const body = $("#drawerBody");
    if (state.drawerTab === "events") {
      const list = state.liveEvents.filter(liveMatch).slice(0, 200);
      body.innerHTML = !state.live || !state.live.enabled
        ? '<p class="empty">Live watch is off. Turn it on in Settings to see programs and files as they appear.</p>'
        : list.length
          ? `<table class="tbl"><thead><tr><th class="nw">Time</th><th class="nw">Event</th><th class="nw">Name</th><th class="clip">Details</th><th class="nw r">Result</th></tr></thead><tbody>${liveRows(list, false)}</tbody></table>`
          : '<p class="empty">Watching. New programs, files and folders show up here as they appear.</p>';
      return;
    }
    body.innerHTML = state.scanLines.length
      ? `<div class="scan-log">${state.scanLines.map((l) => `<div class="scan-line ${l.cls || ""}">${esc(l.text)}</div>`).join("")}</div>`
      : '<p class="empty">No scan has run since BTA started.</p>';
    body.scrollTop = body.scrollHeight;
  }

  function renderStatusbar() {
    const s = state.info, sc = state.scan;
    $("#statusbar").innerHTML = `
      ${state.live ? `<button type="button" class="sb-item ${state.live.enabled ? "sb-ok" : "sb-warn"}" data-action="go" data-arg="live" title="Open Live watch">${icon(state.live.enabled ? "eye" : "alert")}${state.live.enabled ? "Live watch on" : "Live watch off"}</button>` : ""}
      ${state.shield ? `<button type="button" class="sb-item ${state.shield.enabled ? "sb-ok" : "sb-warn"}" data-action="go" data-arg="shield" title="Open the ransomware shield">${icon(state.shield.enabled ? "shieldCheck" : "shieldAlert")}${state.shield.enabled ? "Shield on" : "Shield off"}</button>` : ""}
      ${state.settings.developerMode ? `<button type="button" class="sb-item sb-dev" data-action="go" data-arg="settings" title="Changes are simulated. Click to open Settings.">${icon("command")}Developer mode</button>` : ""}
      <span class="sb-item">${esc(state.processes.length)} processes</span>
      ${s && !s.elevated ? '<span class="sb-item faint">Not running as administrator</span>' : ""}
      <span class="sb-spacer"></span>
      ${sc ? `<button type="button" class="sb-item" data-action="showDrawer" title="Show the scan log">${esc(own(SCAN_LABEL, sc.kind) || "Scan")} <b id="sbCount">${esc(scanCount(sc.progress))}</b><span class="sb-progress indeterminate"><i></i></span></button>
        <button type="button" class="sb-item" data-action="cancelScan" title="Stop scan" aria-label="Stop scan">${icon("stop")}</button>` : ""}
      ${state.threat ? `<span class="sb-item faint">${num(activeRules(state.threat))} rules</span>` : ""}
      <button type="button" class="sb-item" data-action="toggleDrawer" aria-pressed="${app.classList.contains("drawer-open")}" title="Activity log (Ctrl+J)">${icon("activity")}Activity log</button>`;
  }

  const chk = (label, cmd, on, sc) => [label, cmd, on ? "check" : "", sc || "", on ? "checked" : "unchecked"];
  const MENUS = {
    File: () => [["Refresh", "refresh", "refresh", "F5"], ["Settings", "go:settings", "gear", "Ctrl+,"], "-", [state.settings.keepRunning ? "Close to tray" : "Close window", "closeWindow", "x"], ["Quit", "quit", "power"]],
    Scan: () => [
      ["Quick scan", "scan:quick", "play", "", state.scan ? "disabled" : ""], ["Full scan", "scan:full", "scan", "", state.scan ? "disabled" : ""],
      ["Scan a file or folder…", "customScan", "folder", "", state.scan ? "disabled" : ""], "-",
      ["Stop scan", "cancelScan", "stop", "", state.scan ? "" : "disabled"], ["Show scan log", "showDrawer", "terminal"],
    ],
    View: () => {
      const dark = document.documentElement.dataset.theme !== "light";
      return [
        ["Search…", "palette", "search", "Ctrl+K"], ["Find files…", "findFiles", "folder", "Ctrl+Shift+F"], "-",
        ["Home", "go:home", "home", "Alt+1"], ["Programs", "nav:programs", "cpu", "Alt+2"], ["Kernel", "nav:kernel", "kernel", "Alt+3"],
        ["Startup", "nav:startup", "power", "Alt+4"], ["Users", "nav:users", "user", "Alt+5"], ["Files", "nav:files", "folder", "Alt+6"],
        ["History", "go:history", "clock", "Alt+7"], ["Quarantine", "go:quarantine", "box", "Alt+8"], "-",
        ["Back", "back", "arrowLeft", "Alt+Left", state.back.length ? "" : "disabled"], ["Forward", "forward", "arrowRight", "Alt+Right", state.fwd.length ? "" : "disabled"], "-",
        chk("Navigator", "toggleNav", !app.classList.contains("no-nav"), "Ctrl+B"), chk("Activity log", "toggleDrawer", app.classList.contains("drawer-open"), "Ctrl+J"),
        chk("Hidden files", "toggleHidden", state.showHidden), "-",
        chk("Dark theme", "theme:dark", dark), chk("Light theme", "theme:light", !dark),
      ];
    },
    Help: () => [["How to search", "searchHelp", "search"], ["Keyboard shortcuts", "shortcuts", "command"], "-", ["About BTA", "about", "info"]],
  };

  const COMMANDS = [
    ["Quick scan", "scan:quick", "play"], ["Full scan", "scan:full", "scan"], ["Scan a file or folder…", "customScan", "folder"],
    ["Turn developer mode on or off", "toggleDev", "command"], ["Live watch", "go:live", "eye"], ["Ransomware shield", "go:shield", "shieldCheck"], ["Test the ransomware shield", "shieldTest", "shieldCheck"], ["Live events in the activity log", "showEvents", "eye"], ["Quit Binary Threat Analyzer", "quit", "power"], ["Show a test notification", "testNotification", "info"], ["Turn Live watch on or off", "toggleLive", "eye"],
    ["Home", "go:home", "home", "Alt+1"], ["Programs", "nav:programs", "cpu", "Alt+2"], ["Kernel", "nav:kernel", "kernel", "Alt+3"],
    ["Startup", "nav:startup", "power", "Alt+4"], ["Users", "nav:users", "user", "Alt+5"], ["Files", "nav:files", "folder", "Alt+6"],
    ["History", "go:history", "clock", "Alt+7"], ["Quarantine", "go:quarantine", "box", "Alt+8"], ["Settings", "go:settings", "gear", "Ctrl+,"],
    ["Refresh", "refresh", "refresh", "F5"], ["Activity log", "toggleDrawer", "activity", "Ctrl+J"], ["Show or hide the navigator", "toggleNav", "panelLeft", "Ctrl+B"],
    ["Show or hide hidden files", "toggleHidden", "eye"], ["Dark theme", "theme:dark", "monitor"], ["Light theme", "theme:light", "monitor"],
    ["Keyboard shortcuts", "shortcuts", "command"], ["Find files on this PC", "findFiles", "search", "Ctrl+Shift+F"], ["How to search", "searchHelp", "info"],
  ];

  function renderMenubar() {
    $("#menubar").innerHTML = Object.keys(MENUS).map((m) => `<button type="button" data-menu="${m}" aria-haspopup="true" aria-expanded="false">${m}</button>`).join("");
  }

  function menuHtml(items) {
    return items.map((it) => {
      if (it === "-") return '<div class="menu-sep" role="separator"></div>';
      const flag = it[4] || "";
      const checkable = flag === "checked" || flag === "unchecked";
      return `<button type="button" class="menu-item${flag === "checked" ? " checked" : ""}" role="${checkable ? "menuitemcheckbox" : "menuitem"}"${checkable ? ` aria-checked="${flag === "checked"}"` : ""} data-cmd="${esc(it[1])}"${flag === "disabled" ? " disabled" : ""}>${it[2] ? icon(it[2]) : '<span class="ico"></span>'}<span>${esc(it[0])}</span>${it[3] ? `<span class="sc">${esc(it[3])}</span>` : ""}</button>`;
    }).join("");
  }

  function openMenu(btnEl) {
    closeMenus();
    const build = own(MENUS, btnEl.dataset.menu);
    if (!build) return;
    const r = btnEl.getBoundingClientRect();
    const m = el(`<div class="menu" role="menu">${menuHtml(build())}</div>`);
    m.style.left = r.left + "px";
    m.style.top = r.bottom + "px";
    $("#menuLayer").appendChild(m);
    btnEl.setAttribute("aria-expanded", "true");
    const first = m.querySelector(".menu-item:not(:disabled)");
    if (first) first.focus();
  }

  function closeMenus() {
    $("#menuLayer").innerHTML = "";
    $$("#menubar button, [data-action=more]").forEach((b) => b.setAttribute("aria-expanded", "false"));
    $("#contextMenu").hidden = true;
  }

  function openContextMenu(x, y, items) {
    const c = $("#contextMenu");
    c.innerHTML = menuHtml(items);
    c.hidden = false;
    const w = c.offsetWidth, h = c.offsetHeight;
    c.style.left = Math.max(6, Math.min(x, innerWidth - w - 6)) + "px";
    c.style.top = Math.max(6, Math.min(y, innerHeight - h - 6)) + "px";
    const first = c.querySelector(".menu-item:not(:disabled)");
    if (first) first.focus();
  }

  const fileItems = (path) => [["Inspect", "open:file:" + path, "eye"], ["Scan", "scanPath:" + path, "scan"], ["Open file location", "open:dir:" + parentOf(path), "folderOpen"], "-", ["Copy path", "copy:" + path, "copy"]];

  function contextItems(id) {
    const [kind, ...rest] = id.split(":");
    const arg = rest.join(":");
    if (kind === "pid") {
      const p = state.processes.find((x) => x.pid === +arg);
      if (!p) return [];
      return [["Open", "open:" + id, "cpu"], ...(hasFile(p) ? ["-", ...fileItems(p.path)] : []), ...(p.cmd ? [["Copy command line", "copy:" + p.cmd, "copy"]] : [])];
    }
    if (kind === "file") return fileItems(arg);
    if (kind === "dir" && arg !== "PC") return [["Open", "open:" + id, "folderOpen"], ["Scan", "scanPath:" + arg, "scan"], "-", ["Copy path", "copy:" + arg, "copy"]];
    if (kind === "drv") {
      const d = state.kernel.drivers.find((x) => x.name === arg);
      return d ? [["Open", "open:" + id, "kernel"], "-", ...fileItems(d.path)] : [];
    }
    if (kind === "svc") {
      const s = state.kernel.services.find((x) => x.name === arg);
      if (!s) return [];
      const proc = s.pid != null && state.processes.some((p) => p.pid === s.pid);
      return [["Open", "open:" + id, "gear"], ...(proc ? [["Open process", "open:pid:" + s.pid, "cpu"]] : []), "-", ["Copy service name", "copy:" + s.name, "copy"]];
    }
    if (kind === "auto") {
      const a = state.kernel.autostart.find((x) => x.name === arg);
      if (!a) return [];
      const exe = exePath(a.cmd);
      return [["Open", "open:" + id, "power"], ...(exe ? [["Inspect file", "open:file:" + exe, "eye"]] : []), "-", ["Copy command", "copy:" + a.cmd, "copy"]];
    }
    if (kind === "user" || kind === "group") {
      const x = kind === "user" ? findAccount(arg) : state.accounts.groups.find((g) => g.name === arg);
      return x ? [["Open", "open:" + id, "user"], ...(x.sid ? ["-", ["Copy SID", "copy:" + x.sid, "copy"]] : [])] : [];
    }
    return [];
  }

  function openMore(btnEl, key) {
    const items = [];
    if (key.startsWith("proc:")) {
      const p = state.processes.find((x) => x.pid === +key.slice(5));
      if (!p) return;
      if (hasFile(p)) items.push(["Copy path", "copy:" + p.path, "copy"]);
      if (p.cmd) items.push(["Copy command line", "copy:" + p.cmd, "copy"]);
    } else if (key.startsWith("file:")) {
      const f = fileInfo.get(key.slice(5));
      if (!f) return;
      if (f.sha256) items.push(["Copy SHA-256", "copy:" + f.sha256, "copy"]);
      items.push(["Copy path", "copy:" + f.path, "copy"]);
    }
    if (!items.length) return;
    const r = btnEl.getBoundingClientRect();
    openContextMenu(r.left, r.bottom + 2, items);
    btnEl.setAttribute("aria-expanded", "true");
  }

  let palItems = [], palIndex = 0;

  function fuzzy(text, q) {
    if (!q) return { score: 0, html: esc(text) };
    const t = text.toLowerCase();
    let qi = 0, score = 0, last = -2, html = "";
    for (let i = 0; i < text.length; i++) {
      if (qi < q.length && t[i] === q[qi]) { score += last === i - 1 ? 3 : 1; last = i; qi++; html += `<mark>${esc(text[i])}</mark>`; }
      else html += esc(text[i]);
    }
    return qi === q.length ? { score, html } : null;
  }

  function openPalette(prefill = "") {
    closeMenus();
    $("#palette").hidden = false;
    const inp = $("#paletteInput");
    inp.value = prefill;
    renderPalette();
    inp.focus();
  }
  const closePalette = () => { $("#palette").hidden = true; };

  function renderPalette() {
    const raw = $("#paletteInput").value;
    const q = raw.trim().toLowerCase();
    const m = structured(raw) ? matcherFor(parseQuery(raw)) : null;
    const k = state.kernel, ac = state.accounts;
    const files = new Map();
    for (const list of state.fsCache.values()) for (const n of list) if (state.showHidden || !hidden(n)) files.set(n.path, n);
    const groups = [
      ["Commands", COMMANDS.map((c) => ({ label: c[0], cmd: c[1], icon: c[2], hint: c[3] || "" }))],
      ["Programs", state.processes.map((p) => ({ label: p.name, cmd: "open:pid:" + p.pid, icon: isKernel(p) ? "kernel" : "cpu", hint: "PID " + p.pid, item: p, type: "process" }))],
      ["Drivers", k.drivers.map((d) => ({ label: d.name, cmd: "open:drv:" + d.name, icon: "kernel", hint: d.desc || d.display, item: d, type: "driver" }))],
      ["Startup", [
        ...k.autostart.map((a) => ({ label: a.name, cmd: "open:auto:" + a.name, icon: "power", hint: a.location, item: a, type: "startup" })),
        ...k.services.map((s) => ({ label: s.display || s.name, cmd: "open:svc:" + s.name, icon: "gear", hint: "Service " + s.name, item: s, type: "service" })),
      ]],
      ["Users", [
        ...ac.users.map((u) => ({ label: u.name, cmd: "open:user:" + u.name, icon: "user", hint: u.type, item: u, type: "account" })),
        ...ac.groups.map((g) => ({ label: g.name, cmd: "open:group:" + g.name, icon: "user", hint: "Group", item: g, type: "group" })),
        ...ac.service.map((s) => ({ label: s.name, cmd: "open:user:" + s.name, icon: "user", hint: "Service account", item: s, type: "svcaccount" })),
      ]],
      ["Files", [...files.values()].map((n) => ({ label: n.name, cmd: "open:" + (n.kind === "file" ? "file:" : "dir:") + n.path, icon: n.kind === "file" ? "file" : n.kind === "drive" ? "drive" : "folder", hint: n.path, item: n, type: fsType(n) }))],
      ["Find", q ? [{ label: `Search every file on this PC for “${raw.trim()}”`, cmd: "findFiles:" + raw.trim(), icon: "search", hint: "Ctrl+Shift+F" }] : []],
    ];
    palItems = [];
    let html = "";
    for (const [g, items] of groups) {
      let shown;
      if (g === "Find") shown = items.map((it) => ({ it, m: { html: esc(it.label) } }));
      else if (m) shown = g === "Commands" ? [] : items.filter((it) => m(it.item, it.type)).slice(0, 8).map((it) => ({ it, m: { html: esc(it.label) } }));
      else {
        const scored = items.map((it) => ({ it, m: fuzzy(it.label, q) })).filter((x) => x.m).sort((a, b) => b.m.score - a.m.score);
        shown = q ? scored.slice(0, 6) : g === "Commands" ? scored.slice(0, 8) : [];
      }
      if (!shown.length) continue;
      html += `<div class="pal-group">${g}</div>`;
      for (const { it, m } of shown) {
        html += `<div class="pal-item" role="option" data-pi="${palItems.length}">${icon(it.icon)}<span class="pal-label">${m.html}</span><span class="pal-hint">${esc(it.hint)}</span></div>`;
        palItems.push(it);
      }
    }
    palIndex = 0;
    $("#paletteList").innerHTML = html || '<p class="empty">No matches.</p>';
    highlightPalette();
  }

  function highlightPalette() {
    $$(".pal-item").forEach((n) => {
      const on = +n.dataset.pi === palIndex;
      n.classList.toggle("active", on);
      n.setAttribute("aria-selected", on);
      if (on) n.scrollIntoView({ block: "nearest" });
    });
  }

  function modal({ title, body, actions, wide }) {
    return new Promise((resolve) => {
      const m = $("#modal");
      m.innerHTML = `<div class="modal${wide ? " modal-wide" : ""}" role="dialog" aria-modal="true" aria-labelledby="modalTitle">
        <div class="modal-h"><h3 id="modalTitle">${esc(title)}</h3></div>
        <div class="modal-b">${body}</div>
        <div class="modal-f">${actions.map((a, i) => `<button type="button" class="btn${a.primary ? " btn-primary" : ""}" data-mi="${i}">${esc(a.label)}</button>`).join("")}</div></div>`;
      m.hidden = false;
      const done = (v) => { m.hidden = true; m.innerHTML = ""; document.removeEventListener("keydown", onKey, true); resolve(v); };
      const onKey = (e) => { if (e.key === "Escape") { e.stopPropagation(); done(null); } };
      document.addEventListener("keydown", onKey, true);
      m.onclick = (e) => {
        if (e.target === m) return done(null);
        const b = e.target.closest("[data-mi]");
        if (b) done(actions[+b.dataset.mi].value);
      };
      const first = m.querySelector(".btn");
      if (first) first.focus();
    });
  }

  function toast({ title, msg, tone = "info", timeout = 4000, actions = [] }) {
    const tn = toneOf(tone);
    const t = el(`<div class="toast ${tn}" role="status">${icon(TONE_ICON[tn])}
      <div class="t-body"><div class="t-title">${esc(title)}</div>${msg ? `<div class="t-msg">${esc(msg)}</div>` : ""}
      ${actions.length ? `<div class="toolbar">${actions.map((a, i) => `<button type="button" class="btn btn-sm${a.primary ? " btn-primary" : ""}" data-ti="${i}">${esc(a.label)}</button>`).join("")}</div>` : ""}</div>
      <button type="button" class="icon-btn" aria-label="Dismiss" data-ti="x">${icon("x")}</button></div>`);
    t.addEventListener("click", (e) => {
      const b = e.target.closest("[data-ti]");
      if (!b) return;
      if (b.dataset.ti !== "x") runCommand(actions[+b.dataset.ti].cmd);
      t.remove();
    });
    $("#toasts").prepend(t);
    if (timeout) setTimeout(() => t.remove(), timeout);
  }

  function copyText(v) {
    if (navigator.clipboard) navigator.clipboard.writeText(v).catch(() => {});
    toast({ title: "Copied", msg: v, tone: "ok", timeout: 2000 });
  }

  function runCommand(cmd) {
    if (!cmd) return;
    closeMenus();
    const [name, ...rest] = String(cmd).split(":");
    const arg = rest.join(":");
    switch (name) {
      case "go": return PAGES.has(arg) ? go({ id: arg }) : undefined;
      case "open": return openId(arg);
      case "back": return goBack();
      case "forward": return goForward();
      case "nav": return showSection(arg);
      case "palette": return openPalette();
      case "toggleNav": app.classList.toggle("no-nav"); return renderToolbar();
      case "collapseNav": state.open = new Set([...state.open].filter((key) => key.startsWith("sec:"))); return renderNav();
      case "toggleDrawer": app.classList.toggle("drawer-open"); renderDrawer(); renderToolbar(); return renderStatusbar();
      case "showDrawer": app.classList.add("drawer-open"); state.drawerTab = "scan"; renderDrawer(); renderToolbar(); return renderStatusbar();
      case "showEvents": app.classList.add("drawer-open"); state.drawerTab = "events"; renderDrawer(); renderToolbar(); return renderStatusbar();
      case "toggleLive": return setLiveWatch(!(state.live && state.live.enabled));
      case "scan": return startScan(arg);
      case "scanPath": return startScan("custom", arg);
      case "customScan": return customScan();
      case "cancelScan": return api.cancelScan();
      case "quarantine": return quarantineFile(arg);
      case "restoreQ": return quarantineAction("restore", arg);
      case "deleteQ": return quarantineAction("delete", arg);
      case "toggleDev": return setDeveloperMode(!state.settings.developerMode);
      case "testFile": return createTestFile();
      case "clearCache": return api.clearScanCache().then(() => toast({ title: "Scan cache cleared", tone: "ok", timeout: 2000 }));
      case "updateData": return updateThreatData();
      case "saveKey": return saveAbuseKey();
      case "toggleHidden": state.showHidden = !state.showHidden; renderNav(); return state.page.id.startsWith("dir:") || state.page.id === "settings" ? renderPage() : undefined;
      case "refresh": return reload(true);
      case "copy": return copyText(arg);
      case "closeWindow": return win ? win.close() : undefined;
      case "quit": return api.quitApp();
      case "startService": return api.startService().then(() => toast({ title: "Starting the BTA service", msg: "Approve the Windows prompt. Live watch switches to system-wide detail once it connects.", tone: "info" }), (err) => toast({ title: "The service didn't start", msg: String(err), tone: "warn" }));
      case "testNotification": return api.testNotification().then(() => toast({ title: "Test notification sent", msg: "It should appear in the corner of your screen.", tone: "ok", timeout: 2500 }));
      case "liveFilter": state.liveFilter = arg; return renderPage();
      case "clearLive": state.liveEvents = []; state.liveSelected = null; renderDrawerBody(); return renderPage();
      case "openProcess": return api.listProcesses().then((list) => { state.processes = list; renderNav(); openId("pid:" + arg); });
      case "shortcuts": return shortcutsDialog();
      case "about": return modal({ title: "BTA", body: `<p>Open-source antivirus for Windows. This build scans on demand with YARA-X rules and shows your PC as it really is. Real-time protection isn't built yet.</p>${state.info ? `<p class="mono">Version ${esc(state.info.version)}</p>` : ""}`, actions: [{ label: "Close", value: true }] });
      case "theme": return setTheme(arg);
      case "findFiles": return startFind(arg || state.filter);
      case "runFind": { const inp = $("#findInput"); return startFind(inp ? inp.value : ""); }
      case "stopFind": return stopFind();
      case "searchHelp": return searchHelp();
      case "tryQuery": return tryQuery(arg);
      case "shieldTest": return runShieldTest();
    }
  }

  const drawerShowsScan = () => app.classList.contains("drawer-open") && state.drawerTab === "scan";

  function refreshScanUi() {
    renderToolbar();
    renderStatusbar();
    if (state.page.id === "home" || state.page.id.startsWith("dir:")) renderPage();
    if (drawerShowsScan()) renderDrawerBody();
  }

  function startScan(kind, path) {
    if (state.scan) return toast({ title: "A scan is already running", tone: "info", timeout: 2500 });
    state.scan = { kind, progress: { scanned: 0, skipped: 0, errors: 0, cached: 0, detections: 0, current: "" } };
    state.scanLines = [{ text: `> ${own(SCAN_LABEL, kind) || "Scan"} started${path ? " · " + path : ""}`, cls: "head" }];
    api.startScan(kind, path).catch((e) => {
      state.scan = null;
      toast({ title: "The scan didn't start", msg: String(e), tone: "warn" });
      refreshScanUi();
    });
    refreshScanUi();
  }

  function customScan() {
    const id = state.page.id;
    const target = id.startsWith("dir:") && id !== "dir:PC" ? id.slice(4) : id.startsWith("file:") ? id.slice(5) : "";
    if (target) return startScan("custom", target);
    showSection("files");
    toast({ title: "Pick a file or folder", msg: "Open a folder and press Scan this folder, or right-click anything under Files.", tone: "info" });
  }

  function onScanProgress(p) {
    if (!state.scan) return;
    state.scan.progress = p;
    if (p.current) state.scanLines.push({ text: `  ${p.scanned.toLocaleString("en-US").padStart(9)} files  ${p.current}` });
    if (state.scanLines.length > 400) state.scanLines.splice(1, 100);
    const set = (id, text) => { const n = document.getElementById(id); if (n) n.textContent = text; };
    set("scCount", scanCount(p));
    set("scFile", p.current);
    set("sbCount", scanCount(p));
    if (drawerShowsScan()) renderDrawerBody();
  }

  async function onScanDone(entry) {
    state.scan = null;
    const s = entry.scan.summary;
    for (const d of s.detections) state.scanLines.push({ text: `! ${d.title} · ${d.path}${d.inside ? ` › ${d.inside}` : ""}`, cls: "hit" });
    state.scanLines.push({ text: `${s.cancelled ? "■" : "✓"} ${entry.title} · ${entry.detail}`, cls: s.cancelled ? "stop" : "done" });
    state.history = await api.history().catch(() => state.history);
    toast({ title: entry.title, msg: entry.detail, tone: entry.tone });
    renderStatusbar();
    if (drawerShowsScan()) renderDrawerBody();
    if (s.detections.length || state.page.id === "home") return go({ id: "scan:" + entry.id });
    refreshAll();
  }

  async function refreshStores() {
    const [history, quarantine] = await Promise.all([api.history().catch(() => state.history), api.listQuarantine().catch(() => state.quarantine)]);
    state.history = history;
    state.quarantine = quarantine;
    refreshAll();
  }

  async function quarantineFile(path) {
    const dev = state.settings.developerMode;
    const name = path.split("\\").pop();
    const ok = await modal({
      title: `Quarantine ${name}?`,
      body: dev ? "<p>Developer mode is on, so BTA only records what it would do. The file stays where it is.</p>" : "<p>BTA moves it into quarantine and stores it encoded so it can't run. You can restore it from Quarantine.</p>",
      actions: [{ label: "Cancel", value: false }, { label: dev ? "Simulate" : "Quarantine", value: true, primary: true }],
    });
    if (!ok) return;
    try {
      const r = await api.quarantineFile(path);
      toast({ title: r.simulated ? "Simulated, nothing changed" : "Quarantined", msg: r.message, tone: r.simulated ? "info" : "ok" });
      if (!r.simulated) leavePage((pg) => pg.id === "file:" + path);
    } catch (e) {
      toast({ title: "Not quarantined", msg: String(e), tone: "warn" });
    }
    state.fsCache.delete(parentOf(path));
    await refreshStores();
  }

  async function quarantineAction(kind, id) {
    const q = state.quarantine.find((x) => x.id === id);
    if (!q) return;
    const dev = state.settings.developerMode;
    const restore = kind === "restore";
    const ok = await modal({
      title: restore ? `Restore ${q.name}?` : `Delete ${q.name} for good?`,
      body: dev ? "<p>Developer mode is on, so BTA only records what it would do.</p>" : restore ? `<p>It goes back to <span class="mono">${esc(q.path)}</span> and can run again.</p>` : "<p>This can't be undone.</p>",
      actions: [{ label: "Cancel", value: false }, { label: dev ? "Simulate" : restore ? "Restore" : "Delete", value: true, primary: true }],
    });
    if (!ok) return;
    try {
      const r = await (restore ? api.restoreQuarantined(id) : api.deleteQuarantined(id));
      toast({ title: r.simulated ? "Simulated, nothing changed" : "Done", msg: r.message, tone: r.simulated ? "info" : "ok" });
    } catch (e) {
      toast({ title: "That didn't work", msg: String(e), tone: "warn" });
    }
    state.fsCache.delete(parentOf(q.path));
    await refreshStores();
  }

  async function setDeveloperMode(on) {
    if (!on) {
      const ok = await modal({
        title: "Turn off developer mode?",
        body: "<p>Quarantine, restore and delete will then change real files on this PC. Scans work the same either way.</p>",
        actions: [{ label: "Cancel", value: false }, { label: "Turn off", value: true, primary: true }],
      });
      if (!ok) return refreshAll();
    }
    try {
      state.settings = await api.setDeveloperMode(on);
    } catch (e) {
      toast({ title: "Developer mode not changed", msg: String(e), tone: "warn" });
      return refreshAll();
    }
    await refreshStores();
    toast({ title: on ? "Developer mode is on" : "Developer mode is off", msg: on ? "Changes are simulated." : "Actions change real files now.", tone: "info" });
  }

  async function updateThreatData() {
    if (state.updating) return;
    state.updating = true;
    refreshAll();
    try {
      state.threat = await api.updateThreatData();
      toast({ title: "Threat data updated", msg: `${activeRules(state.threat).toLocaleString("en-US")} rules${state.threat.hashes ? `, ${state.threat.hashes.toLocaleString("en-US")} hashes` : ""}`, tone: "ok" });
    } catch (e) {
      toast({ title: "Update failed", msg: String(e), tone: "warn" });
    }
    state.updating = false;
    await refreshStores();
  }

  async function saveAbuseKey() {
    const input = $("#abuseKey");
    const key = input ? input.value.trim() : "";
    if (!key) return toast({ title: "Paste a key first", tone: "info", timeout: 2500 });
    try {
      state.settings = await api.setAbuseKey(key);
      toast({ title: "Key saved", msg: "Press Update now to download the hash list.", tone: "ok" });
    } catch (e) {
      toast({ title: "Key not saved", msg: String(e), tone: "warn" });
    }
    refreshAll();
  }

  async function createTestFile() {
    try {
      const path = await api.createTestFile();
      state.fsCache.delete(parentOf(path));
      toast({ title: "Test file created", msg: path, tone: "ok" });
      go({ id: "file:" + path });
    } catch (e) {
      toast({ title: "No test file", msg: String(e), tone: "warn" });
    }
  }

  let eventsQueued = false;

  function selectLive(id) {
    state.liveSelected = id;
    if (state.page.id === "live") return renderPage();
    go({ id: "live" });
  }

  function onLiveEvent(e) {
    state.liveEvents.unshift(e);
    if (state.liveEvents.length > 1000) state.liveEvents.length = 1000;
    if (state.live && e.verdict !== "noted" && e.verdict !== "skipped") state.live.checked++;
    const drawer = app.classList.contains("drawer-open") && state.drawerTab === "events";
    if (!eventsQueued && (drawer || state.page.id === "live")) {
      eventsQueued = true;
      setTimeout(() => {
        eventsQueued = false;
        if (app.classList.contains("drawer-open") && state.drawerTab === "events") renderDrawerBody();
        if (state.page.id === "live") renderPage();
      }, 250);
    }
  }

  function onLiveDetection(e) {
    if (state.live) state.live.found++;
    const actions = e.path
      ? [{ label: "Inspect", cmd: "open:file:" + e.path, primary: true }, { label: "Quarantine…", cmd: "quarantine:" + e.path }]
      : e.rule && e.rule.id === "BTA-B24" ? [{ label: "Start the service", cmd: "startService", primary: true }] : [{ label: "Show", cmd: "go:live", primary: true }];
    toast({
      title: e.rule ? e.rule.title : `Found: ${e.detail}`,
      msg: e.rule ? e.detail : e.path,
      tone: e.rule && e.rule.severity !== "malicious" ? "warn" : "danger",
      timeout: 15000,
      actions,
    });
    refreshStores();
  }

  async function setLiveWatch(on) {
    try {
      state.live = await api.setLiveWatch(on);
      toast({ title: on ? "Live watch is on" : "Live watch is off", msg: on ? "New programs and files are scanned as they appear." : "BTA only checks files when you scan them.", tone: "info" });
    } catch (e) {
      toast({ title: "Couldn't change Live watch", msg: String(e), tone: "warn" });
    }
    await refreshStores();
  }

  const OPEN_KINDS = new Set(["file", "dir", "drv", "auto", "svc", "user", "group", "list"]);

  function openId(id) {
    const kind = String(id).split(":")[0];
    if (kind === "pid") {
      if (!state.processes.some((x) => "pid:" + x.pid === id)) return toast({ title: "That program has exited", tone: "warn" });
      return go({ id });
    }
    if (PAGES.has(id) || OPEN_KINDS.has(kind)) return go({ id });
  }

  function refreshAll() {
    renderToolbar();
    renderNav();
    renderPage();
    renderStatusbar();
  }

  async function load() {
    const results = await Promise.allSettled([api.systemInfo(), api.listProcesses(), api.getKernel(), api.listAccounts(), api.settings(), api.history(), api.listQuarantine(), api.engineInfo(), api.liveStatus(), api.knownFolders(), api.shieldStatus()]);
    const [info, processes, kernel, accounts, settings, history, quarantine, engine, live, folders, shield] = results;
    if (shield.status === "fulfilled") state.shield = shield.value;
    if (folders.status === "fulfilled") {
      finder.folders = Object.create(null);
      for (const [name, path] of Object.entries(folders.value || {})) finder.folders[name.toLowerCase()] = path;
    }
    if (live.status === "fulfilled") state.live = live.value;
    if (settings.status === "fulfilled") state.settings = settings.value;
    if (history.status === "fulfilled") state.history = history.value;
    if (quarantine.status === "fulfilled") state.quarantine = quarantine.value;
    if (engine.status === "fulfilled") state.engine = engine.value;
    if (info.status === "fulfilled") state.info = info.value;
    if (processes.status === "fulfilled") state.processes = processes.value;
    if (kernel.status === "fulfilled") state.kernel = kernel.value;
    if (accounts.status === "fulfilled") state.accounts = accounts.value;
    const failed = results.find((r) => r.status === "rejected");
    if (failed) toast({ title: "Some details couldn't be read", msg: String(failed.reason), tone: "warn" });
  }

  async function reload(announce) {
    state.fsCache.clear();
    state.denied.clear();
    fsLoading.clear();
    procDetail.clear();
    fileInfo.clear();
    await load();
    await loadFs("PC");
    leavePage((pg) => pg.id.startsWith("pid:") && !state.processes.some((p) => "pid:" + p.pid === pg.id));
    refreshAll();
    api.threatData().then((t) => {
      state.threat = t;
      renderStatusbar();
      if (state.page.id === "home" || state.page.id === "settings") renderPage();
    }).catch(() => {});
    if (announce) toast({ title: "Refreshed", tone: "ok", timeout: 1500 });
  }

  function shortcutsDialog() {
    const rows = [
      ["Ctrl+K or F1", "Search"], ["F5", "Refresh"], ["Alt+1 … Alt+8", "Home, Programs, Kernel, Startup, Users, Files, History, Quarantine"],
      ["Alt+Left / Alt+Right", "Back / Forward"], ["Arrow keys", "Move in the navigator. Right and Left open and close a branch."],
      ["Ctrl+B", "Show or hide the navigator"], ["Ctrl+J", "Activity log"], ["Ctrl+,", "Settings"], ["Esc", "Close menus and dialogs"],
    ];
    modal({ title: "Keyboard shortcuts", body: kvList(rows.map(([k, v]) => [`<kbd>${k}</kbd>`, v])), actions: [{ label: "Close", value: true }] });
  }

  function sash(id, cssVar, axis, min, max, invert) {
    const s = $("#" + id);
    s.addEventListener("pointerdown", (e) => {
      e.preventDefault();
      s.setPointerCapture(e.pointerId);
      s.classList.add("dragging");
      const start = axis === "x" ? e.clientX : e.clientY;
      const startVal = parseFloat(getComputedStyle(document.documentElement).getPropertyValue(cssVar));
      const move = (ev) => {
        const d = (axis === "x" ? ev.clientX : ev.clientY) - start;
        const v = Math.max(min, Math.min(max, startVal + (invert ? -d : d)));
        document.documentElement.style.setProperty(cssVar, v + "px");
      };
      const up = () => { s.classList.remove("dragging"); s.removeEventListener("pointermove", move); s.removeEventListener("pointerup", up); };
      s.addEventListener("pointermove", move);
      s.addEventListener("pointerup", up);
    });
  }

  function navKeys(e, r) {
    const items = $$("#navTree .row, #navTree .nav-sec");
    const i = items.indexOf(r);
    const to = (n) => { if (!n) return; e.preventDefault(); n.focus(); n.scrollIntoView({ block: "nearest" }); };
    if (e.key === "ArrowDown") return to(items[i + 1]);
    if (e.key === "ArrowUp") return to(items[i - 1] || $("#navFilter"));
    if (e.key === "Home") return to(items[0]);
    if (e.key === "End") return to(items[items.length - 1]);
    const key = r.dataset.key;
    if (!key || (e.key !== "ArrowRight" && e.key !== "ArrowLeft")) return;
    e.preventDefault();
    if ((e.key === "ArrowRight") !== (r.getAttribute("aria-expanded") === "true")) toggleKey(key);
  }

  function onAction(a) {
    const { action, arg } = a.dataset;
    if (action === "more") return openMore(a, arg);
    if (action === "toggleTech") { state.techOpen = !state.techOpen; return renderTech(".disclosure"); }
    return runCommand(arg ? `${action}:${arg}` : action);
  }

  function bindEvents() {
    document.addEventListener("click", (e) => {
      const t = e.target;
      const moreOpen = t.closest('[data-action="more"][aria-expanded="true"]');
      if (!t.closest(".menu, .ctx, #menubar")) closeMenus();
      if (moreOpen) return;
      const hit = t.closest("#menubar > button, [data-cmd], [data-twisty], [data-action], [data-open], [data-key], [data-subtab], [data-dtab], [data-live]");
      if (!hit) return;
      if (hit.tagName === "A") e.preventDefault();
      if (hit.matches("#menubar > button")) return hit.getAttribute("aria-expanded") === "true" ? closeMenus() : openMenu(hit);
      if (hit.dataset.cmd) return runCommand(hit.dataset.cmd);
      if (hit.hasAttribute("data-twisty")) {
        const r = hit.closest("[data-key]");
        return r ? toggleKey(r.dataset.key) : undefined;
      }
      if (hit.dataset.action) return onAction(hit);
      if (hit.dataset.open) return openId(hit.dataset.open);
      if (hit.dataset.key) return toggleKey(hit.dataset.key);
      if (hit.dataset.subtab) {
        if (state.page.id.startsWith("pid:")) { state.techTab = hit.dataset.subtab; return renderTech(`[data-subtab="${state.techTab}"]`); }
        state.page.sub = hit.dataset.subtab;
        return renderPage();
      }
      if (hit.dataset.dtab) { state.drawerTab = hit.dataset.dtab; return renderDrawer(); }
      if (hit.dataset.live) return selectLive(+hit.dataset.live);
    });

    document.addEventListener("dblclick", (e) => {
      const r = e.target.closest("#navTree .row[data-key]");
      if (r && !e.target.closest("[data-twisty]")) toggleKey(r.dataset.key);
    });

    document.addEventListener("change", (e) => {
      const t = e.target;
      if (t.dataset.setting === "theme") return setTheme(t.value.toLowerCase());
      if (t.dataset.setting === "hidden") return runCommand("toggleHidden");
      if (t.dataset.setting === "developer") return setDeveloperMode(t.checked);
      if (t.dataset.setting === "live") return setLiveWatch(t.checked);
      if (t.dataset.setting === "liveExits") { state.liveExits = t.checked; return renderPage(); }
      if (t.dataset.setting === "keepRunning" || t.dataset.setting === "notifications" || t.dataset.setting === "shield") {
        return api.setPreference(t.dataset.setting, t.checked).then((s) => { state.settings = s; refreshStores(); }, (err) => { toast({ title: "Setting not saved", msg: String(err), tone: "warn" }); refreshAll(); });
      }
    });

    document.addEventListener("contextmenu", (e) => {
      const r = e.target.closest("[data-open]");
      const items = r ? contextItems(r.dataset.open) : [];
      if (items.length) {
        e.preventDefault();
        return openContextMenu(e.clientX, e.clientY, items);
      }
      if (!e.target.closest("input, textarea, select") && !String(getSelection())) e.preventDefault();
    });

    $$(".win-btn").forEach((b) => b.addEventListener("click", () => {
      if (!win) return;
      if (b.dataset.win === "close") return win.close();
      return b.dataset.win === "min" ? win.minimize() : win.toggleMaximize();
    }));

    const filter = $("#navFilter");
    const navSuggest = $("#navSuggest");
    filter.addEventListener("input", () => { setFilter(filter.value); updateSuggest(filter, navSuggest); });
    filter.addEventListener("focus", () => updateSuggest(filter, navSuggest));
    filter.addEventListener("blur", () => setTimeout(hideSuggest, 120));
    filter.addEventListener("keyup", (e) => { if (["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) updateSuggest(filter, navSuggest); });
    filter.addEventListener("keydown", (e) => {
      if (suggestKeys(e, filter)) return;
      if (e.key === "Enter") {
        const first = $$("#navTree .row").find((r) => !r.dataset.key) || $("#navTree .row");
        if (first) first.click();
      } else if (e.key === "ArrowDown") {
        const first = $("#navTree .row, #navTree .nav-sec");
        if (first) { e.preventDefault(); first.focus(); }
      } else if (e.key === "Escape" && filter.value) {
        e.stopPropagation();
        filter.value = "";
        setFilter("");
      }
    });
    document.addEventListener("mousedown", (e) => {
      const item = e.target.closest(".suggest [data-si]");
      if (!item) return;
      e.preventDefault();
      acceptSuggest(+item.dataset.si);
    });
    const findBox = (e) => e.target && e.target.id === "findInput";
    document.addEventListener("input", (e) => { if (findBox(e)) updateSuggest(e.target, $("#findSuggest")); });
    document.addEventListener("focusin", (e) => { if (findBox(e)) updateSuggest(e.target, $("#findSuggest")); });
    document.addEventListener("focusout", (e) => { if (findBox(e)) setTimeout(hideSuggest, 120); });

    $("#paletteInput").addEventListener("input", renderPalette);
    $("#paletteInput").addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown") { palIndex = Math.min(palItems.length - 1, palIndex + 1); highlightPalette(); e.preventDefault(); }
      else if (e.key === "ArrowUp") { palIndex = Math.max(0, palIndex - 1); highlightPalette(); e.preventDefault(); }
      else if (e.key === "Enter") { const it = palItems[palIndex]; closePalette(); if (it) runCommand(it.cmd); }
      else if (e.key === "Escape") closePalette();
    });
    $("#paletteList").addEventListener("click", (e) => {
      const n = e.target.closest("[data-pi]");
      if (!n) return;
      const it = palItems[+n.dataset.pi];
      closePalette();
      runCommand(it.cmd);
    });
    $("#palette").addEventListener("click", (e) => { if (e.target.id === "palette") closePalette(); });

    document.addEventListener("keydown", (e) => {
      const k = e.key.toLowerCase();
      const ctrl = e.ctrlKey || e.metaKey;
      if (e.target && e.target.id === "findInput") {
        if (suggestKeys(e, e.target)) return;
        if (e.key === "Enter") { e.preventDefault(); return startFind(e.target.value); }
      }
      if (e.key === "Escape") { closeMenus(); closePalette(); return; }
      if ((ctrl && k === "k") || (ctrl && e.shiftKey && k === "p") || e.key === "F1") { e.preventDefault(); return openPalette(); }
      if (ctrl && e.shiftKey && k === "f") { e.preventDefault(); return runCommand("findFiles"); }
      if (e.key === "F5" || (ctrl && k === "r")) { e.preventDefault(); return reload(true); }
      if (ctrl && k === "b") { e.preventDefault(); return runCommand("toggleNav"); }
      if (ctrl && k === "j") { e.preventDefault(); return runCommand("toggleDrawer"); }
      if (ctrl && k === ",") { e.preventDefault(); return go({ id: "settings" }); }
      if (e.altKey && e.key === "ArrowLeft") { e.preventDefault(); return goBack(); }
      if (e.altKey && e.key === "ArrowRight") { e.preventDefault(); return goForward(); }
      if (e.altKey && /^[1-8]$/.test(e.key)) { e.preventDefault(); return runCommand(ALT_KEYS[+e.key - 1]); }
      const act = document.activeElement;
      if (!act || !act.closest) return;
      const menu = act.closest(".menu, .ctx");
      if (menu && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
        const items = $$(".menu-item:not(:disabled)", menu);
        const i = items.indexOf(act);
        items[(i + (e.key === "ArrowDown" ? 1 : -1) + items.length) % items.length].focus();
        return e.preventDefault();
      }
      if (act.matches("#navTree .row, #navTree .nav-sec")) return navKeys(e, act);
      if (e.key === "Enter" && act.matches("tr[data-open]")) { e.preventDefault(); openId(act.dataset.open); }
      if (e.key === "Enter" && act.matches("tr[data-live]")) { e.preventDefault(); selectLive(+act.dataset.live); }
    });

    document.addEventListener("mouseup", (e) => {
      if (e.button === 3) { e.preventDefault(); goBack(); }
      else if (e.button === 4) { e.preventDefault(); goForward(); }
    });

    sash("sashLeft", "--nav-w", "x", 200, 480);
    sash("sashBottom", "--drawer-h", "y", 120, 520, true);
  }

  async function init() {
    let saved = null;
    try { saved = localStorage.getItem("bta-theme"); } catch (_) {}
    setTheme(saved);
    $$("[data-icon]").forEach((n) => (n.innerHTML = icon(n.dataset.icon)));
    $$(".win-btn").forEach((b) => (b.innerHTML = icon({ min: "minus", max: "square", close: "x" }[b.dataset.win])));
    renderMenubar();
    renderDrawer();
    bindEvents();
    if (!api.available) {
      renderToolbar();
      renderViewTab();
      $("#page").innerHTML = gone("BTA reads this PC through its desktop app. Open BTA.exe instead of this file.");
      return;
    }
    api.on("scan-progress", onScanProgress);
    api.on("scan-done", onScanDone);
    api.on("live-event", onLiveEvent);
    api.on("live-detection", onLiveDetection);
    api.on("live-status", (s) => { state.live = s; refreshAll(); });
    api.on("settings-changed", (s) => { state.settings = s; refreshStores(); });
    api.on("shield-status", (s) => {
      state.shield = s;
      renderStatusbar();
      if (state.page.id === "shield" || state.page.id === "home") renderPage();
    });
    api.on("folder-size", onFolderSize);
    api.on("search-results", onSearchResults);
    api.on("notification-action", (cmd) => { if (/^(open|go|scan|quarantine):/.test(String(cmd))) runCommand(cmd); });
    api.bootStatus("Reading programs, drivers, services and accounts");
    await reload(false);
    api.bootStatus("Ready");
    api.appReady();
  }

  init();
})();
