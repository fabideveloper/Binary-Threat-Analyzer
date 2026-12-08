// Every call goes to the BTA desktop app (Rust) and returns what Windows reports right now.
// The UI is untrusted (malware can drive it): anything sensitive must be re-checked on the
// Rust side, and secrets such as bait-file locations must never be sent here.
(function () {
  "use strict";
  const tauri = window.__TAURI__;
  const invoke = (cmd, args) => (tauri ? tauri.core.invoke(cmd, args) : Promise.reject(new Error("Open BTA.exe to see this PC.")));

  function started(sec) {
    if (!sec) return "Unknown";
    const d = new Date(sec * 1000);
    const time = d.toLocaleTimeString("en-GB");
    return d.toDateString() === new Date().toDateString() ? "Today at " + time : d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" }) + " at " + time;
  }

  async function listProcesses() {
    const list = await invoke("list_processes");
    for (const p of list) {
      p.user = p.user || "Unknown";
      p.started = started(p.startedAt);
    }
    const byPid = new Map(list.map((p) => [p.pid, p]));
    for (const p of list) {
      const chain = [];
      const seen = new Set([p.pid]);
      for (let up = byPid.get(p.ppid); up && up.pid !== 0 && !seen.has(up.pid) && chain.length < 12; up = byPid.get(up.ppid)) {
        seen.add(up.pid);
        chain.unshift(up.name);
      }
      p.provenance = chain;
    }
    return list;
  }

  async function getKernel() {
    const [drivers, services, autostart] = await Promise.all([invoke("list_drivers"), invoke("list_services"), invoke("list_autostart")]);
    return { drivers, services, autostart };
  }

  window.BTA.api = {
    available: !!tauri,
    systemInfo: () => invoke("system_info"),
    listProcesses,
    processDetail: (pid) => invoke("process_detail", { pid }),
    getKernel,
    listAccounts: () => invoke("list_accounts"),
    listChildren: (path) => invoke("list_dir", { path }),
    inspectFile: (path) => invoke("inspect_file", { path }),
    engineInfo: () => invoke("engine_info"),
    settings: () => invoke("get_settings"),
    setDeveloperMode: (on) => invoke("set_developer_mode", { on }),
    history: () => invoke("list_history"),
    startScan: (kind, path) => invoke("scan_start", { kind, path: path || null }),
    cancelScan: () => invoke("scan_cancel"),
    scanFile: (path) => invoke("scan_file", { path }),
    signature: (path) => invoke("file_signature", { path }),
    clearScanCache: () => invoke("clear_scan_cache"),
    createTestFile: () => invoke("create_test_file"),
    listQuarantine: () => invoke("list_quarantine"),
    quarantineFile: (path) => invoke("quarantine_file", { path }),
    restoreQuarantined: (id) => invoke("restore_quarantined", { id }),
    deleteQuarantined: (id) => invoke("delete_quarantined", { id }),
    threatData: () => invoke("threat_data"),
    bootStatus: (text) => invoke("splash_status", { text }).catch(() => {}),
    liveStatus: () => invoke("live_status"),
    testNotification: () => invoke("test_notification"),
    setPreference: (name, on) => invoke("set_preference", { name, on }),
    quitApp: () => invoke("quit_app"),
    startService: () => invoke("start_service"),
    shieldStatus: () => invoke("shield_status"),
    shieldTest: () => invoke("shield_test"),
    setLiveWatch: (on) => invoke("set_live_watch", { on }),
    appReady: () => invoke("app_ready").catch(() => {}),
    updateThreatData: () => invoke("update_threat_data"),
    setAbuseKey: (key) => invoke("set_abuse_key", { key }),
    signatures: (paths) => invoke("signatures", { paths }),
    knownFolders: () => invoke("known_folders"),
    folderSizes: (id, paths) => invoke("folder_sizes", { id, paths }),
    cancelFolderSizes: (id) => invoke("cancel_folder_sizes", { id }),
    searchFiles: (id, roots, query, limit) => invoke("search_files", { id, roots, query, limit }),
    cancelSearch: (id) => invoke("cancel_search", { id }),
    on: (event, cb) => (tauri ? tauri.event.listen(event, (e) => cb(e.payload)) : Promise.resolve(() => {})),
  };
})();
