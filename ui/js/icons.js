(function () {
  "use strict";

  const P = {
    shield: '<path d="M12 3l7.5 3v5.5c0 4.6-3.1 8.3-7.5 9.9-4.4-1.6-7.5-5.3-7.5-9.9V6L12 3z"/>',
    shieldCheck:
      '<path d="M12 3l7.5 3v5.5c0 4.6-3.1 8.3-7.5 9.9-4.4-1.6-7.5-5.3-7.5-9.9V6L12 3z"/><path d="M8.6 12.1l2.4 2.4 4.5-4.8"/>',
    shieldAlert:
      '<path d="M12 3l7.5 3v5.5c0 4.6-3.1 8.3-7.5 9.9-4.4-1.6-7.5-5.3-7.5-9.9V6L12 3z"/><path d="M12 8v5"/><path d="M12 16.2v.01"/>',
    cpu:
      '<rect x="6" y="6" width="12" height="12" rx="2"/><rect x="9.5" y="9.5" width="5" height="5" rx=".5"/><path d="M9 2.5v3M15 2.5v3M9 18.5v3M15 18.5v3M2.5 9h3M2.5 15h3M18.5 9h3M18.5 15h3"/>',
    folder: '<path d="M3 7.5A2 2 0 015 5.5h4l2 2h8a2 2 0 012 2v8a2 2 0 01-2 2H5a2 2 0 01-2-2v-10z"/>',
    folderOpen:
      '<path d="M3 17.5v-10a2 2 0 012-2h4l2 2h6a2 2 0 012 2v1"/><path d="M3 17.5l2.4-6.2a1.5 1.5 0 011.4-1h13.1a1 1 0 01.9 1.4l-2.3 5.9a1.5 1.5 0 01-1.4.9H3z"/>',
    file: '<path d="M7 3h7l5 5v11a2 2 0 01-2 2H7a2 2 0 01-2-2V5a2 2 0 012-2z"/><path d="M14 3v5h5"/>',
    fileBin:
      '<path d="M7 3h7l5 5v11a2 2 0 01-2 2H7a2 2 0 01-2-2V5a2 2 0 012-2z"/><path d="M14 3v5h5"/><path d="M8.5 12.5v4M11 12.5h1.5v4H11zM15 12.5v4"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.2 2"/>',
    box: '<path d="M3.5 7.5L12 3.5l8.5 4-8.5 4-8.5-4z"/><path d="M3.5 7.5v9l8.5 4 8.5-4v-9"/><path d="M12 11.5v9"/>',
    gear:
      '<circle cx="12" cy="12" r="3"/><path d="M12 2.5v2.6M12 18.9v2.6M2.5 12h2.6M18.9 12h2.6M5.3 5.3l1.8 1.8M16.9 16.9l1.8 1.8M5.3 18.7l1.8-1.8M16.9 7.1l1.8-1.8"/><circle cx="12" cy="12" r="6.5"/>',
    search: '<circle cx="10.5" cy="10.5" r="6.5"/><path d="M20 20l-4.8-4.8"/>',
    play: '<path d="M8 5.5l10.5 6.5L8 18.5v-13z"/>',
    pause: '<path d="M8.5 5.5v13M15.5 5.5v13"/>',
    stop: '<rect x="6.5" y="6.5" width="11" height="11" rx="1.5"/>',
    undo: '<path d="M9 14L4 9l5-5"/><path d="M4 9h10.5a5.5 5.5 0 010 11H11"/>',
    x: '<path d="M6.5 6.5l11 11M17.5 6.5l-11 11"/>',
    chevronRight: '<path d="M9.5 6l6 6-6 6"/>',
    chevronDown: '<path d="M6 9.5l6 6 6-6"/>',
    arrowLeft: '<path d="M19.5 12h-15"/><path d="M10.5 6l-6 6 6 6"/>',
    arrowRight: '<path d="M4.5 12h15"/><path d="M13.5 6l6 6-6 6"/>',
    home: '<path d="M3.5 11.5L12 4.5l8.5 7"/><path d="M6 9.8V19.5h12V9.8"/><path d="M10 19.5v-5h4v5"/>',
    alert: '<path d="M12 3.5l9.5 16.5h-19L12 3.5z"/><path d="M12 10v4.5"/><path d="M12 17.3v.01"/>',
    info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5"/><path d="M12 7.6v.01"/>',
    check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
    lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 018 0v3"/>',
    kernel: '<path d="M12 3l9 5-9 5-9-5 9-5z"/><path d="M3 12.5l9 5 9-5"/><path d="M3 16.5l9 5 9-5"/>',
    panelBottom: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 14.5h18"/>',
    panelRight: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M15 4v16"/>',
    panelLeft: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16"/>',
    refresh: '<path d="M20 12a8 8 0 11-2.3-5.6"/><path d="M20 4.5V9h-4.5"/>',
    collapse: '<path d="M8 4.5l4 4 4-4"/><path d="M8 19.5l4-4 4 4"/>',
    filter: '<path d="M4 5h16l-6.2 7.6V18l-3.6 2v-7.4L4 5z"/>',
    trash: '<path d="M4 7h16"/><path d="M6.5 7l.9 12.2a2 2 0 002 1.8h5.2a2 2 0 002-1.8L17.5 7"/><path d="M9.5 7V4.5h5V7"/><path d="M10 11v6M14 11v6"/>',
    restore: '<path d="M12 15V3.5"/><path d="M8 7.5l4-4 4 4"/><path d="M5 13v6a2 2 0 002 2h10a2 2 0 002-2v-6"/>',
    eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>',
    hourglass:
      '<path d="M6.5 3h11M6.5 21h11"/><path d="M7.5 3c0 4.5 4.5 5.8 4.5 9s-4.5 4.5-4.5 9"/><path d="M16.5 3c0 4.5-4.5 5.8-4.5 9s4.5 4.5 4.5 9"/>',
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3c2.6 2.5 3.8 5.6 3.8 9s-1.2 6.5-3.8 9c-2.6-2.5-3.8-5.6-3.8-9S9.4 5.5 12 3z"/>',
    key: '<circle cx="7.5" cy="15.5" r="4"/><path d="M10.5 12.5L20 3"/><path d="M16.5 6.5l3 3"/><path d="M14 9l2 2"/>',
    terminal: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9.5l3 2.5-3 2.5"/><path d="M12.5 15h4.5"/>',
    more: '<path d="M5 12h.01M12 12h.01M19 12h.01" stroke-width="3"/>',
    copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5.5 15H5a2 2 0 01-2-2V5a2 2 0 012-2h8a2 2 0 012 2v.5"/>',
    external: '<path d="M14 4h6v6"/><path d="M20 4l-9 9"/><path d="M18 14v4a2 2 0 01-2 2H6a2 2 0 01-2-2V8a2 2 0 012-2h4"/>',
    power: '<path d="M12 3v8.5"/><path d="M6.3 6.6a8 8 0 1011.4 0"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    minus: '<path d="M5 12h14"/>',
    square: '<rect x="5.5" y="5.5" width="13" height="13" rx="1"/>',
    bell: '<path d="M6 16.5V11a6 6 0 0112 0v5.5l1.8 1.8H4.2L6 16.5z"/><path d="M10 21h4"/>',
    bug:
      '<path d="M8 9a4 4 0 018 0v6.5a4 4 0 01-8 0V9z"/><path d="M4 10.5h4M16 10.5h4M4 16h4M16 16h4M9.5 4.5L11 6.5M14.5 4.5L13 6.5M12 11v8"/>',
    scan: '<path d="M4 8V5.5A1.5 1.5 0 015.5 4H8M16 4h2.5A1.5 1.5 0 0120 5.5V8M20 16v2.5a1.5 1.5 0 01-1.5 1.5H16M8 20H5.5A1.5 1.5 0 014 18.5V16"/><path d="M4 12h16"/>',
    user: '<circle cx="12" cy="8" r="4"/><path d="M4.5 21a7.5 7.5 0 0115 0"/>',
    drive: '<rect x="3" y="13" width="18" height="7" rx="2"/><path d="M3.5 13L6.5 5h11l3 8"/><path d="M17 16.5h.01" stroke-width="2.4"/>',
    monitor: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8.5 20h7M12 16v4"/>',
    window: '<rect x="3" y="4.5" width="18" height="15" rx="2"/><path d="M3 9h18"/><path d="M6 6.8h.01M8.5 6.8h.01" stroke-width="2"/>',
    grid: '<rect x="4" y="4" width="7" height="7" rx="1"/><rect x="13" y="4" width="7" height="7" rx="1"/><rect x="4" y="13" width="7" height="7" rx="1"/><rect x="13" y="13" width="7" height="7" rx="1"/>',
    download: '<path d="M12 4v11"/><path d="M7 10.5l5 5 5-5"/><path d="M5 20h14"/>',
    activity: '<path d="M3 12h4l2.5-6.5 5 13L17 12h4"/>',
    decoy: '<path d="M12 3l7.5 3v5.5c0 4.6-3.1 8.3-7.5 9.9-4.4-1.6-7.5-5.3-7.5-9.9V6L12 3z"/><circle cx="12" cy="11.5" r="3.2"/><path d="M12 11.5h.01" stroke-width="2.6"/>',
    branch: '<circle cx="6" cy="5.5" r="2"/><circle cx="6" cy="18.5" r="2"/><circle cx="18" cy="8.5" r="2"/><path d="M6 7.5v9M18 10.5c0 4-5 4.5-10.5 6.5"/>',
    command: '<path d="M9 6.5A2.5 2.5 0 106.5 9H9V6.5zM15 6.5A2.5 2.5 0 1117.5 9H15V6.5zM9 17.5A2.5 2.5 0 116.5 15H9v2.5zM15 17.5a2.5 2.5 0 102.5-2.5H15v2.5z"/><rect x="9" y="9" width="6" height="6"/>',
    menu: '<path d="M4 6.5h16M4 12h16M4 17.5h16"/>',
  };

  function icon(name, cls) {
    const body = P[name] || P.file;
    return (
      '<svg class="ico' + (cls ? " " + cls : "") + '" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
      'stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">' +
      body +
      "</svg>"
    );
  }

  window.BTA = window.BTA || {};
  window.BTA.icon = icon;
  window.BTA.iconNames = Object.keys(P);
})();
