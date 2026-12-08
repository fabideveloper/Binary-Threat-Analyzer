// The splash window: BTA's coloured ASCII portrait on a transparent, borderless window.
// The main window loads hidden and reports progress; once it's ready (and the intro has
// played), this window shows it and peels the portrait away.
(function () {
  "use strict";
  const T = window.__TAURI__;
  const ART = window.BTA_SPLASH_ART;
  const canvas = document.getElementById("art");
  const statusEl = document.getElementById("status");
  const text = document.getElementById("text");
  const root = document.querySelector(".splash");
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const ctx = canvas.getContext("2d");
  const GLYPHS = "01<>/\\|{}[]#%*+=-:;$@&";
  const ACCENT = "#6cb6ff";
  const MIN_MS = 2600;
  const OUT_S = 0.9;
  const { cols, rows, chars } = ART;
  const colors = Array.from({ length: cols * rows }, (_, i) => "#" + ART.colors.substr(i * 6, 6));

  const VW = innerWidth, VH = innerHeight;
  const cw = Math.max(2.4, Math.min((VW * 0.6) / cols, (VH * 0.58) / (2 * rows)));
  const ch = cw * 2;
  const W = cols * cw, H = rows * ch;
  const ox = (VW - W) / 2, oy = Math.max(8, (VH - H) / 2 - 30);
  text.style.top = `${oy + H + 16}px`;
  const dpr = window.devicePixelRatio || 1;
  const font = `${(ch * 0.92).toFixed(2)}px "Cascadia Mono", Consolas, monospace`;
  const surface = (c, w, h) => {
    c.width = Math.round(w * dpr);
    c.height = Math.round(h * dpr);
    const x = c.getContext("2d");
    x.scale(dpr, dpr);
    x.font = font;
    x.textBaseline = "top";
    return x;
  };
  canvas.style.width = `${VW}px`;
  canvas.style.height = `${VH}px`;
  surface(canvas, VW, VH);
  const layer = document.createElement("canvas");
  const lctx = surface(layer, W, H);
  const fx = document.createElement("canvas");
  const fctx = surface(fx, W, H);

  // Particles start inside the circle that fits the window, so none is ever clipped by
  // an edge, and they spiral in rather than flying straight.
  const cells = [];
  const cx = ox + W / 2, cy = oy + H / 2;
  const reach = Math.min(VW, VH) / 2 - ch;
  const swirl = 1.5 + Math.random() * 0.4;
  for (let i = 0; i < chars.length; i++) {
    if (chars[i] === " ") continue;
    const r = Math.floor(i / cols), c = i % cols;
    const tx = c * cw, ty = r * ch;
    const angle = Math.random() * Math.PI * 2;
    const dist = reach * (0.72 + Math.random() * 0.28);
    const sx = cx + Math.cos(angle) * dist, sy = cy + Math.sin(angle) * dist;
    const fromCenter = Math.hypot((ox + tx - cx) / W, (oy + ty - cy) / H) / 0.71;
    const delay = fromCenter * 0.5 + Math.random() * 0.22;
    const dur = 0.7 + Math.random() * 0.35;
    cells.push({ i, tx, ty, vx: sx - (ox + tx), vy: sy - (oy + ty), turn: swirl * (0.85 + Math.random() * 0.3), delay, arrive: delay + dur, dur, seed: (i * 2654435761) >>> 0 });
  }
  const order = cells.slice().sort((a, b) => a.arrive - b.arrive);
  const ease = (p) => 1 - Math.pow(1 - p, 3);
  const glyph = (seed, t) => GLYPHS[(seed + Math.floor(t * 12)) % GLYPHS.length];

  let landedCount = 0;
  const flashes = [];
  const twinkles = [];
  const t0 = performance.now();
  let phase = reduce ? "idle" : "in";
  let outAt = 0, raf = 0;

  function land(cell, t) {
    lctx.fillStyle = colors[cell.i];
    lctx.fillText(chars[cell.i], cell.tx, cell.ty);
    if (t !== null) flashes.push({ cell, at: t });
  }

  if (reduce) for (const cell of cells) land(cell, null);

  function drawPortrait(t) {
    fctx.clearRect(0, 0, W, H);
    fctx.drawImage(layer, 0, 0, W, H);
    if (!reduce) {
      const p = (t % 3.2) / 3.2;
      const x = -W * 0.6 + p * W * 2.2;
      const g = fctx.createLinearGradient(x - W * 0.16, 0, x + W * 0.16, H * 0.3);
      g.addColorStop(0, "rgba(255,255,255,0)");
      g.addColorStop(0.5, "rgba(255,255,255,0.42)");
      g.addColorStop(1, "rgba(255,255,255,0)");
      fctx.save();
      fctx.globalCompositeOperation = "source-atop";
      fctx.fillStyle = g;
      fctx.fillRect(0, 0, W, H);
      fctx.restore();
    }
    ctx.save();
    ctx.filter = "blur(6px)";
    ctx.globalAlpha = reduce ? 0.35 : 0.3 + 0.12 * Math.sin(t * 2.2);
    ctx.drawImage(fx, ox, oy, W, H);
    ctx.restore();
    ctx.save();
    ctx.shadowColor = "rgba(0,0,0,0.65)";
    ctx.shadowBlur = 3;
    ctx.drawImage(fx, ox, oy, W, H);
    ctx.restore();
  }

  function assemble(t) {
    while (landedCount < order.length && order[landedCount].arrive <= t) land(order[landedCount++], t);
    drawPortrait(t);
    ctx.fillStyle = ACCENT;
    for (let k = landedCount; k < order.length; k++) {
      const cell = order[k];
      if (t < cell.delay) continue;
      const p = Math.min(1, (t - cell.delay) / cell.dur);
      const left = 1 - ease(p);
      const a = cell.turn * left;
      const cos = Math.cos(a), sin = Math.sin(a);
      ctx.globalAlpha = Math.min(1, p * 2.2) * 0.9;
      ctx.fillText(p > 0.82 ? chars[cell.i] : glyph(cell.seed, t), ox + cell.tx + (cell.vx * cos - cell.vy * sin) * left, oy + cell.ty + (cell.vx * sin + cell.vy * cos) * left);
    }
    ctx.fillStyle = "#ffffff";
    for (let k = flashes.length - 1; k >= 0; k--) {
      const f = flashes[k];
      const a = 1 - (t - f.at) / 0.18;
      if (a <= 0) { flashes.splice(k, 1); continue; }
      ctx.globalAlpha = a;
      ctx.fillText(chars[f.cell.i], ox + f.cell.tx, oy + f.cell.ty);
    }
    ctx.globalAlpha = 1;
    return landedCount < order.length || flashes.length > 0;
  }

  function idle(t) {
    drawPortrait(t);
    if (reduce) return;
    if (Math.random() < 0.18) twinkles.push({ cell: cells[(Math.random() * cells.length) | 0], at: t });
    ctx.fillStyle = "#ffffff";
    for (let k = twinkles.length - 1; k >= 0; k--) {
      const w = twinkles[k];
      const a = 1 - (t - w.at) / 0.5;
      if (a <= 0) { twinkles.splice(k, 1); continue; }
      ctx.globalAlpha = Math.sin(a * Math.PI) * 0.9;
      ctx.fillText(chars[w.cell.i], ox + w.cell.tx, oy + w.cell.ty);
    }
    ctx.globalAlpha = 1;
  }

  function peel(t) {
    const local = t - outAt;
    let alive = false;
    for (let r = 0; r < rows; r++) {
      const start = (r / rows) * 0.35;
      const p = Math.min(1, Math.max(0, (local - start) / (OUT_S - 0.35)));
      if (p >= 1) continue;
      alive = true;
      const e = ease(p);
      ctx.globalAlpha = 1 - e;
      const y = r * ch;
      const lift = e * ch * 5;
      const spread = 1 + e * 0.25;
      ctx.drawImage(layer, 0, y * dpr, W * dpr, ch * dpr, ox + (W - W * spread) / 2, oy + y - lift, W * spread, ch);
    }
    ctx.globalAlpha = 1;
    return alive;
  }

  function frame(now) {
    const t = (now - t0) / 1000;
    ctx.clearRect(0, 0, VW, VH);
    if (phase === "in" && !assemble(t)) phase = "idle";
    if (phase === "idle") idle(t);
    if (phase === "out" && !peel(t)) {
      if (T) T.core.invoke("close_splash");
      return;
    }
    raf = requestAnimationFrame(frame);
  }
  raf = requestAnimationFrame(frame);

  let ready = false, leaving = false;
  function setStatus(text) {
    if (!leaving && text) statusEl.textContent = text;
  }
  function leave() {
    if (!ready || leaving) return;
    leaving = true;
    setTimeout(() => {
      if (T) T.core.invoke("show_main");
      if (reduce) {
        cancelAnimationFrame(raf);
        if (T) T.core.invoke("close_splash");
        return;
      }
      while (landedCount < order.length) land(order[landedCount++], null);
      root.classList.add("leaving");
      phase = "out";
      outAt = (performance.now() - t0) / 1000;
    }, reduce ? 0 : Math.max(0, MIN_MS - (performance.now() - t0)));
  }
  const markReady = () => {
    ready = true;
    leave();
  };

  if (T) {
    T.event.listen("bta-status", (e) => setStatus(e.payload));
    T.event.listen("bta-ready", markReady);
    T.core.invoke("boot_state").then((s) => {
      setStatus(s.status);
      if (s.ready) markReady();
    });
  }
  setTimeout(markReady, 15000);
})();
