/* charts.js  -  medidor de saturacion y sparklines, dibujados a mano. */
window.Charts = (() => {
  const PHOS = "#3ff2c5", LIME = "#b6ff3c", AMBER = "#ffb454", RED = "#ff5d62", ICE = "#6ea8ff";
  const TRACK = "rgba(120,200,170,0.12)";

  function fit(canvas, hHint, clear = true) {
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    // Las dimensiones internas son píxeles físicos. Reutilizarlas como CSS al
    // ocultar un canvas multiplicaba su memoria por DPR en cada actualización.
    if (rect.width <= 0 || rect.height <= 0) return null;
    const w = rect.width;
    const h = hHint || rect.height;
    const bw = Math.round(w * dpr), bh = Math.round(h * dpr);
    if (canvas.width !== bw || canvas.height !== bh) { canvas.width = bw; canvas.height = bh; }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    if (clear) ctx.clearRect(0, 0, w, h);
    return { ctx, w, h };
  }

  function levelColor(v) { return v >= 70 ? RED : v >= 40 ? AMBER : PHOS; }

  function gauge(canvas, value) {
    const fitted = fit(canvas);
    if (!fitted) return;
    const { ctx, w, h } = fitted;
    const cx = w / 2, cy = h * 0.92, r = Math.min(w * 0.42, h * 0.82);
    const A0 = Math.PI, A1 = 2 * Math.PI;
    const frac = Math.max(0, Math.min(1, value / 100));

    // Track base
    ctx.lineCap = "round";
    ctx.lineWidth = 13;
    ctx.strokeStyle = TRACK;
    ctx.beginPath(); ctx.arc(cx, cy, r, A0, A1); ctx.stroke();

    // Guia de zonas (muy tenue)
    const zones = [[0, 0.4, PHOS], [0.4, 0.7, AMBER], [0.7, 1, RED]];
    ctx.lineWidth = 3;
    for (const [s, e, c] of zones) {
      ctx.strokeStyle = c; ctx.globalAlpha = 0.22;
      ctx.beginPath(); ctx.arc(cx, cy, r + 12, A0 + s * Math.PI, A0 + e * Math.PI); ctx.stroke();
    }
    ctx.globalAlpha = 1;

    // Ticks
    for (let i = 0; i <= 10; i++) {
      const a = A0 + (i / 10) * Math.PI;
      const inner = r - 11, outer = r - 4;
      ctx.strokeStyle = i / 10 <= frac ? levelColor(value) : "rgba(120,200,170,0.18)";
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.moveTo(cx + Math.cos(a) * inner, cy + Math.sin(a) * inner);
      ctx.lineTo(cx + Math.cos(a) * outer, cy + Math.sin(a) * outer);
      ctx.stroke();
    }

    // Arco activo con glow
    const col = levelColor(value);
    ctx.lineWidth = 13; ctx.lineCap = "round";
    ctx.strokeStyle = col; ctx.shadowColor = col; ctx.shadowBlur = 16;
    ctx.beginPath(); ctx.arc(cx, cy, r, A0, A0 + frac * Math.PI); ctx.stroke();
    ctx.shadowBlur = 0;
  }

  function _series(canvas, list, color, opts = {}) {
    const fitted = fit(canvas, undefined, opts.clear !== false);
    if (!fitted) return;
    const { ctx, w, h } = fitted;
    const data = (list || []).slice(-90);
    if (data.length < 2) return { ctx, w, h };
    const pad = 4;
    const max = opts.max != null ? opts.max : Math.max(...data, 1e-9) * 1.15;
    const min = opts.min != null ? opts.min : 0;
    const span = (max - min) || 1;
    const X = i => (i / (data.length - 1)) * w;
    const Y = v => h - pad - ((v - min) / span) * (h - pad * 2);

    ctx.beginPath();
    data.forEach((v, i) => { const x = X(i), y = Y(v); i ? ctx.lineTo(x, y) : ctx.moveTo(x, y); });
    if (opts.fill !== false) {
      const grad = ctx.createLinearGradient(0, 0, 0, h);
      grad.addColorStop(0, color + "55"); grad.addColorStop(1, color + "00");
      ctx.save(); ctx.lineTo(w, h); ctx.lineTo(0, h); ctx.closePath();
      ctx.fillStyle = grad; ctx.fill(); ctx.restore();
    }
    ctx.beginPath();
    data.forEach((v, i) => { const x = X(i), y = Y(v); i ? ctx.lineTo(x, y) : ctx.moveTo(x, y); });
    ctx.strokeStyle = color; ctx.lineWidth = 1.6; ctx.lineJoin = "round";
    ctx.shadowColor = color; ctx.shadowBlur = 6; ctx.stroke(); ctx.shadowBlur = 0;

    // punto cabeza
    const lx = X(data.length - 1), ly = Y(data[data.length - 1]);
    ctx.fillStyle = color; ctx.beginPath(); ctx.arc(lx, ly, 2.4, 0, 7); ctx.fill();
    return { ctx, w, h };
  }

  function spark(canvas, list, color, opts) { _series(canvas, list, color, opts); }

  function dualSpark(canvas, down, up) {
    const max = Math.max(1e-9, ...(down || []), ...(up || [])) * 1.15;
    _series(canvas, down, PHOS, { max, fill: true });
    _series(canvas, up, ICE, { max, fill: false, clear: false });
  }

  return { gauge, spark, dualSpark, levelColor, COLORS: { PHOS, LIME, AMBER, RED, ICE } };
})();
