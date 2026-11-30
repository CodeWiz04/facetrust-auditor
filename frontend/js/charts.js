/**
 * FaceTrust Auditor - Interactive Canvas Data Visualizers
 * High-DPI, GPU-accelerated technical biometric and forensic charts
 */

// Helper: Setup High-DPI canvas
function setupCanvas(canvas) {
  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.getBoundingClientRect();
  const width = rect.width || canvas.width || 400;
  const height = rect.height || canvas.height || 220;
  
  canvas.width = width * dpr;
  canvas.height = height * dpr;
  const ctx = canvas.getContext('2d');
  ctx.scale(dpr, dpr);
  return { ctx, width, height };
}

function pct(rate, digits = 1) {
  return `${(rate * 100).toFixed(digits)}%`;
}

function drawEmpty(ctx, width, height, text) {
  ctx.fillStyle = "#121722";
  ctx.fillRect(0, 0, width, height);
  ctx.fillStyle = "#64748B";
  ctx.font = "12px 'Plus Jakarta Sans', sans-serif";
  ctx.textAlign = "center";
  ctx.fillText(text, width / 2, height / 2);
}

/**
 * Chart 1: FAR and FRR against the threshold, drawn from the API's roc_curve points.
 * markers: { active: {threshold}, recommended: {threshold}, eer, eerThreshold }
 * The x axis spans the thresholds present in the curve (cosine thresholds may be negative).
 */
export function renderThresholdCurve(canvas, curve, markers = {}) {
  if (!canvas) return;
  const { ctx, width, height } = setupCanvas(canvas);
  if (!curve || curve.length < 2) {
    drawEmpty(ctx, width, height, "No curve data - run an evaluation.");
    return;
  }

  const padL = 45, padR = 25, padT = 30, padB = 34;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const tMin = Math.min(...curve.map(p => p.threshold));
  const tMax = Math.max(...curve.map(p => p.threshold));
  const span = tMax - tMin || 1;
  const tToX = (t) => padL + ((Math.max(tMin, Math.min(tMax, t)) - tMin) / span) * plotW;
  const rToY = (r) => padT + (1 - Math.max(0, Math.min(1, r))) * plotH;

  ctx.fillStyle = "#121722";
  ctx.fillRect(0, 0, width, height);

  // Grid + axis labels
  ctx.strokeStyle = "#1A2232";
  ctx.lineWidth = 1;
  ctx.font = "10px 'JetBrains Mono', monospace";
  ctx.fillStyle = "#64748B";
  ctx.beginPath();
  for (let i = 0; i <= 4; i++) {
    const y = padT + (plotH / 4) * i;
    ctx.moveTo(padL, y);
    ctx.lineTo(padL + plotW, y);
    ctx.textAlign = "right";
    ctx.fillText(`${100 - i * 25}%`, padL - 8, y + 3);
  }
  ctx.stroke();
  ctx.textAlign = "center";
  for (let i = 0; i <= 4; i++) {
    const t = tMin + (span / 4) * i;
    ctx.fillText(t.toFixed(2), padL + (plotW / 4) * i, height - padB + 14);
  }
  ctx.fillStyle = "#94A3B8";
  ctx.font = "10px 'Plus Jakarta Sans', sans-serif";
  ctx.fillText("Threshold (accept if cosine score >= threshold)", padL + plotW / 2, height - 6);

  const line = (key, color) => {
    ctx.beginPath();
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    curve.forEach((p, i) => {
      const x = tToX(p.threshold), y = rToY(p[key]);
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.stroke();
  };
  line("far", "#EF4444");
  line("frr", "#06B6D4");

  const vline = (t, color, label, row) => {
    if (t == null) return;
    const x = tToX(t);
    ctx.strokeStyle = color;
    ctx.lineWidth = 1.5;
    ctx.setLineDash([4, 4]);
    ctx.beginPath();
    ctx.moveTo(x, padT);
    ctx.lineTo(x, padT + plotH);
    ctx.stroke();
    ctx.setLineDash([]);
    ctx.fillStyle = color;
    ctx.font = "9px 'JetBrains Mono', monospace";
    ctx.textAlign = x > padL + plotW - 90 ? "right" : "left";
    ctx.fillText(`${label} ${t}`, x + (ctx.textAlign === "left" ? 4 : -4), padT + 10 + row * 11);
  };
  vline(markers.active?.threshold, "#F59E0B", "active", 0);
  vline(markers.recommended?.threshold, "#10B981", "recommended", 1);

  if (markers.eer != null && markers.eerThreshold != null) {
    const x = tToX(markers.eerThreshold), y = rToY(markers.eer);
    ctx.fillStyle = "#FDE68A";
    ctx.beginPath();
    ctx.arc(x, y, 4, 0, Math.PI * 2);
    ctx.fill();
    ctx.font = "9px 'JetBrains Mono', monospace";
    ctx.textAlign = "left";
    ctx.fillText(`EER ${pct(markers.eer, 2)}`, x + 7, y - 5);
  }

  // Legend
  ctx.font = "10px 'Plus Jakarta Sans', sans-serif";
  ctx.textAlign = "left";
  ctx.fillStyle = "#EF4444";
  ctx.fillRect(padL, 10, 10, 3);
  ctx.fillStyle = "#F1F5F9";
  ctx.fillText("FAR", padL + 14, 14);
  ctx.fillStyle = "#06B6D4";
  ctx.fillRect(padL + 50, 10, 10, 3);
  ctx.fillStyle = "#F1F5F9";
  ctx.fillText("FRR", padL + 64, 14);
}

/**
 * Chart 1b: DET curve (FRR against FAR, linear axes) from the same roc_curve points,
 * with the active and recommended operating points from the API.
 */
export function renderDetCurve(canvas, curve, markers = {}) {
  if (!canvas) return;
  const { ctx, width, height } = setupCanvas(canvas);
  if (!curve || curve.length < 2) {
    drawEmpty(ctx, width, height, "No curve data - run an evaluation.");
    return;
  }

  const padL = 45, padR = 20, padT = 24, padB = 34;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const xToPx = (v) => padL + Math.max(0, Math.min(1, v)) * plotW;
  const yToPx = (v) => padT + (1 - Math.max(0, Math.min(1, v))) * plotH;

  ctx.fillStyle = "#121722";
  ctx.fillRect(0, 0, width, height);
  ctx.strokeStyle = "#1A2232";
  ctx.lineWidth = 1;
  ctx.font = "10px 'JetBrains Mono', monospace";
  ctx.fillStyle = "#64748B";
  ctx.beginPath();
  for (let i = 0; i <= 4; i++) {
    const y = padT + (plotH / 4) * i;
    const x = padL + (plotW / 4) * i;
    ctx.moveTo(padL, y); ctx.lineTo(padL + plotW, y);
    ctx.moveTo(x, padT); ctx.lineTo(x, padT + plotH);
    ctx.textAlign = "right";
    ctx.fillText(`${100 - i * 25}%`, padL - 8, y + 3);
    ctx.textAlign = "center";
    ctx.fillText(`${i * 25}%`, x, height - padB + 14);
  }
  ctx.stroke();
  ctx.fillStyle = "#94A3B8";
  ctx.font = "10px 'Plus Jakarta Sans', sans-serif";
  ctx.textAlign = "center";
  ctx.fillText("FAR (false accept rate)", padL + plotW / 2, height - 6);
  ctx.save();
  ctx.translate(11, padT + plotH / 2);
  ctx.rotate(-Math.PI / 2);
  ctx.fillText("FRR", 0, 0);
  ctx.restore();

  ctx.beginPath();
  ctx.strokeStyle = "#8B5CF6";
  ctx.lineWidth = 2;
  [...curve].sort((a, b) => a.far - b.far).forEach((p, i) => {
    const x = xToPx(p.far), y = yToPx(p.frr);
    if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
  });
  ctx.stroke();

  const point = (op, color, label, row) => {
    if (!op) return;
    const x = xToPx(op.far), y = yToPx(op.frr);
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.arc(x, y, 4.5, 0, Math.PI * 2);
    ctx.fill();
    ctx.font = "9px 'JetBrains Mono', monospace";
    ctx.textAlign = "left";
    ctx.fillText(`${label} (θ=${op.threshold})`, padL + plotW - 150, padT + 10 + row * 12);
    ctx.fillRect(padL + plotW - 160, padT + 6 + row * 12, 6, 6);
  };
  point(markers.active, "#F59E0B", "active", 0);
  point(markers.recommended, "#10B981", "recommended", 1);
}

// Chart 2: 128-d Biometric Embedding Vector Heatmap (8x16 matrix)
export function renderVectorHeatmap(canvas, vector) {
  if (!canvas || !vector || vector.length === 0) return;
  const { ctx, width, height } = setupCanvas(canvas);
  
  const cols = 16;
  const rows = 8;
  const cellW = width / cols;
  const cellH = height / rows;
  
  ctx.clearRect(0, 0, width, height);
  
  for (let r = 0; r < rows; r++) {
    for (let c = 0; c < cols; c++) {
      const idx = r * cols + c;
      const val = vector[idx] !== undefined ? vector[idx] : 0;
      
      // Color map: negative = deep indigo/cyan, positive = warm bronze/amber
      let rCol, gCol, bCol;
      if (val >= 0) {
        const intensity = Math.min(1.0, val * 3.5);
        rCol = Math.round(18 + intensity * (245 - 18));
        gCol = Math.round(23 + intensity * (158 - 23));
        bCol = Math.round(34 + intensity * (11 - 34));
      } else {
        const intensity = Math.min(1.0, Math.abs(val) * 3.5);
        rCol = Math.round(18 + intensity * (6 - 18));
        gCol = Math.round(23 + intensity * (182 - 23));
        bCol = Math.round(34 + intensity * (212 - 34));
      }
      
      ctx.fillStyle = `rgb(${rCol}, ${gCol}, ${bCol})`;
      ctx.fillRect(c * cellW + 1, r * cellH + 1, cellW - 2, cellH - 2);
    }
  }
}

// Chart 3: Subgroup Bias & Disparity Horizontal Bar Chart
/**
 * Chart 3: per-group FRR with its 95% interval, straight from the subgroup audit response.
 * groups: [{ group, frr, frr_ci95, status }] - suppressed groups must be filtered out by the caller.
 * flaggedGroups: Set of group names the server named as the worst group of a CONFIRMED disparity.
 */
export function renderDisparityChart(canvas, groups, flaggedGroups = new Set()) {
  if (!canvas) return;
  const { ctx, width, height } = setupCanvas(canvas);
  const rated = (groups || []).filter(g => g.frr != null);
  if (rated.length === 0) {
    drawEmpty(ctx, width, height, "No group has a reportable FRR in this run.");
    return;
  }

  const padL = 150, padR = 90, padT = 16, padB = 26;
  const plotW = width - padL - padR;
  const rowH = Math.min(28, (height - padT - padB) / rated.length);
  const barH = Math.max(6, rowH * 0.55);
  const maxVal = Math.max(0.01, ...rated.map(g => (g.frr_ci95 ? g.frr_ci95[1] : g.frr)));
  const xOf = (v) => padL + (Math.max(0, v) / maxVal) * plotW;

  ctx.fillStyle = "#121722";
  ctx.fillRect(0, 0, width, height);
  ctx.strokeStyle = "#1A2232";
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.font = "9px 'JetBrains Mono', monospace";
  ctx.fillStyle = "#64748B";
  ctx.textAlign = "center";
  for (let i = 0; i <= 4; i++) {
    const x = padL + (plotW / 4) * i;
    ctx.moveTo(x, padT);
    ctx.lineTo(x, height - padB);
    ctx.fillText(pct((maxVal / 4) * i), x, height - padB + 14);
  }
  ctx.stroke();

  rated.forEach((g, idx) => {
    const yMid = padT + idx * rowH + rowH / 2;
    const flagged = flaggedGroups.has(g.group);
    const low = g.status === "low_sample";

    ctx.fillStyle = flagged ? "#FCA5A5" : low ? "#F59E0B" : "#F1F5F9";
    ctx.font = "11px 'Plus Jakarta Sans', sans-serif";
    ctx.textAlign = "right";
    const label = g.group.length > 22 ? `${g.group.slice(0, 21)}…` : g.group;
    ctx.fillText(low ? `${label} (low N)` : label, padL - 8, yMid + 4);

    ctx.fillStyle = flagged ? "#EF4444" : low ? "#F59E0B" : "#06B6D4";
    ctx.beginPath();
    ctx.roundRect(padL, yMid - barH / 2, Math.max(2, xOf(g.frr) - padL), barH, 3);
    ctx.fill();

    if (g.frr_ci95) {
      const [lo, hi] = g.frr_ci95;
      ctx.strokeStyle = "#E2E8F0";
      ctx.lineWidth = 1.2;
      ctx.beginPath();
      ctx.moveTo(xOf(lo), yMid); ctx.lineTo(xOf(hi), yMid);
      ctx.moveTo(xOf(lo), yMid - 4); ctx.lineTo(xOf(lo), yMid + 4);
      ctx.moveTo(xOf(hi), yMid - 4); ctx.lineTo(xOf(hi), yMid + 4);
      ctx.stroke();
    }

    ctx.fillStyle = "#F1F5F9";
    ctx.font = "10px 'JetBrains Mono', monospace";
    ctx.textAlign = "left";
    ctx.fillText(`FRR ${pct(g.frr, 2)}`, padL + plotW + 8, yMid + 4);
  });
}

// Chart 4: Forensic Presentation Attack Detection Cues Gauge
export function renderLivenessMeters(containerEl, cueDetails) {
  if (!containerEl || !cueDetails) return;
  
  const cues = [
    { key: "blur", title: "Laplacian Blur Variance", val: cueDetails.blur.value, thresh: `>= ${cueDetails.blur.threshold}`, passed: cueDetails.blur.passed, unit: "var", desc: "Defocus / Print scan blurring" },
    { key: "hf", title: "FFT High-Frequency Ratio", val: (cueDetails.hf.value).toFixed(3), thresh: `<= ${cueDetails.hf.threshold}`, passed: cueDetails.hf.passed, unit: "ratio", desc: "Screen moire / dot grid" },
    { key: "glare", title: "Specular Glare Reflection", val: `${(cueDetails.glare.value * 100).toFixed(2)}%`, thresh: `<= ${(cueDetails.glare.threshold * 100).toFixed(1)}%`, passed: cueDetails.glare.passed, unit: "glare", desc: "Photo paper / monitor glare" },
    { key: "brightness", title: "Luminance Balance", val: cueDetails.brightness.value.toFixed(1), thresh: `[${cueDetails.brightness.min}, ${cueDetails.brightness.max}]`, passed: cueDetails.brightness.passed, unit: "lum", desc: "Exposure bounds check" }
  ];
  
  containerEl.innerHTML = cues.map(c => `
    <div style="background: #171E2C; border: 1px solid ${c.passed ? '#243046' : 'rgba(239, 68, 68, 0.4)'}; border-radius: 8px; padding: 12px; margin-bottom: 8px;">
      <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
        <span style="font-weight: 600; font-size: 12px; color: ${c.passed ? '#F1F5F9' : '#FCA5A5'};">${c.title}</span>
        <span class="badge ${c.passed ? 'badge-success' : 'badge-danger'}">${c.passed ? 'PASS' : 'FLAGGED'}</span>
      </div>
      <div style="display: flex; justify-content: space-between; font-family: var(--font-mono); font-size: 11px; color: #94A3B8; margin-bottom: 4px;">
        <span>Measured: <strong style="color: ${c.passed ? '#10B981' : '#EF4444'};">${c.val}</strong></span>
        <span>Required: ${c.thresh}</span>
      </div>
      <div style="font-size: 11px; color: #64748B;">${c.desc}</div>
    </div>
  `).join('');
}
