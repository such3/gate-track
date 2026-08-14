"use strict";

/* ==========================================================================
   Crypto -- must match websync.py exactly:
     key = PBKDF2-HMAC-SHA256(password, salt, iterations) -> 32 bytes
     file = 12-byte nonce || AES-256-GCM(ciphertext + 16-byte tag)
   ========================================================================== */

function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function deriveKey(password, saltB64, iterations) {
  const enc = new TextEncoder();
  const salt = base64ToBytes(saltB64);
  const baseKey = await crypto.subtle.importKey(
    "raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
}

async function decryptBuffer(key, buf) {
  const bytes = new Uint8Array(buf);
  const nonce = bytes.slice(0, 12);
  const ciphertext = bytes.slice(12);
  return crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, key, ciphertext);
}

/* ==========================================================================
   App state
   ========================================================================== */

const STATE = {
  key: null,
  manifest: null,
  filters: { chapter: "", levels: new Set(["L1", "L2", "L3", "NONE"]), search: "" },
  filteredQuestions: [],
  questionsShown: 0,
  pageSize: 60,
  imageCache: new Map(), // image_key -> object URL
};

const LEVEL_LABEL = { L1: "L1", L2: "L2", L3: "L3", NONE: "\u2014" };

/* ==========================================================================
   Unlock flow
   ========================================================================== */

const lockForm = document.getElementById("lock-form");
const lockPassword = document.getElementById("lock-password");
const lockError = document.getElementById("lock-error");
const lockLoading = document.getElementById("lock-loading");
const lockSubmit = document.getElementById("lock-submit");
const lockScreen = document.getElementById("lock-screen");
const appShell = document.getElementById("app-shell");

lockForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const password = lockPassword.value;
  if (!password) return;

  lockError.hidden = true;
  lockLoading.hidden = false;
  lockSubmit.disabled = true;

  try {
    const saltResp = await fetch("data/salt.json", { cache: "no-store" });
    if (!saltResp.ok) {
      throw new Error("No data has been synced yet \u2014 run a sync from the desktop app first.");
    }
    const saltInfo = await saltResp.json();
    const key = await deriveKey(password, saltInfo.salt_b64, saltInfo.iterations);

    const manifestResp = await fetch("data/manifest.json.enc", { cache: "no-store" });
    if (!manifestResp.ok) {
      throw new Error("No data has been synced yet \u2014 run a sync from the desktop app first.");
    }
    const buf = await manifestResp.arrayBuffer();

    let plainBuf;
    try {
      plainBuf = await decryptBuffer(key, buf);
    } catch (err) {
      throw new Error("Wrong passphrase.");
    }

    const manifest = JSON.parse(new TextDecoder().decode(plainBuf));

    STATE.key = key;
    STATE.manifest = manifest;
    lockScreen.hidden = true;
    appShell.hidden = false;
    lockPassword.value = "";

    renderAll();
  } catch (err) {
    lockError.textContent = err.message || "Something went wrong.";
    lockError.hidden = false;
  } finally {
    lockLoading.hidden = true;
    lockSubmit.disabled = false;
  }
});

document.getElementById("lock-again").addEventListener("click", () => {
  STATE.key = null;
  STATE.manifest = null;
  for (const url of STATE.imageCache.values()) URL.revokeObjectURL(url);
  STATE.imageCache.clear();
  appShell.hidden = true;
  lockScreen.hidden = false;
});

/* ==========================================================================
   Tabs
   ========================================================================== */

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
  });
});

/* ==========================================================================
   Render: top bar
   ========================================================================== */

function renderAll() {
  const m = STATE.manifest;
  document.getElementById("site-title").textContent = m.site_title || "GATE Progress";
  const genDate = new Date(m.generated_at);
  document.getElementById("site-meta").textContent =
    `${m.totals.total} questions across ${m.sources.length} volume(s) \u00b7 ` +
    `synced ${genDate.toLocaleString()}`;
  document.getElementById("foot-note").textContent =
    "Everything on this page is decrypted locally in your browser.";

  renderOverview();
  renderSubjects();
  renderActivity();
  populateChapterFilter();
  applyQuestionFilters();
}

/* ==========================================================================
   Overview tab
   ========================================================================== */

function renderOverview() {
  const t = STATE.manifest.totals;
  const cards = [
    ["Total", t.total, ""],
    ["L1 \u00b7 Easy", t.L1, "l1"],
    ["L2 \u00b7 Forgot something", t.L2, "l2"],
    ["L3 \u00b7 Didn't understand", t.L3, "l3"],
    ["Not attempted", t.NONE, ""],
  ];
  const grid = document.getElementById("overview-cards");
  grid.innerHTML = cards.map(([label, num, cls]) => `
    <div class="stat-card">
      <div class="num" style="${cls ? `color:var(--${cls})` : ""}">${num}</div>
      <div class="label">${label}</div>
    </div>
  `).join("");

  const volWrap = document.getElementById("overview-volumes");
  volWrap.innerHTML = STATE.manifest.sources.map((s) => `
    <div class="volume-row">
      <span class="name">${escapeHtml(s.label || s.filename)}</span>
      <span class="counts">L1 ${s.stats.L1} &middot; L2 ${s.stats.L2} &middot; L3 ${s.stats.L3} &middot; ${s.stats.NONE} left</span>
    </div>
  `).join("") || `<p class="muted small">No volumes synced yet.</p>`;
}

/* ==========================================================================
   Subjects tab
   ========================================================================== */

function renderSubjects() {
  const worstFirst = document.getElementById("subjects-worst-first").checked;
  const byChapter = STATE.manifest.by_chapter || {};
  let subjects = Object.keys(byChapter);

  subjects.sort((a, b) => {
    if (worstFirst) {
      const sa = byChapter[a], sb = byChapter[b];
      const wa = (sa.L3 || 0) * 3 + (sa.L2 || 0);
      const wb = (sb.L3 || 0) * 3 + (sb.L2 || 0);
      if (wb !== wa) return wb - wa;
    }
    return a.localeCompare(b);
  });

  const list = document.getElementById("subjects-list");
  list.innerHTML = subjects.map((name) => {
    const s = byChapter[name];
    const total = s.total || 1;
    const pct = (n) => (100 * (n || 0) / total).toFixed(2);
    return `
      <div class="subject-row" data-subject="${escapeAttr(name)}">
        <div class="subject-top">
          <span class="subject-name">${escapeHtml(name)}</span>
          <span class="subject-counts">L1 ${s.L1||0} &middot; L2 ${s.L2||0} &middot; L3 ${s.L3||0} &middot; ${s.NONE||0} left &middot; ${total} total</span>
        </div>
        <div class="bar-track">
          <div class="bar-seg l1" style="width:${pct(s.L1)}%"></div>
          <div class="bar-seg l2" style="width:${pct(s.L2)}%"></div>
          <div class="bar-seg l3" style="width:${pct(s.L3)}%"></div>
        </div>
      </div>
    `;
  }).join("") || `<p class="muted small">No data yet.</p>`;

  list.querySelectorAll(".subject-row").forEach((row) => {
    row.addEventListener("click", () => {
      const subject = row.dataset.subject;
      document.querySelector('.tab-btn[data-tab="questions"]').click();
      document.getElementById("q-chapter").value = subject;
      STATE.filters.chapter = subject;
      applyQuestionFilters();
    });
  });
}

document.getElementById("subjects-worst-first").addEventListener("change", renderSubjects);

/* ==========================================================================
   Activity tab (streaks + heatmap + day table)
   ========================================================================== */

function heatColor(count) {
  if (count <= 0) return "#232833";
  if (count <= 1) return "#274a8f";
  if (count <= 3) return "#3563c9";
  if (count <= 6) return "#5b7fff";
  return "#9db4ff";
}

function renderActivity() {
  const s = STATE.manifest.streaks;
  const cards = [
    ["Current streak", `${s.current} day${s.current !== 1 ? "s" : ""}`],
    ["Longest streak", `${s.longest} day${s.longest !== 1 ? "s" : ""}`],
    ["Active days", s.active_days],
    ["Questions marked", s.total_marked],
  ];
  document.getElementById("activity-cards").innerHTML = cards.map(([label, num]) => `
    <div class="stat-card">
      <div class="num">${num}</div>
      <div class="label">${label}</div>
    </div>
  `).join("");

  const byDate = {};
  for (const d of STATE.manifest.activity) byDate[d.date] = d.total;
  drawHeatmap(byDate);

  const tbody = document.getElementById("activity-table-body");
  const rows = [...STATE.manifest.activity].sort((a, b) => (a.date < b.date ? 1 : -1));
  tbody.innerHTML = rows.map((d) => `
    <tr><td>${d.date}</td><td>${d.total}</td><td>${d.L1}</td><td>${d.L2}</td><td>${d.L3}</td></tr>
  `).join("") || `<tr><td colspan="5" class="muted">No activity yet.</td></tr>`;
}

function drawHeatmap(byDate) {
  const svg = document.getElementById("heatmap-svg");
  const hint = document.getElementById("heatmap-hint");
  svg.innerHTML = "";

  const weeks = 18;
  const cell = 14, gap = 3;
  const x0 = 30, y0 = 16;

  const today = new Date();
  today.setHours(0, 0, 0, 0);
  const start = new Date(today);
  start.setDate(start.getDate() - (weeks * 7 - 1));
  const dow = (start.getDay() + 6) % 7; // Monday = 0
  start.setDate(start.getDate() - dow);

  const dayLabels = ["Mon", "", "Wed", "", "Fri", "", ""];
  dayLabels.forEach((lbl, row) => {
    if (!lbl) return;
    const t = document.createElementNS("http://www.w3.org/2000/svg", "text");
    t.setAttribute("x", x0 - 6);
    t.setAttribute("y", y0 + row * (cell + gap) + cell * 0.75);
    t.setAttribute("text-anchor", "end");
    t.setAttribute("class", "hm-label");
    t.textContent = lbl;
    svg.appendChild(t);
  });

  let lastMonth = null;
  let d = new Date(start);
  let col = 0;
  const monthNames = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];

  while (d <= today) {
    if (d.getMonth() !== lastMonth) {
      const t = document.createElementNS("http://www.w3.org/2000/svg", "text");
      t.setAttribute("x", x0 + col * (cell + gap));
      t.setAttribute("y", y0 - 6);
      t.setAttribute("class", "hm-label");
      t.textContent = monthNames[d.getMonth()];
      svg.appendChild(t);
      lastMonth = d.getMonth();
    }
    for (let row = 0; row < 7; row++) {
      const cur = new Date(d);
      cur.setDate(cur.getDate() + row);
      if (cur > today) break;
      const iso = cur.toISOString().slice(0, 10);
      const count = byDate[iso] || 0;
      const rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
      rect.setAttribute("x", x0 + col * (cell + gap));
      rect.setAttribute("y", y0 + row * (cell + gap));
      rect.setAttribute("width", cell);
      rect.setAttribute("height", cell);
      rect.setAttribute("rx", 2);
      rect.setAttribute("fill", heatColor(count));
      rect.setAttribute("class", "hm-cell");
      rect.addEventListener("mouseenter", () => {
        const dateStr = cur.toLocaleDateString(undefined, { weekday: "short", day: "2-digit", month: "short", year: "numeric" });
        hint.textContent = `${dateStr}: ${count} question(s) marked`;
      });
      svg.appendChild(rect);
    }
    d.setDate(d.getDate() + 7);
    col++;
  }

  svg.setAttribute("viewBox", `0 0 ${x0 + col * (cell + gap) + 10} 140`);
}

/* ==========================================================================
   Questions tab
   ========================================================================== */

function populateChapterFilter() {
  const select = document.getElementById("q-chapter");
  const chapters = Object.keys(STATE.manifest.by_chapter || {}).sort();
  select.innerHTML = `<option value="">All subjects</option>` +
    chapters.map((c) => `<option value="${escapeAttr(c)}">${escapeHtml(c)}</option>`).join("");
}

document.getElementById("q-search").addEventListener("input", (e) => {
  STATE.filters.search = e.target.value.trim().toLowerCase();
  applyQuestionFilters();
});
document.getElementById("q-chapter").addEventListener("change", (e) => {
  STATE.filters.chapter = e.target.value;
  applyQuestionFilters();
});
document.querySelectorAll("#q-levels input").forEach((cb) => {
  cb.addEventListener("change", () => {
    const set = new Set();
    document.querySelectorAll("#q-levels input:checked").forEach((c) => set.add(c.value));
    STATE.filters.levels = set;
    applyQuestionFilters();
  });
});
document.getElementById("q-load-more").addEventListener("click", () => {
  STATE.questionsShown += STATE.pageSize;
  renderQuestionList();
});

function applyQuestionFilters() {
  const { chapter, levels, search } = STATE.filters;
  const all = STATE.manifest.questions || [];
  STATE.filteredQuestions = all.filter((q) => {
    if (chapter && q.chapter_name !== chapter) return false;
    const level = q.level || "NONE";
    if (!levels.has(level)) return false;
    if (search) {
      const hay = `${q.question_id} ${q.title || ""}`.toLowerCase();
      if (!hay.includes(search)) return false;
    }
    return true;
  });
  STATE.filteredQuestions.sort((a, b) => {
    if (a.chapter_name !== b.chapter_name) return (a.chapter_name || "").localeCompare(b.chapter_name || "");
    return idSortKey(a.question_id) < idSortKey(b.question_id) ? -1 : 1;
  });
  STATE.questionsShown = STATE.pageSize;
  document.getElementById("q-count").textContent =
    `${STATE.filteredQuestions.length} question(s) match this filter.`;
  renderQuestionList();
}

function idSortKey(qid) {
  return qid.split(".").map((p) => p.padStart(6, "0")).join(".");
}

function renderQuestionList() {
  const list = document.getElementById("q-list");
  const shown = STATE.filteredQuestions.slice(0, STATE.questionsShown);

  list.innerHTML = shown.map((q, i) => {
    const level = q.level || "NONE";
    return `
      <div class="q-row" data-idx="${i}">
        <div class="q-row-head">
          <span class="q-caret">\u25b8</span>
          <span class="q-id">${escapeHtml(q.question_id)}</span>
          <span class="q-pill ${level}">${LEVEL_LABEL[level]}</span>
          <span class="q-title">${escapeHtml(q.title || "(untitled)")}</span>
          <span class="q-chapter">${escapeHtml(q.chapter_name || "")}</span>
        </div>
        <div class="q-detail"></div>
      </div>
    `;
  }).join("") || `<p class="muted small">No questions match this filter.</p>`;

  list.querySelectorAll(".q-row").forEach((row) => {
    row.querySelector(".q-row-head").addEventListener("click", () => {
      const wasOpen = row.classList.contains("open");
      list.querySelectorAll(".q-row.open").forEach((r) => r.classList.remove("open"));
      if (!wasOpen) {
        row.classList.add("open");
        const q = shown[Number(row.dataset.idx)];
        renderQuestionDetail(row.querySelector(".q-detail"), q);
      }
    });
  });

  const loadMoreBtn = document.getElementById("q-load-more");
  loadMoreBtn.hidden = STATE.questionsShown >= STATE.filteredQuestions.length;
}

function renderQuestionDetail(container, q) {
  if (container.dataset.rendered) return;
  container.dataset.rendered = "1";

  const metaBits = [];
  if (q.page) metaBits.push(`PDF page ${q.page}`);
  if (q.updated_at) metaBits.push(`Updated ${new Date(q.updated_at).toLocaleString()}`);
  if (q.url) metaBits.push(`<a href="${escapeAttr(q.url)}" target="_blank" rel="noopener">Open on GATE Overflow</a>`);

  container.innerHTML = `
    ${q.notes ? `<div class="notes">${escapeHtml(q.notes)}</div>` : `<p class="muted small">No notes yet.</p>`}
    <div class="meta-row">${metaBits.join(" &middot; ")}</div>
    ${q.image_key ? `<button class="q-snapshot-btn" type="button">View snapshot</button>` : ""}
  `;

  const btn = container.querySelector(".q-snapshot-btn");
  if (btn) {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      btn.textContent = "Loading\u2026";
      try {
        const url = await loadSnapshot(q.image_key);
        const img = document.createElement("img");
        img.className = "q-snapshot-img";
        img.src = url;
        img.alt = `Snapshot of ${q.question_id}`;
        btn.replaceWith(img);
      } catch (err) {
        btn.textContent = "Couldn't load snapshot.";
        btn.disabled = false;
      }
    });
  }
}

async function loadSnapshot(imageKey) {
  if (STATE.imageCache.has(imageKey)) return STATE.imageCache.get(imageKey);
  const resp = await fetch(`data/images/${imageKey}.enc`, { cache: "force-cache" });
  if (!resp.ok) throw new Error("not found");
  const buf = await resp.arrayBuffer();
  const plain = await decryptBuffer(STATE.key, buf);
  const blob = new Blob([plain], { type: "image/png" });
  const url = URL.createObjectURL(blob);
  STATE.imageCache.set(imageKey, url);
  return url;
}

/* ==========================================================================
   Small helpers
   ========================================================================== */

function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}
function escapeAttr(s) { return escapeHtml(s); }
