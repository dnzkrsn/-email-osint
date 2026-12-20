(() => {
  const esc = (s) =>
    String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const LABEL = { ok: "Pass", warn: "Check", bad: "Risk", info: "Info" };
  const chip = (s) => `<span class="ei-chip ei-${s || "info"}">${LABEL[s] || "Info"}</span>`;
  const tone = (score) => (score < 20 ? "ok" : score < 50 ? "warn" : "bad");
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const reports = new Map(); // email -> report (for export buttons)

  async function fetchReport(email, includeBreaches, bulk) {
    for (let attempt = 0; attempt < 2; attempt++) {
      const res = await fetch("/api/email/report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, include_breaches: includeBreaches, bulk }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.status === 429 && bulk && attempt === 0) { await sleep(15000); continue; }
      if (!res.ok) throw new Error(data.error || "Something went wrong. Try again.");
      return data;
    }
  }

  function download(name, text, type) {
    const blob = new Blob([text], { type });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }
  const safeName = (e) => e.replace(/[^a-z0-9]+/gi, "_");

  // ---------------------------------------------------------------- report view
  const renderItem = (i) => {
    const val = i.link
      ? `<a href="${esc(i.link)}" target="_blank" rel="noopener noreferrer">${esc(i.value)}</a>`
      : esc(i.value);
    return `<div class="ei-row-item">${chip(i.status)}<dt>${esc(i.label)}</dt><dd>${val}</dd></div>`;
  };

  function reportHTML(r) {
    reports.set(r.email, r);
    const s = r.summary;
    const flags = s.flags.length ? s.flags.map((f) => `<li>${esc(f)}</li>`).join("") : `<li>No warning flags</li>`;
    const reasons = s.reasons.length
      ? s.reasons.map((x) => `<li><b>+${x.points}</b> ${esc(x.reason)}</li>`).join("")
      : `<li>Nothing added to the score</li>`;
    return `
      <div class="ei-summary ei-tone-${tone(s.score)}">
        <div class="ei-score"><span>${s.score}</span><small>/ 100</small></div>
        <div class="ei-sum-main">
          <h3>${esc(s.verdict)}</h3>
          <p class="ei-addr">${esc(r.email)}</p>
          <div class="ei-bar" aria-hidden="true"><i style="width:${s.score}%"></i></div>
          <ul class="ei-flags">${flags}</ul>
        </div>
        <div class="ei-actions">
          <button type="button" data-act="export" data-email="${esc(r.email)}">Export JSON</button>
          <button type="button" data-act="copy" data-email="${esc(r.email)}">Copy summary</button>
        </div>
      </div>
      <details class="ei-sec ei-why"><summary>Why this score</summary><ul>${reasons}</ul></details>
      ${r.checks.map((c) => `
        <details class="ei-sec" ${c.status === "ok" && c.id !== "validity" ? "" : "open"}>
          <summary>${chip(c.status)}<span class="ei-title">${esc(c.title)}</span><small>Source: ${esc(c.source)}</small></summary>
          <dl>${c.items.map(renderItem).join("")}</dl>
        </details>`).join("")}
      <p class="ei-notice">${esc(r.notice)}</p>`;
  }

  // shared handler for Export / Copy buttons inside any report view
  document.addEventListener("click", (ev) => {
    const b = ev.target.closest("button[data-act]");
    if (!b) return;
    const r = reports.get(b.dataset.email);
    if (!r) return;
    if (b.dataset.act === "export") {
      download(`email-report-${safeName(r.email)}.json`, JSON.stringify(r, null, 2), "application/json");
    } else if (b.dataset.act === "copy") {
      const s = r.summary;
      navigator.clipboard?.writeText(`${r.email}: ${s.verdict} (${s.score}/100)\n` + s.reasons.map((x) => `- ${x.reason}`).join("\n"));
      b.textContent = "Copied";
      setTimeout(() => (b.textContent = "Copy summary"), 1500);
    }
  });

  // ---------------------------------------------------------------- single mode
  const form = document.getElementById("ei-form");
  if (form) {
    const input = document.getElementById("ei-input");
    const breach = document.getElementById("ei-breach");
    const out = document.getElementById("ei-report");
    const histEl = document.getElementById("ei-history");
    const btn = form.querySelector("button[type=submit]");
    const HKEY = "krypton_email_history";

    const loadHist = () => { try { return JSON.parse(localStorage.getItem(HKEY)) || []; } catch { return []; } };
    const saveHist = (email) => {
      try { localStorage.setItem(HKEY, JSON.stringify([email, ...loadHist().filter((e) => e !== email)].slice(0, 8))); } catch {}
      renderHist();
    };
    const renderHist = () => {
      const h = loadHist();
      histEl.innerHTML = h.length
        ? `<span class="ei-hist-label">Recent</span>` +
          h.map((e) => `<button type="button" class="ei-hist" data-email="${esc(e)}">${esc(e)}</button>`).join("") +
          `<button type="button" class="ei-hist ei-clear" id="ei-clear">Clear history</button>`
        : "";
    };
    histEl.addEventListener("click", (ev) => {
      const t = ev.target.closest("button");
      if (!t) return;
      if (t.id === "ei-clear") { try { localStorage.removeItem(HKEY); } catch {} return renderHist(); }
      input.value = t.dataset.email;
      form.requestSubmit();
    });

    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const email = input.value.trim();
      if (!email) return;
      btn.disabled = true;
      btn.textContent = "Checking…";
      out.innerHTML = `<div class="ei-skel ei-skel-sum"></div>` + Array.from({ length: 4 }, () => `<div class="ei-skel"></div>`).join("");
      try {
        const data = await fetchReport(email, breach.checked, false);
        out.innerHTML = reportHTML(data);
        saveHist(data.email);
      } catch (err) {
        out.innerHTML = `<div class="ei-error" role="alert">${esc(err.message)}</div>`;
      } finally {
        btn.disabled = false;
        btn.textContent = "Run email check";
      }
    });
    renderHist();
  }

  // ---------------------------------------------------------------- bulk mode
  const bform = document.getElementById("eb-form");
  if (bform) {
    const MAX = 25;
    const ta = document.getElementById("eb-input");
    const file = document.getElementById("eb-file");
    const bBreach = document.getElementById("eb-breach");
    const runBtn = document.getElementById("eb-run");
    const stopBtn = document.getElementById("eb-stop");
    const csvBtn = document.getElementById("eb-csv");
    const note = document.getElementById("eb-note");
    const prog = document.getElementById("eb-progress");
    const tableEl = document.getElementById("eb-table");
    const detail = document.getElementById("eb-detail");
    let rows = [];
    let sortDir = 0; // 0 = input order, -1 = high first, 1 = low first
    let stop = false;

    const EMAIL_FIND = /[^\s,;<>"'()\[\]]+@[^\s,;<>"'()\[\]]+\.[^\s,;<>"'()\[\]]+/g;
    const parse = (text) => {
      const found = (text.match(EMAIL_FIND) || []).map((e) => e.toLowerCase().replace(/[.,]+$/, ""));
      return [...new Set(found)];
    };

    file.addEventListener("change", async () => {
      const f = file.files[0];
      if (!f) return;
      ta.value = (ta.value ? ta.value + "\n" : "") + (await f.text());
      file.value = "";
    });

    const doneCount = () => rows.filter((r) => r.status === "done" || r.status === "error" || r.status === "skipped").length;
    const updateProgress = () => {
      if (!rows.length) { prog.innerHTML = ""; return; }
      const pct = Math.round((doneCount() / rows.length) * 100);
      prog.innerHTML = `<div class="ei-bar" aria-hidden="true"><i style="width:${pct}%"></i></div><p>Checked ${doneCount()} of ${rows.length}</p>`;
    };

    const view = () => {
      const list = rows.map((r, i) => ({ ...r, i }));
      if (sortDir) list.sort((a, b) => ((b.report?.summary.score ?? -1) - (a.report?.summary.score ?? -1)) * (sortDir === -1 ? 1 : -1));
      return list;
    };

    const renderTable = () => {
      if (!rows.length) { tableEl.innerHTML = ""; return; }
      const arrow = sortDir === -1 ? " ▼" : sortDir === 1 ? " ▲" : "";
      tableEl.innerHTML = `
        <div class="ei-table-wrap"><table class="ei-table">
          <thead><tr><th>Email</th><th><button type="button" class="ei-sort" id="eb-sort">Score${arrow}</button></th><th>Verdict</th><th>Flags</th><th></th></tr></thead>
          <tbody>${view().map((r) => {
            if (r.status === "pending") return `<tr><td>${esc(r.email)}</td><td colspan="4" class="ei-dim">Waiting</td></tr>`;
            if (r.status === "running") return `<tr><td>${esc(r.email)}</td><td colspan="4" class="ei-dim">Checking…</td></tr>`;
            if (r.status === "skipped") return `<tr><td>${esc(r.email)}</td><td colspan="4" class="ei-dim">Skipped (stopped)</td></tr>`;
            if (r.status === "error") return `<tr><td>${esc(r.email)}</td><td colspan="4">${chip("bad")} ${esc(r.error)}</td></tr>`;
            const s = r.report.summary;
            return `<tr>
              <td>${esc(r.email)}</td>
              <td><span class="ei-num ei-${tone(s.score)}-text">${s.score}</span></td>
              <td>${chip(tone(s.score))} ${esc(s.verdict)}</td>
              <td class="ei-flagcell">${s.flags.length ? esc(s.flags.join("; ")) : '<span class="ei-dim">None</span>'}</td>
              <td><button type="button" class="ei-hist" data-view="${r.i}">View report</button></td>
            </tr>`;
          }).join("")}</tbody>
        </table></div>`;
    };

    tableEl.addEventListener("click", (ev) => {
      if (ev.target.id === "eb-sort") {
        sortDir = sortDir === 0 ? -1 : sortDir === -1 ? 1 : 0;
        return renderTable();
      }
      const v = ev.target.closest("[data-view]");
      if (v) {
        const r = rows[Number(v.dataset.view)];
        if (r?.report) {
          detail.innerHTML = `<h3 class="ei-detail-h">Full report</h3>` + reportHTML(r.report);
          detail.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      }
    });

    const csvCell = (v) => {
      let s = String(v ?? "");
      if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; // block spreadsheet formula injection
      return `"${s.replace(/"/g, '""')}"`;
    };
    csvBtn.addEventListener("click", () => {
      const head = ["email", "score", "verdict", "flags", "score_reasons", "error"];
      const lines = rows.map((r) => {
        const s = r.report?.summary;
        return [r.email, s?.score ?? "", s?.verdict ?? "", s?.flags.join("; ") ?? "", s?.reasons.map((x) => x.reason).join("; ") ?? "", r.error ?? ""].map(csvCell).join(",");
      });
      download("krypton-email-bulk-report.csv", [head.join(","), ...lines].join("\n"), "text/csv");
    });

    stopBtn.addEventListener("click", () => { stop = true; stopBtn.disabled = true; });

    bform.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const all = parse(ta.value);
      if (!all.length) { note.textContent = "Paste at least one email address, one per line."; return; }
      const list = all.slice(0, MAX);
      note.textContent = all.length > MAX ? `Only the first ${MAX} of ${all.length} addresses will be checked.` : `${list.length} address${list.length === 1 ? "" : "es"} queued.`;

      rows = list.map((email) => ({ email, status: "pending" }));
      sortDir = 0;
      stop = false;
      detail.innerHTML = "";
      runBtn.disabled = true;
      stopBtn.disabled = false;
      stopBtn.hidden = false;
      csvBtn.hidden = true;
      renderTable();
      updateProgress();

      for (let i = 0; i < rows.length; i++) {
        if (stop) { for (let j = i; j < rows.length; j++) rows[j].status = "skipped"; break; }
        rows[i].status = "running";
        renderTable();
        try {
          rows[i].report = await fetchReport(rows[i].email, bBreach.checked, true);
          rows[i].status = "done";
        } catch (err) {
          rows[i].status = "error";
          rows[i].error = err.message;
        }
        updateProgress();
        renderTable();
        await sleep(400);
      }
      updateProgress();
      renderTable();
      runBtn.disabled = false;
      stopBtn.hidden = true;
      csvBtn.hidden = false;
    });
  }
})();