(() => {
  const form = document.getElementById("ei-form");
  if (!form) return;

  const input = document.getElementById("ei-input");
  const breach = document.getElementById("ei-breach");
  const out = document.getElementById("ei-report");
  const histEl = document.getElementById("ei-history");
  const btn = form.querySelector("button[type=submit]");
  const HKEY = "dxe_email_history";
  let lastReport = null;

  const esc = (s) =>
    String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const LABEL = { ok: "Pass", warn: "Check", bad: "Risk", info: "Info" };
  const chip = (s) => `<span class="ei-chip ei-${s || "info"}">${LABEL[s] || "Info"}</span>`;

  // ---- local history (stored only in this browser)
  const loadHist = () => {
    try { return JSON.parse(localStorage.getItem(HKEY)) || []; } catch { return []; }
  };
  const saveHist = (email) => {
    try {
      const h = [email, ...loadHist().filter((e) => e !== email)].slice(0, 8);
      localStorage.setItem(HKEY, JSON.stringify(h));
    } catch {}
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
    if (t.id === "ei-clear") {
      try { localStorage.removeItem(HKEY); } catch {}
      return renderHist();
    }
    input.value = t.dataset.email;
    form.requestSubmit();
  });

  // ---- rendering
  const skeleton = () => {
    out.innerHTML =
      `<div class="ei-skel ei-skel-sum"></div>` +
      Array.from({ length: 4 }, () => `<div class="ei-skel"></div>`).join("");
  };

  const renderItem = (i) => {
    const val = i.link
      ? `<a href="${esc(i.link)}" target="_blank" rel="noopener noreferrer">${esc(i.value)}</a>`
      : esc(i.value);
    return `<div class="ei-row-item">${chip(i.status)}<dt>${esc(i.label)}</dt><dd>${val}</dd></div>`;
  };

  const render = (r) => {
    lastReport = r;
    const s = r.summary;
    const tone = s.score < 20 ? "ok" : s.score < 50 ? "warn" : "bad";
    const flags = s.flags.length
      ? s.flags.map((f) => `<li>${esc(f)}</li>`).join("")
      : `<li>No warning flags</li>`;
    const reasons = s.reasons.length
      ? s.reasons.map((x) => `<li><b>+${x.points}</b> ${esc(x.reason)}</li>`).join("")
      : `<li>Nothing added to the score</li>`;

    out.innerHTML = `
      <div class="ei-summary ei-tone-${tone}">
        <div class="ei-score"><span>${s.score}</span><small>/ 100</small></div>
        <div class="ei-sum-main">
          <h3>${esc(s.verdict)}</h3>
          <p class="ei-addr">${esc(r.email)}</p>
          <div class="ei-bar" aria-hidden="true"><i style="width:${s.score}%"></i></div>
          <ul class="ei-flags">${flags}</ul>
        </div>
        <div class="ei-actions">
          <button type="button" id="ei-export">Export JSON</button>
          <button type="button" id="ei-copy">Copy summary</button>
        </div>
      </div>
      <details class="ei-sec ei-why"><summary>Why this score</summary><ul>${reasons}</ul></details>
      ${r.checks.map((c) => `
        <details class="ei-sec" ${c.status === "ok" && c.id !== "validity" ? "" : "open"}>
          <summary>${chip(c.status)}<span class="ei-title">${esc(c.title)}</span><small>Source: ${esc(c.source)}</small></summary>
          <dl>${c.items.map(renderItem).join("")}</dl>
        </details>`).join("")}
      <p class="ei-notice">${esc(r.notice)}</p>`;
  };

  out.addEventListener("click", (ev) => {
    if (!lastReport) return;
    if (ev.target.id === "ei-export") {
      const blob = new Blob([JSON.stringify(lastReport, null, 2)], { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `email-report-${lastReport.email.replace(/[^a-z0-9]+/gi, "_")}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    }
    if (ev.target.id === "ei-copy") {
      const s = lastReport.summary;
      const text = `${lastReport.email}: ${s.verdict} (${s.score}/100)\n` + s.reasons.map((x) => `- ${x.reason}`).join("\n");
      navigator.clipboard?.writeText(text);
      ev.target.textContent = "Copied";
      setTimeout(() => (ev.target.textContent = "Copy summary"), 1500);
    }
  });

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const email = input.value.trim();
    if (!email) return;
    btn.disabled = true;
    btn.textContent = "Checking…";
    skeleton();
    try {
      const res = await fetch("/api/email/report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, include_breaches: breach.checked }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Something went wrong. Try again.");
      render(data);
      saveHist(data.email);
    } catch (err) {
      out.innerHTML = `<div class="ei-error" role="alert">${esc(err.message)}</div>`;
    } finally {
      btn.disabled = false;
      btn.textContent = "Run email check";
    }
  });

  renderHist();
})();