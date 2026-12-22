(() => {
  const { $, el, api, toast, levelKey } = PG;
  const MAX = 50;
  const input = $("#bulk-input");
  const counter = $("#line-count");
  const errorBox = $("#bulk-error");
  const button = $("#bulk-button");
  const progress = $("#bulk-progress");
  let lastResults = [];

  const lines = () => input.value.split(/[\r\n,;]+/).map((l) => l.trim()).filter(Boolean);
  const updateCount = () => {
    const n = lines().length;
    counter.textContent = `${n} / ${MAX}`;
    counter.style.color = n > MAX ? "var(--high)" : "";
  };
  input.addEventListener("input", updateCount);

  $("#bulk-clear").addEventListener("click", () => { input.value = ""; updateCount(); input.focus(); });
  $("#bulk-file").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    if (file.size > 200 * 1024) { toast("File is too large (max 200 KB)", "error"); return; }
    const text = await file.text();
    const urls = text.split(/[\r\n,;]+/).map((s) => s.trim().replace(/^"|"$/g, "")).filter((s) => /[.:]/.test(s) && !/\s/.test(s));
    input.value = urls.join("\n");
    updateCount();
    toast(`Loaded ${urls.length} URLs from ${file.name}`, "success");
    e.target.value = "";
  });

  $("#bulk-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    errorBox.textContent = "";
    const urls = [...new Set(lines())];
    if (!urls.length) { errorBox.textContent = "Add at least one URL."; return; }
    if (urls.length > MAX) { errorBox.textContent = `You can scan up to ${MAX} URLs at a time.`; return; }

    button.disabled = true;
    progress.hidden = false;
    const bar = progress.firstElementChild;
    bar.style.width = "0%";
    // Fake smooth progress while the single request runs.
    let pct = 0;
    const timer = setInterval(() => { pct = Math.min(pct + (90 - pct) * 0.15, 90); bar.style.width = pct + "%"; }, 120);
    try {
      const data = await api("/api/scan/bulk", { method: "POST", body: { urls } });
      bar.style.width = "100%";
      lastResults = data.results;
      render(data.results);
      toast(`Scanned ${data.results.length} URLs`, "success");
    } catch (err) {
      errorBox.textContent = err.message;
    } finally {
      clearInterval(timer);
      button.disabled = false;
      setTimeout(() => { progress.hidden = true; }, 600);
    }
  });

  function render(results) {
    const section = $("#bulk-results");
    section.hidden = false;
    const counts = { low: 0, medium: 0, high: 0 }, errors = results.filter((r) => r.error).length;
    results.forEach((r) => { if (!r.error) counts[r.level_key]++; });
    $("#bulk-summary").textContent =
      `${counts.high} high risk · ${counts.medium} suspicious · ${counts.low} low risk` + (errors ? ` · ${errors} invalid` : "");

    const bars = $("#bulk-bars");
    bars.replaceChildren(...["high", "medium", "low"].map((k) => el("span", { class: k })));
    requestAnimationFrame(() => requestAnimationFrame(() => {
      [...bars.children].forEach((s) => { s.style.flexGrow = counts[s.className]; });
    }));

    const body = $("#bulk-body");
    body.replaceChildren();
    const order = { high: 0, medium: 1, low: 2 };
    [...results].sort((a, b) => (a.error ? 3 : order[a.level_key]) - (b.error ? 3 : order[b.level_key]) || (b.risk_score || 0) - (a.risk_score || 0))
      .forEach((r, i) => {
        const tr = el("tr", { style: { animationDelay: Math.min(i, 25) * 35 + "ms" } });
        if (r.error) {
          tr.append(el("td", { class: "url-cell", title: r.url, text: r.url }), el("td", { text: "—" }),
            el("td", {}, el("span", { class: "lvl error", text: "Invalid" })), el("td", { text: r.error }));
        } else {
          const top = (r.checks || []).filter((c) => !c.passed).sort((a, b) => b.weight - a.weight)[0];
          tr.append(
            el("td", { class: "url-cell", title: r.url }, el("a", { href: "/history#" + r.id, text: r.url })),
            el("td", {}, el("span", { class: "score-pill lvl " + r.level_key, text: r.risk_score })),
            el("td", {}, el("span", { class: "lvl " + r.level_key, text: r.risk_level })),
            el("td", { text: top ? top.title : "No warning signs" }));
        }
        body.append(tr);
      });
    section.scrollIntoView({ behavior: PG.reducedMotion ? "auto" : "smooth", block: "start" });
  }

  $("#bulk-export").addEventListener("click", () => {
    const esc = (v) => {
      let s = String(v ?? "");
      if (/^[=+\-@]/.test(s)) s = "'" + s;
      return `"${s.replace(/"/g, '""')}"`;
    };
    const rows = [["url", "risk_score", "risk_level", "warnings"]].concat(lastResults.map((r) => r.error
      ? [r.url, "", "Invalid", r.error]
      : [r.url, r.risk_score, r.risk_level, (r.checks || []).filter((c) => !c.passed).map((c) => c.title).join("; ")]));
    const blob = new Blob([rows.map((r) => r.map(esc).join(",")).join("\n")], { type: "text/csv" });
    const a = el("a", { href: URL.createObjectURL(blob), download: "phishguard-bulk-scan.csv" });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });

  updateCount();
})();
