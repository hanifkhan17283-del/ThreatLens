(() => {
  const { $, $$, el, icon, api, toast, confirmDialog, timeAgo, formatDate, levelKey } = PG;
  const state = { page: 1, q: "", level: "", pages: 1 };
  const body = $("#history-body");
  const drawer = $("#drawer");

  function emptyRow(text) {
    body.replaceChildren(el("tr", { class: "empty-tr" }, el("td", { class: "empty", colspan: "5", text })));
  }

  async function load() {
    const params = new URLSearchParams({ page: state.page, per_page: 12, q: state.q, level: state.level });
    try {
      const data = await api("/api/history?" + params);
      state.pages = data.pages;
      if (state.page > data.pages && data.total) { state.page = data.pages; return load(); }
      body.replaceChildren();
      if (!data.items.length) {
        emptyRow(state.q || state.level ? "No scans match your filters." : "No scans yet. Run your first scan from the scanner.");
      }
      data.items.forEach((s, i) => body.append(row(s, i)));
      const from = data.total ? (data.page - 1) * data.per_page + 1 : 0;
      $("#pager-info").textContent = `Showing ${from}–${Math.min(data.page * data.per_page, data.total)} of ${data.total}`;
      $("#prev").disabled = data.page <= 1;
      $("#next").disabled = data.page >= data.pages;
    } catch (err) {
      emptyRow(err.message);
    }
  }

  function row(s, i) {
    const key = levelKey(s.risk_level);
    const view = el("button", { class: "icon-btn", type: "button", "aria-label": "View report", title: "View report" }, icon("eye"));
    const del = document.body.dataset.public ? null : el("button", { class: "icon-btn del", type: "button", "aria-label": "Delete scan", title: "Delete" }, icon("trash"));
    const tr = el("tr", { "data-id": s.id, style: { animationDelay: i * 35 + "ms" } },
      el("td", { class: "url-cell", title: s.url, text: s.url }),
      el("td", {}, el("span", { class: "score-pill lvl " + key, text: s.risk_score })),
      el("td", {}, el("span", { class: "lvl " + key, text: s.risk_level })),
      el("td", { title: formatDate(s.scanned_at), text: timeAgo(s.scanned_at) }),
      el("td", { class: "right" }, el("span", { class: "row-actions" }, view, del)));
    tr.addEventListener("click", (e) => {
      if (e.target.closest(".del")) return remove(s.id, tr);
      open(s.id);
    });
    return tr;
  }

  async function remove(id, tr) {
    try {
      await api("/api/history/" + id, { method: "DELETE" });
      tr.classList.add("removing");
      tr.addEventListener("animationend", () => { tr.remove(); load(); }, { once: true });
      toast("Scan deleted", "success");
    } catch (err) {
      toast(err.message, "error");
    }
  }

  async function open(id) {
    try {
      const scan = await api("/api/history/" + id);
      $("#drawer-date").textContent = formatDate(scan.scanned_at);
      renderReport($("#drawer-body"), scan);
      drawer.classList.add("open");
      drawer.setAttribute("aria-hidden", "false");
      PG.setScrim(true);
      $("#drawer-close").focus();
      history.replaceState(null, "", "#" + id);
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function close() {
    drawer.classList.remove("open");
    drawer.setAttribute("aria-hidden", "true");
    PG.setScrim(false);
    history.replaceState(null, "", location.pathname);
  }

  $("#drawer-close").addEventListener("click", close);
  document.addEventListener("pg:scrim", close);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && drawer.classList.contains("open")) close(); });

  let debounce;
  $("#search").addEventListener("input", (e) => {
    clearTimeout(debounce);
    debounce = setTimeout(() => { state.q = e.target.value.trim(); state.page = 1; load(); }, 250);
  });
  $("#level-filter").addEventListener("click", (e) => {
    const btn = e.target.closest("button");
    if (!btn) return;
    $$("#level-filter button").forEach((b) => b.classList.toggle("active", b === btn));
    state.level = btn.dataset.level; state.page = 1; load();
  });
  $("#prev").addEventListener("click", () => { if (state.page > 1) { state.page--; load(); } });
  $("#next").addEventListener("click", () => { if (state.page < state.pages) { state.page++; load(); } });

  $("#clear-all")?.addEventListener("click", async () => {
    const ok = await confirmDialog("Clear all history?", "Every saved scan will be permanently deleted. This cannot be undone.", "Delete all");
    if (!ok) return;
    try {
      await api("/api/history", { method: "DELETE" });
      toast("History cleared", "success");
      state.page = 1; load();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  // Real-time: refresh when scans are added or removed anywhere (other tabs, bulk scans, the API).
  let liveTimer, newIds = new Set();
  const liveReload = () => {
    clearTimeout(liveTimer);
    liveTimer = setTimeout(async () => {
      await load();
      newIds.forEach((id) => body.querySelector(`tr[data-id="${id}"]`)?.classList.add("flash"));
      newIds = new Set();
    }, 250);
  };
  document.addEventListener("pg:scan", (e) => { newIds.add(e.detail.id); liveReload(); });
  document.addEventListener("pg:deleted", liveReload);
  document.addEventListener("pg:cleared", liveReload);

  load();
  const hashId = parseInt(location.hash.slice(1), 10);
  if (hashId) open(hashId);
})();
