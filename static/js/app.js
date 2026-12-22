/* ThreatLens — shared UI helpers */
const PG = (() => {
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const LEVEL_KEY = { "Low Risk": "low", "Suspicious": "medium", "High Risk": "high" };
  const levelKey = (level) => LEVEL_KEY[level] || "low";

  function icon(name) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
    use.setAttribute("href", "#i-" + name);
    svg.appendChild(use);
    return svg;
  }

  function el(tag, props = {}, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props)) {
      if (key === "class") node.className = value;
      else if (key === "text") node.textContent = value;
      else if (key === "dataset") Object.assign(node.dataset, value);
      else if (key === "style") Object.assign(node.style, value);
      else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
      else node.setAttribute(key, value);
    }
    children.flat().forEach((c) => c != null && node.append(c));
    return node;
  }

  async function api(path, options = {}) {
    const opts = { headers: {}, ...options };
    if (opts.body && typeof opts.body !== "string") {
      opts.body = JSON.stringify(opts.body);
      opts.headers["Content-Type"] = "application/json";
    }
    let response;
    try {
      response = await fetch(path, opts);
    } catch {
      throw new Error("Cannot reach the server. Is ThreatLens running?");
    }
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || `Request failed (${response.status}).`);
    return data;
  }

  function toast(message, type = "info") {
    const icons = { success: "check", error: "alert", info: "info" };
    const node = el("div", { class: `toast ${type}`, role: "status" }, icon(icons[type] || "info"), el("span", { text: message }));
    $("#toasts").appendChild(node);
    setTimeout(() => {
      node.classList.add("out");
      node.addEventListener("animationend", () => node.remove(), { once: true });
    }, 3200);
  }

  function confirmDialog(title, text, okLabel = "Confirm") {
    const modal = $("#modal");
    $("#modal-title").textContent = title;
    $("#modal-text").textContent = text;
    $('[data-modal="ok"]', modal).textContent = okLabel;
    modal.hidden = false;
    $('[data-modal="cancel"]', modal).focus();
    return new Promise((resolve) => {
      const close = (answer) => {
        modal.hidden = true;
        modal.removeEventListener("click", onClick);
        document.removeEventListener("keydown", onKey);
        resolve(answer);
      };
      const onClick = (e) => {
        if (e.target === modal || e.target.dataset.modal === "cancel") close(false);
        if (e.target.dataset.modal === "ok") close(true);
      };
      const onKey = (e) => e.key === "Escape" && close(false);
      modal.addEventListener("click", onClick);
      document.addEventListener("keydown", onKey);
    });
  }

  function countUp(node, target, { duration = 1100, decimals = 0 } = {}) {
    const start = parseFloat(node.dataset.value || "0") || 0;
    node.dataset.value = target;
    if (reducedMotion) { node.textContent = Number(target).toFixed(decimals); return; }
    const t0 = performance.now();
    const step = (now) => {
      const p = Math.min((now - t0) / duration, 1);
      const eased = 1 - Math.pow(1 - p, 3);
      node.textContent = (start + (target - start) * eased).toFixed(decimals);
      if (p < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }

  function timeAgo(iso) {
    const date = new Date(iso);
    const secs = Math.round((Date.now() - date) / 1000);
    if (isNaN(secs)) return "";
    if (secs < 45) return "just now";
    const mins = Math.round(secs / 60);
    if (mins < 60) return `${mins} min ago`;
    const hours = Math.round(mins / 60);
    if (hours < 24) return `${hours} h ago`;
    const days = Math.round(hours / 24);
    if (days < 7) return `${days} d ago`;
    return date.toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
  }

  const formatDate = (iso) => new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

  async function loadStatCards() {
    const nodes = $$("[data-stat]");
    if (!nodes.length) return null;
    try {
      const s = await api("/api/stats");
      const values = { total: s.total, high: s.by_level["High Risk"], medium: s.by_level["Suspicious"], avg: s.average_score };
      nodes.forEach((n) => countUp(n, values[n.dataset.stat] || 0, { decimals: n.dataset.stat === "avg" ? 1 : 0 }));
      return s;
    } catch { return null; }
  }

  /* ---------- page chrome ---------- */
  function initTheme() {
    $("#theme-toggle")?.addEventListener("click", () => {
      const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
      document.documentElement.dataset.theme = next;
      try { localStorage.setItem("pg-theme", next); } catch {}
    });
  }

  function initNav() {
    const sidebar = $("#sidebar"), scrim = $("#scrim");
    const setMenu = (open) => { sidebar.classList.toggle("open", open); scrim.classList.toggle("show", open); };
    $("#menu-btn").addEventListener("click", () => setMenu(true));
    scrim.addEventListener("click", () => { setMenu(false); document.dispatchEvent(new Event("pg:scrim")); });
    PG.setScrim = (show) => scrim.classList.toggle("show", show);
  }

  function initReveal() {
    const items = $$(".reveal");
    if (!("IntersectionObserver" in window) || reducedMotion) { items.forEach((i) => i.classList.add("in")); return; }
    const io = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        const siblings = [...entry.target.parentElement.children].filter((c) => c.classList.contains("reveal"));
        entry.target.style.transitionDelay = Math.max(0, siblings.indexOf(entry.target)) * 80 + "ms";
        entry.target.classList.add("in");
        io.unobserve(entry.target);
      });
    }, { threshold: 0.08 });
    items.forEach((i) => io.observe(i));
  }

  function initHealth() {
    const pill = $("#status-pill");
    api("/api/health").catch(() => {
      pill.classList.add("down");
      pill.lastElementChild.textContent = "Database offline";
    });
  }

  /* Real-time updates: one Server-Sent Events connection per page.
     Server events are re-dispatched as DOM events: pg:scan, pg:deleted, pg:cleared, pg:intel. */
  const live = { intel: null, connected: false, polling: false };
  function initLive() {
    if (!("EventSource" in window)) return;
    const pill = $("#status-pill");
    const label = pill.lastElementChild;
    const sideText = $("#side-intel");
    const source = new EventSource("/api/stream");
    const render = () => {
      if (pill.classList.contains("down")) return;
      pill.classList.toggle("live", live.connected);
      const total = live.intel ? live.intel.total_entries : 0;
      label.textContent = live.connected
        ? (total ? `Live · ${total.toLocaleString()} threats tracked` : "Live · loading threat feeds")
        : "Reconnecting…";
      if (sideText && total) sideText.textContent = `${total.toLocaleString()} known phishing sites`;
    };
    const emit = (name, data) => {
      if (name === "intel") { live.intel = data; render(); }
      document.dispatchEvent(new CustomEvent("pg:" + name, { detail: data }));
    };
    let gotData = false;
    source.onopen = () => { live.connected = true; render(); };
    source.onerror = () => { if (!live.polling) { live.connected = false; render(); } };
    ["scan", "deleted", "cleared", "intel"].forEach((name) => source.addEventListener(name, (e) => {
      gotData = true;
      emit(name, JSON.parse(e.data));
    }));
    window.addEventListener("pagehide", () => source.close());

    // Some proxies and tunnels buffer event streams. The server sends an "intel" event the moment
    // a stream opens, so if nothing arrives within 5 s, switch to polling for the same updates.
    setTimeout(() => {
      if (gotData) return;
      source.close();
      live.polling = true;
      live.connected = true;
      render();
      startPolling(emit);
    }, 5000);
  }

  function startPolling(emit) {
    const seen = new Set();
    let total = null, first = true, ticks = 0;
    const poll = async () => {
      try {
        const data = await api("/api/history?per_page=10");
        if (!first) {
          data.items.filter((s) => !seen.has(s.id)).reverse().forEach((s) => emit("scan", s));
          if (total !== null && data.total < total) emit(data.total === 0 ? "cleared" : "deleted", {});
        }
        data.items.forEach((s) => seen.add(s.id));
        total = data.total;
        if (first || ticks % 8 === 0) emit("intel", await api("/api/intel"));
        first = false;
        ticks++;
      } catch { /* server unreachable: try again next tick */ }
    };
    poll();
    setInterval(() => { if (!document.hidden) poll(); }, 4000);
  }

  document.addEventListener("DOMContentLoaded", () => {
    initTheme(); initNav(); initReveal(); initHealth(); initLive();
  });

  return { live, $, $$, el, icon, api, toast, confirmDialog, countUp, timeAgo, formatDate, levelKey, loadStatCards, reducedMotion };
})();
