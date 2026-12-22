(() => {
  const { $, el, loadStatCards } = PG;
  const SVG = "http://www.w3.org/2000/svg";
  const COLORS = { "Low Risk": "var(--low)", "Suspicious": "var(--medium)", "High Risk": "var(--high)" };
  const later = (fn) => requestAnimationFrame(() => requestAnimationFrame(fn));

  function svgEl(tag, attrs) {
    const node = document.createElementNS(SVG, tag);
    Object.entries(attrs).forEach(([k, v]) => node.setAttribute(k, v));
    return node;
  }

  function donut(byLevel, total) {
    const svg = $("#donut");
    const r = 15.9155; // circumference = 100
    svg.replaceChildren(svgEl("circle", { cx: 21, cy: 21, r, stroke: "rgba(148,163,184,.15)" }));
    let offset = 0;
    const segments = [];
    for (const level of ["High Risk", "Suspicious", "Low Risk"]) {
      const pct = total ? (byLevel[level] / total) * 100 : 0;
      const c = svgEl("circle", { cx: 21, cy: 21, r, transform: "rotate(-90 21 21)", stroke: COLORS[level], "stroke-dasharray": "0 100", "stroke-dashoffset": -offset });
      svg.append(c);
      segments.push([c, pct]);
      offset += pct;
    }
    const label = svgEl("text", { x: 21, y: 20, "text-anchor": "middle", "dominant-baseline": "central", "font-size": "7", "font-weight": "800" });
    label.textContent = total;
    const sub = svgEl("text", { x: 21, y: 26.5, "text-anchor": "middle", "font-size": "2.6", fill: "currentColor", opacity: ".6" });
    sub.textContent = "TOTAL SCANS";
    svg.append(label, sub);
    later(() => segments.forEach(([c, pct]) => c.setAttribute("stroke-dasharray", `${pct} ${100 - pct}`)));

    $("#donut-legend").replaceChildren(...["High Risk", "Suspicious", "Low Risk"].map((level) => {
      const pct = total ? Math.round((byLevel[level] / total) * 100) : 0;
      return el("li", {}, el("i", { style: { background: COLORS[level] } }), level, el("b", { text: `${byLevel[level]} · ${pct}%` }));
    }));
  }

  function topChecks(items) {
    const list = $("#top-checks");
    if (!items.length) { list.replaceChildren(el("li", { class: "muted-row", text: "No warning signs recorded yet." })); return; }
    const max = items[0].n;
    const bars = [];
    list.replaceChildren(...items.map((c) => {
      const fill = el("span");
      bars.push([fill, (c.n / max) * 100]);
      return el("li", {}, el("div", { class: "row" }, el("span", { text: `${c.title} · ${c.category}` }), el("b", { text: c.n })), el("div", { class: "bar" }, fill));
    }));
    later(() => bars.forEach(([f, w], i) => { f.style.transitionDelay = i * 80 + "ms"; f.style.width = w + "%"; }));
  }

  function timeline(days) {
    const box = $("#timeline");
    const max = Math.max(1, ...days.map((d) => d["Low Risk"] + d["Suspicious"] + d["High Risk"]));
    const fills = [];
    box.replaceChildren(...days.map((d, i) => {
      const total = d["Low Risk"] + d["Suspicious"] + d["High Risk"];
      const date = new Date(d.day + "T00:00:00Z");
      const label = date.toLocaleDateString(undefined, { day: "numeric", month: "short", timeZone: "UTC" });
      const stack = el("div", { class: "col-stack" });
      [["low", "Low Risk"], ["medium", "Suspicious"], ["high", "High Risk"]].forEach(([cls, lvl]) => {
        const s = el("span", { class: cls, style: { transitionDelay: i * 40 + "ms" } });
        stack.append(s);
        fills.push([s, (d[lvl] / max) * 100]);
      });
      return el("div", { class: "col", "data-tip": `${label}\n${total} scans · ${d["High Risk"]} high` }, stack, el("small", { text: label }));
    }));
    later(() => fills.forEach(([s, h]) => { s.style.height = h + "%"; }));
  }

  function domains(items) {
    const body = $("#top-domains");
    if (!items.length) { body.replaceChildren(el("tr", {}, el("td", { class: "empty", colspan: "3", text: "No scans yet." }))); return; }
    body.replaceChildren(...items.map((d, i) => {
      const key = d.max_score >= 55 ? "high" : d.max_score >= 25 ? "medium" : "low";
      return el("tr", { style: { animationDelay: i * 50 + "ms" } },
        el("td", { class: "url-cell", text: d.domain }), el("td", { text: d.count }),
        el("td", {}, el("span", { class: "score-pill lvl " + key, text: d.max_score })));
    }));
  }

  async function refresh() {
    const s = await loadStatCards();
    if (!s) { PG.toast("Could not load analytics", "error"); return; }
    donut(s.by_level, s.total);
    topChecks(s.top_checks);
    timeline(s.timeline);
    domains(s.top_domains);
  }

  // Real-time: redraw whenever a scan is added or removed.
  let timer;
  const live = () => { clearTimeout(timer); timer = setTimeout(refresh, 400); };
  ["pg:scan", "pg:deleted", "pg:cleared"].forEach((name) => document.addEventListener(name, live));
  refresh();
})();
