/* Renders a scan result into a container that holds the _result.html markup. */
function renderReport(root, result) {
  const { $, $$, el, icon, countUp, levelKey, toast } = PG;
  const key = result.level_key || levelKey(result.risk_level);
  const q = (name) => $(`[data-${name}]`, root);

  // gauge + score
  const gauge = q("gauge");
  gauge.className = "gauge " + key;
  const fill = q("gauge-fill");
  const circumference = 2 * Math.PI * 52;
  fill.style.transition = "none";
  fill.style.strokeDashoffset = circumference;
  fill.getBoundingClientRect();
  fill.style.transition = "";
  requestAnimationFrame(() => {
    fill.style.strokeDashoffset = circumference * (1 - result.risk_score / 100);
  });
  const score = q("score");
  score.dataset.value = 0;
  countUp(score, result.risk_score, { duration: 1300 });

  const badge = q("badge");
  badge.className = "risk-badge " + key;
  badge.textContent = result.risk_level;
  q("verdict").textContent = result.verdict || "";
  q("url").textContent = result.url;
  const checks = (result.checks || []).map((c) => ({ ...c, status: c.status || (c.passed ? "pass" : "fail") }));
  const count = (st) => checks.filter((c) => c.status === st).length;
  q("passed").textContent = count("pass");
  q("failed").textContent = count("fail");
  q("skipped").textContent = count("skip");
  q("skipped-wrap").hidden = !count("skip");

  // blocklist banner
  const feedHit = result.intel && result.intel.feed;
  q("blocklist").hidden = !feedHit;
  if (feedHit) q("blocklist-text").textContent = `Listed on the ${feedHit.source} live phishing feed (${feedHit.match}).`;

  // live intelligence facts
  const intelBox = q("intel");
  intelBox.replaceChildren();
  const intel = result.intel;
  if (intel) {
    const facts = [];
    if (intel.domain_age_days != null) {
      const d = intel.domain_age_days;
      const age = d >= 365 ? `${(d / 365.25).toFixed(1)} years` : `${d} day${d === 1 ? "" : "s"}`;
      facts.push(["clock", "Domain age", age, d < 30 ? "high" : d < 180 ? "medium" : "low"]);
    }
    if (intel.domain_created) facts.push(["file", "Registered", new Date(intel.domain_created).toLocaleDateString(undefined, { dateStyle: "medium" }), ""]);
    if (intel.ip_addresses) facts.push(["globe", "Resolves to", intel.ip_addresses.length ? intel.ip_addresses[0] : "Nothing (no DNS)", intel.ip_addresses.length ? "" : "medium"]);
    facts.push(["shield", "Blocklists", feedHit ? "Listed" : "Not listed", feedHit ? "high" : "low"]);
    facts.forEach(([ic, label, value, tone], i) => intelBox.append(
      el("div", { class: "fact " + tone, style: { animationDelay: i * 80 + "ms" } }, icon(ic), el("small", { text: label }), el("strong", { text: value }))));
    intelBox.prepend(el("span", { class: "live-tag" }, el("span", { class: "pulse-dot sm" }), "Live intel"));
  }
  intelBox.hidden = !intel;
  q("note").textContent = result.note || "This is a rule-based estimate, not proof that a site is safe or malicious.";

  // URL anatomy
  const anatomy = result.anatomy;
  q("anatomy-wrap").hidden = !anatomy;
  if (anatomy) {
    const bar = q("anatomy");
    bar.replaceChildren();
    const parts = [
      ["scheme", anatomy.scheme + "://", "scheme"],
      ["sub", anatomy.subdomain ? anatomy.subdomain + "." : "", "subdomain"],
      ["domain", anatomy.domain, "domain"],
      ["port", anatomy.port ? ":" + anatomy.port : "", "port"],
      ["path", anatomy.path && anatomy.path !== "/" ? anatomy.path : "", "path"],
      ["query", anatomy.query ? "?" + anatomy.query : "", "query"],
    ];
    parts.filter((p) => p[1]).forEach(([cls, text, label], i) => {
      bar.append(el("span", { class: "seg " + cls, style: { animationDelay: i * 90 + "ms" } }, text, el("small", { text: label })));
    });
  }

  // checks list
  const list = q("checks");
  const draw = (filter) => {
    list.replaceChildren();
    const rank = { fail: 0, skip: 1, pass: 2 };
    const sorted = [...checks].sort((a, b) => rank[a.status] - rank[b.status] || b.weight - a.weight);
    const shown = sorted.filter((c) => filter === "all" || (filter === "failed" ? c.status === "fail" : c.status === "pass"));
    if (!checks.length) {
      (result.reasons || []).forEach((r, i) => list.append(el("div", { class: "check fail", style: { animationDelay: i * 50 + "ms" } },
        el("span", { class: "check-icon" }, icon("alert")), el("div", {}, el("p", { text: r })))));
      return;
    }
    if (!shown.length) {
      list.append(el("p", { class: "check-empty", text: filter === "failed" ? "Nothing flagged. Every check passed." : "No checks passed." }));
      return;
    }
    shown.forEach((c, i) => {
      const ic = { pass: "check", fail: "x", skip: "clock" }[c.status];
      list.append(el("div", { class: "check " + c.status + (c.category === "Threat intel" ? " intel" : ""), style: { animationDelay: Math.min(i, 24) * 40 + "ms" } },
        el("span", { class: "check-icon" }, icon(ic)),
        el("div", {},
          el("div", { class: "check-title" }, c.title, el("em", { text: c.category }), c.status === "fail" ? el("b", { text: "+" + c.weight }) : null),
          el("p", { text: c.detail }))));
    });
  };
  const seg = q("filter");
  $$("button", seg).forEach((b) => b.classList.toggle("active", b.dataset.f === "all"));
  seg.onclick = (e) => {
    const btn = e.target.closest("button");
    if (!btn) return;
    $$("button", seg).forEach((b) => b.classList.toggle("active", b === btn));
    draw(btn.dataset.f);
  };
  draw("all");

  // copy report
  q("copy").onclick = async () => {
    const lines = [
      `ThreatLens report`,
      `URL: ${result.url}`,
      `Result: ${result.risk_level} (${result.risk_score}/100)`,
      result.verdict || "",
      "",
      "Warning signs:",
      ...(checks.length ? checks.filter((c) => c.status === "fail").map((c) => `- ${c.title}: ${c.detail}`) : (result.reasons || []).map((r) => "- " + r)),
    ];
    try {
      await navigator.clipboard.writeText(lines.join("\n"));
      toast("Report copied to clipboard", "success");
    } catch {
      toast("Could not access the clipboard", "error");
    }
  };
}
