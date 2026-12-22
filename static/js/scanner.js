(() => {
  const { $, $$, el, api, toast, timeAgo, levelKey, loadStatCards, reducedMotion } = PG;
  const form = $("#scan-form");
  const input = $("#url-input");
  const button = $("#scan-button");
  const clearBtn = $("#clear-btn");
  const errorBox = $("#form-error");
  const shell = $(".input-shell");
  const scanning = $("#scanning");
  const resultCard = $("#result");
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  let scanningNow = false;

  function showError(msg) {
    errorBox.textContent = msg;
    shell.classList.remove("shake");
    void shell.offsetWidth;
    shell.classList.add("shake");
  }

  /* ---------- live prediction while typing ---------- */
  const preview = $("#live-preview");
  const meter = $("#lp-meter");
  const lpScore = $("#lp-score");
  const lpFlags = $("#lp-flags");
  let previewTimer, previewSeq = 0;

  async function runPreview() {
    const url = input.value.trim();
    const seq = ++previewSeq;
    if (!url || url.length < 4) { preview.hidden = true; return; }
    try {
      const p = await api("/api/preview", { method: "POST", body: { url } });
      if (seq !== previewSeq) return;               // a newer keystroke won
      preview.hidden = false;
      preview.classList.remove("error");
      meter.className = "lp-meter " + p.level_key;
      meter.firstElementChild.style.width = Math.max(p.risk_score, 3) + "%";
      lpScore.textContent = `${p.risk_score} · ${p.risk_level}`;
      lpScore.style.color = `var(--${p.level_key})`;
      lpFlags.replaceChildren(...(p.flags.length
        ? p.flags.map((f) => el("span", { text: `${f.title} +${f.weight}` }))
        : [el("span", { class: "ok", text: "No warning signs in the address" })]));
    } catch (err) {
      if (seq !== previewSeq) return;
      preview.hidden = false;
      preview.classList.add("error");
      lpFlags.replaceChildren(el("span", { text: err.message }));
    }
  }

  /* ---------- full scan ---------- */
  async function playSteps(request) {
    const steps = $$("#scan-steps span");
    steps.forEach((s) => s.classList.remove("active", "done"));
    scanning.hidden = false;
    let finished = false;
    request.then(() => { finished = true; }, () => { finished = true; });
    for (let i = 0; i < steps.length; i++) {
      steps[i].classList.add("active");
      await sleep(reducedMotion ? 0 : 280);
      // Hold on the last live-lookup step until the server has answered.
      if (i === steps.length - 2) while (!finished) await sleep(120);
      steps[i].classList.replace("active", "done");
    }
  }

  async function scan(url) {
    errorBox.textContent = "";
    if (!url.trim()) { showError("Please enter a URL to scan."); input.focus(); return; }
    if (scanningNow) return;
    scanningNow = true;
    previewSeq++;
    button.disabled = true;
    button.querySelector(".btn-label").textContent = "Analyzing";
    button.querySelector("svg").replaceWith(el("span", { class: "spinner" }));

    const request = api("/api/scan", { method: "POST", body: { url } });
    try {
      await Promise.all([request, playSteps(request)]);
      const result = await request;
      resultCard.hidden = false;
      resultCard.className = "card result-card level-" + result.level_key;
      resultCard.style.animation = "none"; void resultCard.offsetWidth; resultCard.style.animation = "";
      renderReport(resultCard, result);
      resultCard.scrollIntoView({ behavior: reducedMotion ? "auto" : "smooth", block: "start" });
      if (result.blocklisted) toast("Confirmed phishing: listed on a live blocklist", "error");
      else toast(`${result.risk_level}: score ${result.risk_score}/100`, result.level_key === "high" ? "error" : result.level_key === "medium" ? "info" : "success");
    } catch (err) {
      showError(err.message);
    } finally {
      scanningNow = false;
      scanning.hidden = true;
      button.disabled = false;
      button.querySelector(".btn-label").textContent = "Analyze URL";
      button.querySelector(".spinner")?.replaceWith(PG.icon("arrow"));
    }
  }

  form.addEventListener("submit", (e) => { e.preventDefault(); scan(input.value); });
  input.addEventListener("input", () => {
    clearBtn.hidden = !input.value;
    errorBox.textContent = "";
    clearTimeout(previewTimer);
    previewTimer = setTimeout(runPreview, 180);
  });
  clearBtn.addEventListener("click", () => { input.value = ""; clearBtn.hidden = true; preview.hidden = true; input.focus(); });
  $$("[data-example]").forEach((chip) => chip.addEventListener("click", () => {
    input.value = chip.dataset.example;
    clearBtn.hidden = false;
    runPreview();
    scan(input.value);
  }));

  const preset = new URLSearchParams(location.search).get("url");
  if (preset) { input.value = preset; clearBtn.hidden = false; scan(preset); }

  /* ---------- recent scans (live) ---------- */
  const list = $("#recent-list");
  function recentItem(s, i = 0) {
    const key = levelKey(s.risk_level);
    return el("li", { style: { animationDelay: i * 60 + "ms" } },
      el("span", { class: "score-pill lvl " + key, text: s.risk_score }),
      el("span", { class: "url", title: s.url, text: s.url }),
      el("span", { class: "lvl " + key, text: s.risk_level }),
      el("time", { datetime: s.scanned_at, text: timeAgo(s.scanned_at) }));
  }

  async function loadRecent() {
    try {
      const data = await api("/api/history?per_page=5");
      list.replaceChildren();
      if (!data.items.length) {
        list.append(el("li", { class: "empty-row", text: "No scans yet. Try one of the examples above." }));
        return;
      }
      data.items.forEach((s, i) => list.append(recentItem(s, i)));
    } catch (err) {
      list.replaceChildren(el("li", { class: "empty-row", text: err.message }));
    }
  }

  document.addEventListener("pg:scan", (e) => {
    list.querySelector(".empty-row")?.remove();
    const item = recentItem(e.detail);
    item.classList.add("flash");
    list.prepend(item);
    while (list.children.length > 5) list.lastElementChild.remove();
    loadStatCards();
  });
  document.addEventListener("pg:deleted", () => { loadRecent(); loadStatCards(); });
  document.addEventListener("pg:cleared", () => { loadRecent(); loadStatCards(); });
  setInterval(() => $$("#recent-list time").forEach((t) => { t.textContent = timeAgo(t.dateTime); }), 30000);

  loadRecent();
  loadStatCards();
  input.focus();
})();
