(() => {
  const { $, el, api, timeAgo } = PG;
  const box = $("#feed-list");

  function render(status) {
    if (!status.feeds.length) return;
    box.replaceChildren(...status.feeds.map((f) => el("div", { class: "feed" },
      el("span", { class: "pulse-dot sm" + (f.entries ? "" : " off") }),
      el("div", {}, el("strong", { text: f.name }),
        el("small", { text: f.entries ? `Updated ${timeAgo(f.updated)}` : (f.error ? "Download failed, retrying" : "Downloading…") })),
      el("b", { text: f.entries.toLocaleString() }))));
  }

  api("/api/intel").then(render).catch(() => box.replaceChildren(el("p", { text: "Feed status unavailable." })));
  document.addEventListener("pg:intel", (e) => render(e.detail));
})();
