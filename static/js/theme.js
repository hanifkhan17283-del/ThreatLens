// Runs in <head> so the saved theme applies before the first paint.
(function () {
  var saved = null;
  try { saved = localStorage.getItem("pg-theme"); } catch (e) {}
  document.documentElement.dataset.theme = saved === "dark" ? "dark" : "light";
})();
