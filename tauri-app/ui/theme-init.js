// Apply saved theme before paint to avoid dark->light flash
(function () {
  try {
    var pref = localStorage.getItem("netbat.uiTheme") || "dark";
    var resolved = pref === "system"
      ? (window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark")
      : pref;
    if (resolved !== "light" && resolved !== "dark") resolved = "dark";
    document.documentElement.setAttribute("data-theme", resolved);
  } catch (_) {}
})();
