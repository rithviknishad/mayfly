// Mayfly portal behaviour. Loaded in <head> without defer so the saved theme
// applies before first paint; everything else waits for the DOM.
(function () {
  "use strict";

  var KEY = "mayfly-theme"; // "system" | "light" | "dark"
  function readTheme() {
    try { return localStorage.getItem(KEY) || "system"; } catch (e) { return "system"; }
  }
  function applyTheme(t) {
    var root = document.documentElement;
    if (t === "light" || t === "dark") root.setAttribute("data-theme", t);
    else root.removeAttribute("data-theme");
    var btn = document.getElementById("theme-toggle");
    if (btn) {
      btn.querySelector("[data-theme-label]").textContent = t.charAt(0).toUpperCase() + t.slice(1);
      btn.setAttribute("aria-label", "Theme: " + t + ". Change theme");
    }
  }
  applyTheme(readTheme());

  function fmt(secs) {
    if (secs <= 0) return "0m";
    var d = Math.floor(secs / 86400), h = Math.floor((secs % 86400) / 3600), m = Math.floor((secs % 3600) / 60);
    if (d) return h ? d + "d " + h + "h" : d + "d";
    if (h) return m ? h + "h " + m + "m" : h + "h";
    if (m) return m + "m";
    return secs + "s";
  }

  // Countdowns: every element with data-expires (ISO) and data-lifetime (s).
  function tick() {
    var now = Date.now();
    document.querySelectorAll("[data-expires]").forEach(function (el) {
      var exp = Date.parse(el.getAttribute("data-expires"));
      if (isNaN(exp)) return;
      var life = parseInt(el.getAttribute("data-lifetime") || "0", 10);
      var left = Math.max(0, Math.round((exp - now) / 1000));
      var text = el.querySelector(".ttl-text");
      if (text) text.textContent = left > 0 ? fmt(left) + " left" : "expired";
      var bar = el.querySelector(".ttlbar > span");
      if (bar && life > 0) bar.style.width = Math.max(0, Math.min(100, (left / life) * 100)).toFixed(1) + "%";
      el.classList.toggle("low", left > 0 && (left < 900 || (life > 0 && left / life < 0.2)));
      el.classList.toggle("gone", left <= 0);
    });
  }

  function copyText(text, btn) {
    function done(ok) {
      if (!btn) return;
      var old = btn.getAttribute("data-label") || btn.textContent;
      btn.setAttribute("data-label", old);
      btn.textContent = ok ? "Copied" : "Select and copy";
      setTimeout(function () { btn.textContent = old; }, 1600);
    }
    try {
      navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(false); });
    } catch (e) { done(false); }
  }

  document.addEventListener("click", function (ev) {
    var t = ev.target;
    if (!(t instanceof Element)) return;

    var theme = t.closest("#theme-toggle");
    if (theme) {
      var order = ["system", "light", "dark"];
      var next = order[(order.indexOf(readTheme()) + 1) % order.length];
      try { localStorage.setItem(KEY, next); } catch (e) { /* private window: apply for this page only */ }
      applyTheme(next);
      return;
    }

    var copy = t.closest("[data-copy]");
    if (copy) {
      var src = copy.getAttribute("data-copy");
      var text = src.charAt(0) === "#" ? (document.querySelector(src) || {}).textContent || "" : src;
      copyText(text.trim(), copy);
      return;
    }

    // Copy whichever tab panel is visible inside a container.
    var copyActive = t.closest("[data-copy-active]");
    if (copyActive) {
      var box = document.querySelector(copyActive.getAttribute("data-copy-active"));
      var panel = box && box.querySelector("[role=tabpanel]:not([hidden]) pre");
      copyText(panel ? panel.textContent.trim() : "", copyActive);
      return;
    }

    var tab = t.closest("[role=tab][data-panel]");
    if (tab) {
      var list = tab.closest("[role=tablist]");
      list.querySelectorAll("[role=tab]").forEach(function (b) {
        var on = b === tab;
        b.setAttribute("aria-selected", String(on));
        b.tabIndex = on ? 0 : -1;
        var p = document.getElementById(b.getAttribute("data-panel"));
        if (p) p.hidden = !on;
      });
      // Remember the choice in a form field so a re-rendered preview keeps it.
      var keep = tab.getAttribute("data-remember");
      if (keep) {
        var field = document.querySelector(keep);
        if (field) field.value = tab.getAttribute("data-value") || "";
      }
      return;
    }

    var logtab = t.closest("[data-logtab]");
    if (logtab) {
      logtab.parentElement.querySelectorAll("[data-logtab]").forEach(function (b) {
        b.setAttribute("aria-pressed", String(b === logtab));
      });
    }
  });

  // Arrow keys move between tabs in a tablist.
  document.addEventListener("keydown", function (ev) {
    var tab = ev.target instanceof Element && ev.target.closest("[role=tab][data-panel]");
    if (!tab || (ev.key !== "ArrowRight" && ev.key !== "ArrowLeft")) return;
    var tabs = Array.prototype.slice.call(tab.closest("[role=tablist]").querySelectorAll("[role=tab]"));
    var i = tabs.indexOf(tab) + (ev.key === "ArrowRight" ? 1 : -1);
    var next = tabs[(i + tabs.length) % tabs.length];
    ev.preventDefault();
    next.focus();
    next.click();
  });

  // Don't refresh a list or panel out from under an open confirmation.
  document.addEventListener("htmx:beforeRequest", function (ev) {
    var el = ev.detail && ev.detail.elt;
    if (el && (el.id === "rows" || el.id === "live") && el.querySelector("details.confirm[open]")) {
      ev.preventDefault();
    }
  });

  // Close an open confirmation when clicking elsewhere or pressing Escape.
  document.addEventListener("click", function (ev) {
    document.querySelectorAll("details.confirm[open]").forEach(function (d) {
      if (!d.contains(ev.target)) d.open = false;
    });
  });
  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape") document.querySelectorAll("details.confirm[open]").forEach(function (d) { d.open = false; });
  });

  document.addEventListener("DOMContentLoaded", function () {
    applyTheme(readTheme());
    tick();
    setInterval(tick, 15000);
    document.body.addEventListener("htmx:afterSwap", function (ev) {
      tick();
      var pre = ev.target && ev.target.querySelector ? (ev.target.id === "logpre" ? ev.target : ev.target.querySelector("#logpre")) : null;
      if (pre) pre.scrollTop = pre.scrollHeight;
    });
    var pre = document.getElementById("logpre");
    if (pre) pre.scrollTop = pre.scrollHeight;
  });
})();
