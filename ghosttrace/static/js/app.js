/* GhostTrace shared front-end helpers */
(function () {
  "use strict";

  function toast(message, tone) {
    var wrap = document.getElementById("gt-toasts");
    if (!wrap) return;
    var el = document.createElement("div");
    el.className = "gt-toast" + (tone === "danger" ? " danger" : "");
    el.setAttribute("role", "status");
    el.textContent = String(message || "");
    wrap.appendChild(el);
    setTimeout(function () {
      el.style.transition = "opacity .3s ease";
      el.style.opacity = "0";
      setTimeout(function () { if (el.parentNode) el.parentNode.removeChild(el); }, 320);
    }, 4200);
  }

  async function apiFetch(url, options) {
    var opts = Object.assign({ headers: { "Accept": "application/json" } }, options || {});
    if (opts.body && typeof opts.body !== "string") {
      opts.headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
      opts.body = JSON.stringify(opts.body);
    }
    var res = await fetch(url, opts);
    var data = null;
    try { data = await res.json(); } catch (e) { data = null; }
    if (!res.ok) {
      var message = (data && data.error) || ("Request failed with HTTP " + res.status);
      var err = new Error(message);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  window.GT = { toast: toast, apiFetch: apiFetch };
})();
