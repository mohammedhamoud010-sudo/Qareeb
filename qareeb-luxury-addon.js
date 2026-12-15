(function () {
  if (window.__qareebLuxuryAddonInitialized) return;
  window.__qareebLuxuryAddonInitialized = true;

  window.sanitizeText = function (input) {
    if (typeof input !== "string") return "";
    const el = document.createElement("div");
    el.textContent = input.trim();
    return el.innerHTML;
  };

  window.showLuxuryToast = function (message, type = "info") {
    const existing = document.getElementById("qareeb-luxury-toast");
    if (existing) existing.remove();

    const palette = {
      info: "#c8962e",
      success: "#1f9d55",
      warn: "#9e6e12",
      error: "#c93b3b"
    };

    const toast = document.createElement("div");
    toast.id = "qareeb-luxury-toast";
    toast.textContent = String(message || "");
    Object.assign(toast.style, {
      position: "fixed",
      bottom: "22px",
      left: "50%",
      transform: "translateX(-50%)",
      zIndex: "100000",
      padding: "11px 18px",
      borderRadius: "14px",
      background: "#fbf7ee",
      color: "#231d14",
      border: `1.5px solid ${palette[type] || palette.info}`,
      boxShadow: "0 12px 30px rgba(35, 29, 20, 0.22)",
      fontFamily: "'Cairo', system-ui, sans-serif",
      fontSize: "13.5px",
      fontWeight: "800",
      maxWidth: "90vw",
      textAlign: "center"
    });

    document.body.appendChild(toast);
    setTimeout(() => {
      if (toast && toast.parentNode) toast.remove();
    }, 3200);
  };

  window.guardedSubmit = function (key, cooldownMs, onAllowed) {
    const now = Date.now();
    const storageKey = "qareeb_guard_" + String(key || "default");
    let prev = 0;
    try {
      prev = Number(localStorage.getItem(storageKey) || 0);
    } catch (e) {}

    if (now - prev < cooldownMs) {
      const leftSec = Math.max(1, Math.ceil((cooldownMs - (now - prev)) / 1000));
      window.showLuxuryToast(`انتظر ${leftSec} ثانية قبل المحاولة مرة أخرى`, "warn");
      return false;
    }

    try {
      localStorage.setItem(storageKey, String(now));
    } catch (e) {}

    if (typeof onAllowed === "function") onAllowed();
    return true;
  };
})();
