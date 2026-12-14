/**
 * qareeb-site-integrator.js
 * وحدة ربط وتجهيز لموقع "قريب" (qareeb-nu.vercel.app)
 * تغطي:
 * 1. تنظيف النصوص والرسائل وحماية XSS والمدخلات
 * 2. حماية بيانات الموقع الجغرافي (إخفاء الإحداثيات الدقيقة وعرض المنطقة/الحي فقط)
 * 3. إدارة حالة المتصلين الحقيقيين (بدون أرقام ثابتة وهمية مثل 3)
 * 4. منطق المطابقة التدريجية حسب القرب
 * 5. ضبط ترويسات الأمان وبيانات المشاركة (Open Graph)
 * 6. حقن/تحديث عناصر واجهة المستخدم بأمان عبر DOM
 */

const QareebSiteIntegrator = (() => {
  const DEFAULT_CONFIG = {
    appName: "قريب",
    tagline: "مع قريب خلك قريب",
    maxMessageLength: 500,
    rateLimitWindowMs: 15000,
    rateLimitMaxActions: 8,
    tiers: ["neighborhood", "city", "region", "global"],
  };

  // --- 1. تنظيف النصوص والرسائل ---
  function sanitizeText(input, maxLength = DEFAULT_CONFIG.maxMessageLength) {
    if (typeof input !== "string") return "";

    // إزالة وسوم HTML وأحرف التحكم غير المرغوبة
    const stripped = input
      .replace(/<[^>]*>?/gm, "")
      .replace(/javascript:/gi, "")
      .replace(/on\w+\s*=/gi, "")
      .replace(/[\u0000-\u001F\u007F]/g, "")
      .trim();

    if (!stripped) return "";
    return stripped.slice(0, maxLength);
  }

  function escapeHtml(unsafeText) {
    return String(unsafeText ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  function validateChatPayload(rawMessage) {
    const cleaned = sanitizeText(rawMessage, DEFAULT_CONFIG.maxMessageLength);
    if (!cleaned) {
      return { valid: false, error: "الرسالة فارغة أو غير صالحة.", message: "" };
    }
    return { valid: true, error: null, message: cleaned };
  }

  // --- 2. حماية بيانات الموقع الجغرافي ---
  function buildSafeLocationLabel({ country = "السعودية", city = "", district = "" } = {}) {
    const safeCountry = sanitizeText(country, 40) || "السعودية";
    const safeCity = sanitizeText(city, 50);
    const safeDistrict = sanitizeText(district, 60);

    // لا نُرجع أبداً latitude أو longitude أو مسافات دقيقة
    const parts = [safeCountry, safeCity, safeDistrict].filter(Boolean);
    return {
      label: parts.join("، "),
      country: safeCountry,
      city: safeCity,
      district: safeDistrict,
    };
  }

  function stripSensitiveCoords(userObj) {
    if (!userObj || typeof userObj !== "object") return userObj;
    const clone = { ...userObj };
    delete clone.lat;
    delete clone.lng;
    delete clone.latitude;
    delete clone.longitude;
    delete clone.coords;
    delete clone.ip;
    return clone;
  }

  // --- 3. تحديد معدل الطلبات (Rate Limiting) ---
  function createRateLimiter(
    maxActions = DEFAULT_CONFIG.rateLimitMaxActions,
    windowMs = DEFAULT_CONFIG.rateLimitWindowMs
  ) {
    const timestamps = [];

    return function allowAction() {
      const now = Date.now();
      while (timestamps.length > 0 && now - timestamps[0] > windowMs) {
        timestamps.shift();
      }
      if (timestamps.length >= maxActions) {
        const retryAfterSec = Math.ceil((timestamps[0] + windowMs - now) / 1000);
        return {
          allowed: false,
          retryAfterSec,
          message: `تم تجاوز حد الإرسال المؤقت. انتظر ${retryAfterSec} ثانية.`,
        };
      }
      timestamps.push(now);
      return { allowed: true, retryAfterSec: 0, message: "" };
    };
  }

  // --- 4. عداد المتصلين الحقيقيين (بدون رقم 3 ثابت) ---
  function formatLivePresenceStatus(liveCount) {
    const count = Number.isFinite(Number(liveCount)) && Number(liveCount) >= 0
      ? Math.floor(Number(liveCount))
      : 0;

    if (count === 0) {
      return {
        count: 0,
        badgeText: "بانتظار المتصلين",
        detailText: "لا يوجد متصلون متاحون حالياً — يمكنك بدء الانتظار أو تجربة مطابقة أوسع.",
      };
    }

    if (count === 1) {
      return {
        count: 1,
        badgeText: "1 متصل الآن",
        detailText: "يوجد متصل واحد نشط حالياً.",
      };
    }

    return {
      count,
      badgeText: `${count} متصل الآن`,
      detailText: `يوجد ${count} متصلين نشطين حالياً.`,
    };
  }

  // --- 5. منطق المطابقة التدريجية حسب القرب ---
  function findBestMatch(currentUser, candidates = [], tierIndex = 0) {
    const safeCurrent = stripSensitiveCoords(currentUser);
    const safeCandidates = Array.isArray(candidates)
      ? candidates.map(stripSensitiveCoords).filter((c) => c && c.id && c.id !== safeCurrent.id && c.isAvailable !== false)
      : [];

    const currentTier = DEFAULT_CONFIG.tiers[tierIndex] || "global";

    const matches = safeCandidates.filter((candidate) => {
      if (currentTier === "neighborhood") {
        return (
          safeCurrent.district &&
          candidate.district &&
          safeCurrent.district === candidate.district &&
          safeCurrent.city === candidate.city
        );
      }
      if (currentTier === "city") {
        return safeCurrent.city && candidate.city && safeCurrent.city === candidate.city;
      }
      if (currentTier === "region") {
        return safeCurrent.country && candidate.country && safeCurrent.country === candidate.country;
      }
      return true;
    });

    if (matches.length > 0) {
      const chosen = matches[Math.floor(Math.random() * matches.length)];
      return {
        matched: true,
        tier: currentTier,
        partner: chosen,
      };
    }

    if (tierIndex + 1 < DEFAULT_CONFIG.tiers.length) {
      return findBestMatch(safeCurrent, safeCandidates, tierIndex + 1);
    }

    return {
      matched: false,
      tier: currentTier,
      partner: null,
    };
  }

  // --- 6. ضبط ترويسات الأمان وبيانات المشاركة (Open Graph) ---
  function applySecurityAndMetaTags({
    title = "قريب | مع قريب خلك قريب",
    description = "تواصل مع القريب والأقرب لك بروق واحترام وخصوصية.",
    url = "https://qareeb-nu.vercel.app/",
  } = {}) {
    if (typeof document === "undefined") return;

    document.title = sanitizeText(title, 120);

    const ensureMeta = (attrName, attrValue, contentValue) => {
      let el = document.querySelector(`meta[${attrName}="${attrValue}"]`);
      if (!el) {
        el = document.createElement("meta");
        el.setAttribute(attrName, attrValue);
        document.head.appendChild(el);
      }
      el.setAttribute("content", sanitizeText(contentValue, 220));
    };

    ensureMeta("name", "description", description);
    ensureMeta("name", "referrer", "strict-origin-when-cross-origin");
    ensureMeta("property", "og:title", title);
    ensureMeta("property", "og:description", description);
    ensureMeta("property", "og:type", "website");
    ensureMeta("property", "og:url", url);
  }

  // --- 7. ربط واجهة الموقع بأمان ---
  function bindToPage({ presenceSelector, onPresenceUpdate, messageInputSelector, chatListSelector }) {
    if (typeof document === "undefined") return;

    applySecurityAndMetaTags();

    const rateLimiter = createRateLimiter();

    // تحديث عداد المتصلين عند توفر قيمة حقيقية أو إظهار الحالة الواقعية
    if (typeof onPresenceUpdate === "function") {
      onPresenceUpdate(formatLivePresenceStatus(0));
    } else if (presenceSelector) {
      const badgeEl = document.querySelector(presenceSelector);
      if (badgeEl) {
        const status = formatLivePresenceStatus(0);
        badgeEl.textContent = status.badgeText;
      }
    }

    // ربط نموذج الرسائل إن وُجد لتنظيف النصوص وعرضها بأمان
    if (messageInputSelector && chatListSelector) {
      const inputEl = document.querySelector(messageInputSelector);
      const listEl = document.querySelector(chatListSelector);

      if (inputEl && listEl && inputEl.form) {
        inputEl.form.addEventListener("submit", (event) => {
          event.preventDefault();
          const limitCheck = rateLimiter();
          if (!limitCheck.allowed) {
            alert(limitCheck.message);
            return;
          }

          const check = validateChatPayload(inputEl.value);
          if (!check.valid) {
            return;
          }

          const item = document.createElement("div");
          item.className = "qareeb-msg";
          // textContent يضمن عدم تنفيذ أي كود HTML/JS
          item.textContent = check.message;
          listEl.appendChild(item);
          inputEl.value = "";
        });
      }
    }
  }

  return {
    DEFAULT_CONFIG,
    sanitizeText,
    escapeHtml,
    validateChatPayload,
    buildSafeLocationLabel,
    stripSensitiveCoords,
    createRateLimiter,
    formatLivePresenceStatus,
    findBestMatch,
    applySecurityAndMetaTags,
    bindToPage,
  };
})();

if (typeof module !== "undefined" && module.exports) {
  module.exports = QareebSiteIntegrator;
}
