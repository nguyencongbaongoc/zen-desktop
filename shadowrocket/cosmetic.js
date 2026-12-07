// Zen Cosmetic Hiding for Shadowrocket (Optional Safari Helper)
// Runs only on targeted news pages configured in zen-cosmetic-optional.sgmodule.
(function () {
  "use strict";
  try {
    if (typeof $response === "undefined" || !$response || !$response.body) {
      $done({});
      return;
    }

    var headers = $response.headers || {};
    var contentType = "";
    for (var key in headers) {
      if (Object.prototype.hasOwnProperty.call(headers, key) && key.toLowerCase() === "content-type") {
        contentType = String(headers[key]).toLowerCase();
        break;
      }
    }
    if (contentType && contentType.indexOf("text/html") === -1) {
      $done({});
      return;
    }

    var body = String($response.body);
    if (body.indexOf("zen-cosmetic-style") !== -1) {
      $done({});
      return;
    }

    var css = [
      "ins.adsbygoogle,",
      "[id^='div-gpt-ad'],",
      "[id^='google_ads_iframe'],",
      "[data-ad-slot],",
      "[data-ad-client],",
      ".adsbygoogle,",
      ".ad-banner,",
      ".ads-banner,",
      ".banner-ads,",
      ".banner_ads,",
      ".box-quang-cao,",
      ".quang-cao,",
      "[class*='ads-container'],",
      "[id*='ads-container'],",
      ".ad-slot,",
      ".dfp-ad,",
      ".sponsored-banner",
      "{display:none!important;visibility:hidden!important;height:0!important;min-height:0!important;margin:0!important;padding:0!important;overflow:hidden!important;}"
    ].join("");

    var styleTag = "<style id=\"zen-cosmetic-style\">" + css + "</style>";
    var patched = body;
    if (/<\/head>/i.test(body)) {
      patched = body.replace(/<\/head>/i, styleTag + "</head>");
    } else if (/<\/body>/i.test(body)) {
      patched = body.replace(/<\/body>/i, styleTag + "</body>");
    } else {
      patched = styleTag + body;
    }

    $done({ body: patched });
  } catch (err) {
    $done({});
  }
})();
