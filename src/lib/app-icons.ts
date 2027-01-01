import type { Context } from "hono";
import type { Env } from "../env.js";
import { escapeHtml, scriptTag } from "./html.js";

/**
 * Application icons, as people and administrators see them, and the form
 * field that sets one.
 *
 * An icon is a URL on the app's row (`logo_uri`): one the administrator
 * typed, a catalog icon, or an uploaded image kept with the brand logos and
 * served from /brand/logo/. An app without one shows its initial.
 */

/** An app's icon in a tile, or its initial. The initial also shows when the image fails to load. */
export function appIcon(logo: string | null | undefined, name: string, size: "sm" | "md" | "lg" = "sm"): string {
  const initial = escapeHtml([...name.trim()][0]?.toUpperCase() || "?");
  return `<span class="app-icon app-icon-${size}" aria-hidden="true">${logo ? `<img src="${escapeHtml(logo)}" alt="" referrerpolicy="no-referrer" data-hide-on-error />` : ""}<b>${initial}</b></span>`;
}

/** An app's icon and name on one line, for a table cell; `nameHtml` is already escaped (or a link). */
export function appLabel(logo: string | null | undefined, name: string, nameHtml = escapeHtml(name)): string {
  return `<span class="app-label">${appIcon(logo, name)}<span>${nameHtml}</span></span>`;
}

/**
 * Admits these icons to this response's img-src: the CSP otherwise blocks
 * images from other sites. Each is named exactly, without its query (CSP
 * ignores it) and with the characters that would end a source or a directive
 * encoded. Icons on this host are already covered by 'self'.
 */
export function allowAppIcons(c: Context<{ Bindings: Env }>, logos: (string | null | undefined)[]): void {
  const own = new URL(c.req.url).origin;
  const sources = new Set<string>();
  for (const logo of logos) {
    if (!logo) continue;
    try {
      const url = new URL(logo);
      if (url.origin !== own && (url.protocol === "https:" || url.protocol === "http:")) sources.add(url.origin + url.pathname.replace(/;/g, "%3B").replace(/,/g, "%2C"));
    } catch {
      // Not a URL: nothing to admit, and the initial is shown.
    }
  }
  if (sources.size) c.header("X-FlareID-Img-Src", [...sources].join(" "));
}

/**
 * Shrinks the chosen image in the browser and puts it in the form as a PNG
 * data: URL. Only pixels are sent, so any format the browser can draw works
 * (SVG included, without its scripts). It travels as an ordinary field rather
 * than a file because "confirm it's you" can replay fields but not files
 * (step-up.ts, 64 KB for the whole form): hence the size ceiling.
 */
const ICON_FIELD_SCRIPT = `
(function () {
  var MAX_CHARS = 40000;
  document.querySelectorAll("[data-icon-field]").forEach(function (box) {
    var file = box.querySelector("[data-icon-file]");
    var data = box.querySelector("[data-icon-data]");
    var url = box.querySelector("[data-icon-url]");
    var tile = box.querySelector(".app-icon");
    var note = box.querySelector("[data-icon-note]");
    var clear = box.querySelector("[data-icon-clear]");
    function show(src) {
      var img = tile.querySelector("img");
      if (!src) { if (img) img.remove(); return; }
      if (!img) { img = document.createElement("img"); img.alt = ""; tile.insertBefore(img, tile.firstChild); }
      img.style.display = "";
      img.src = src;
    }
    function say(text, bad) { note.textContent = text; note.className = bad ? "error" : "muted"; }
    function refresh() { clear.style.display = data.value || url.value ? "" : "none"; }
    function shrink(img, vector) {
      var w = img.naturalWidth, h = img.naturalHeight;
      if (!w || !h) return "";
      var sides = [128, 96, 64];
      for (var i = 0; i < sides.length; i++) {
        var scale = sides[i] / Math.max(w, h);
        if (!vector) scale = Math.min(1, scale);
        var canvas = document.createElement("canvas");
        canvas.width = Math.max(1, Math.round(w * scale));
        canvas.height = Math.max(1, Math.round(h * scale));
        var ctx = canvas.getContext("2d");
        ctx.imageSmoothingQuality = "high";
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        var out = canvas.toDataURL("image/png");
        if (out.length <= MAX_CHARS) return out;
      }
      return "";
    }
    box.querySelector("[data-icon-choose]").addEventListener("click", function () { file.click(); });
    file.addEventListener("change", function () {
      var chosen = file.files && file.files[0];
      file.value = "";
      if (!chosen) return;
      var fail = function () { say("That file could not be read as an image. Try a PNG or JPEG.", true); };
      var reader = new FileReader();
      reader.onerror = fail;
      reader.onload = function () {
        var img = new Image();
        img.onerror = fail;
        img.onload = function () {
          var out = "";
          try { out = shrink(img, chosen.type === "image/svg+xml"); } catch (e) { out = ""; }
          if (!out) return fail();
          data.value = out;
          url.value = "";
          show(out);
          say("New icon ready. Save to apply it.");
          refresh();
          // Set after the picker's own change event: tell the form it changed.
          data.dispatchEvent(new Event("change", { bubbles: true }));
        };
        img.src = reader.result;
      };
      reader.readAsDataURL(chosen);
    });
    url.addEventListener("input", function () {
      data.value = "";
      show("");
      say(url.value ? "The icon at this address shows after you save." : "Save to apply the change.");
      refresh();
    });
    clear.addEventListener("click", function () {
      data.value = "";
      url.value = "";
      show("");
      say("Icon removed. Save to apply it.");
      refresh();
    });
    refresh();
  });
})();
`;

/** The "Icon" field of an app's form: posts `icon_data` (a chosen image) and `logo_uri` (an address). Read with postedIcon (services/app-icons.ts). */
export function appIconField(logo: string | null | undefined, name: string): string {
  return `
    <div data-icon-field>
      <label for="icon_choose">Icon</label>
      <div class="app-icon-field">
        ${appIcon(logo, name, "lg")}
        <button class="secondary" type="button" id="icon_choose" data-icon-choose>Choose image...</button>
        <button class="secondary" type="button" data-icon-clear style="display:none;">Remove</button>
        <input type="file" accept="image/*" data-icon-file hidden />
        <input type="hidden" name="icon_data" value="" data-icon-data />
      </div>
      <label for="logo_uri" style="font-weight:400;">Or use an image address</label>
      <input type="text" id="logo_uri" name="logo_uri" value="${escapeHtml(logo ?? "")}" placeholder="https://app.example.com/icon.png" data-icon-url />
      <p class="muted" style="margin-top:2px;" data-icon-note role="status">Shown wherever the app appears, here and to the people who use it. Square images look best. With none, the app shows its initial.</p>
    </div>
    ${scriptTag(ICON_FIELD_SCRIPT)}`;
}
