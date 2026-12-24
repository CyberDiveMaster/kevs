const HTML_ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

// Formatters below build HTML strings that Tabulator inserts directly into
// the cell, so any value coming from the (externally-sourced) KEV data must
// be escaped here rather than trusted as-is.
function escapeHtml(str) {
  return String(str).replace(/[&<>"']/g, (c) => HTML_ESCAPES[c]);
}

function naFormatter(cell) {
  const v = cell.getValue();
  if (v === null || v === undefined || v === "") {
    return '<span class="na-cell">-</span>';
  }
  return escapeHtml(v);
}

function truncateFormatter(maxLen) {
  return function (cell) {
    const v = cell.getValue();
    if (v === null || v === undefined || v === "") {
      return '<span class="na-cell">-</span>';
    }
    const str = String(v);
    return str.length <= maxLen ? escapeHtml(str) : escapeHtml(str.slice(0, maxLen)) + "…";
  };
}

function fullValueTooltip(e, cell) {
  return cell.getValue() || "";
}

// Date Published (cve.org) comes as a full ISO timestamp
// ("2021-12-10T00:00:00.000Z"); Active Since is already date-only, built
// from each catalog's own date-added field. Slicing both to the first 10
// chars keeps the two date columns visually consistent -- a no-op for
// values that are already just a date.
function dateFormatter(cell) {
  const v = cell.getValue();
  if (v === null || v === undefined || v === "") {
    return '<span class="na-cell">-</span>';
  }
  return escapeHtml(String(v).slice(0, 10));
}

function withVersionHint(cell, formattedValue) {
  const version = cell.getRow().getData().cvss_version;
  return version ? `${formattedValue} <span class="cvss-version-hint">v${escapeHtml(version)}</span>` : formattedValue;
}

function cvssScoreFormatter(cell) {
  const v = cell.getValue();
  if (v === null || v === undefined || v === "") {
    return '<span class="na-cell">-</span>';
  }
  return withVersionHint(cell, escapeHtml(v));
}

// EPSS score (0-1 probability) is shown as a percentage, with its
// percentile rank folded in as a small hint -- same "primary value +
// muted supplementary detail" pattern as CVSS's version hint, rather
// than a separate column, since percentile only makes sense relative to
// EPSS itself, not as an independent metric. Links to FIRST.org's own
// per-CVE API result -- there's no human-facing detail page on
// first.org for a single CVE, only this raw JSON endpoint.
// Rounds a raw 0-1 EPSS delta to a percentage-point figure at the same
// 1-decimal precision it's displayed at, and normalizes -0 to 0 -- a
// delta that's technically a tiny negative float (subtraction noise
// between two ~equal EPSS values) would otherwise round to "-0.0pp" and
// still trigger the "down" arrow/color despite showing as unchanged.
function roundPp(delta) {
  const pp = Math.round(delta * 1000) / 10;
  return pp === 0 ? 0 : pp; // Math.round can itself produce -0
}

function formatPp(pp) {
  const sign = pp > 0 ? "+" : "";
  return `${sign}${pp.toFixed(1)}pp`;
}

// Trend uses the longest of 30d/7d/1d that actually has a snapshot for
// this CVE (see fetch_epss.py) -- a fixed 30-day window would show "-"
// for most freshly-published/freshly-KEV-listed CVEs, which is exactly
// the population a trend indicator is most useful for. The other
// available windows (if any) are folded into the tooltip rather than
// shown inline, to keep the cell itself scannable.
function epssFormatter(cell) {
  const row = cell.getRow().getData();
  const v = cell.getValue();
  if (v === null || v === undefined) {
    return '<span class="na-cell">-</span>';
  }
  const pct = (v * 100).toFixed(1);

  const percentile = row.epss_percentile;
  const percentileHint = (percentile === null || percentile === undefined)
    ? ""
    : ` <span class="cvss-version-hint">${Math.round(percentile * 100)}th</span>`;

  const windowDays = row.epss_trend_window;
  const trendDelta = row.epss_trend_delta;
  let trendHint = "";
  let trendTitle = "";
  if (windowDays !== null && windowDays !== undefined && trendDelta !== null && trendDelta !== undefined) {
    const pp = roundPp(trendDelta);
    const trendClass = pp > 0 ? "epss-trend-up" : pp < 0 ? "epss-trend-down" : "";
    const arrow = pp > 0 ? "▲" : pp < 0 ? "▼" : "";
    trendHint = ` <span class="cvss-version-hint ${trendClass}">${arrow}${formatPp(pp)}/${windowDays}d</span>`;

    const otherWindows = Object.entries(row.epss_deltas || {})
      .filter(([days]) => Number(days) !== windowDays)
      .sort(([a], [b]) => Number(b) - Number(a))
      .map(([days, d]) => `${days}d: ${formatPp(roundPp(d))}`);
    trendTitle = ` -- change over ${windowDays}d: ${formatPp(pp)}` +
      (otherWindows.length ? ` (${otherWindows.join(", ")})` : "");
  }

  const cveId = row.cve_id;
  const url = `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cveId)}`;
  const title = escapeHtml(`FIRST.org EPSS data for this CVE (raw JSON)${trendTitle}`);
  return `<a href="${url}" target="_blank" rel="noopener" title="${title}">${pct}%</a>${percentileHint}${trendHint}`;
}

function epssMinFilterFunc(headerValue, rowValue) {
  if (headerValue === "" || headerValue === null || headerValue === undefined) return true;
  const min = Number(headerValue);
  if (Number.isNaN(min)) return true;
  return rowValue !== null && rowValue !== undefined && Number(rowValue) * 100 >= min;
}

function cveLinkFormatter(cell) {
  const v = cell.getValue();
  if (!v) return "";
  return `<a href="https://www.cve.org/CVERecord?id=${encodeURIComponent(v)}" target="_blank" rel="noopener">${escapeHtml(v)}</a>`;
}

// --- Per-catalog presence columns ---
// Each cell shows a checkmark linking to that catalog's page for this CVE
// when listed, or a plain dash when not. The underlying field always holds
// the catalog's own "date added" (or null), not a bare boolean -- kept
// around so Active Since can be computed from it, and so a future column
// could show it directly if useful.

const CATALOG_URL_BUILDERS = {
  cisa_added: (row) => `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=${encodeURIComponent(row.cve_id)}`,
  // Confirmed HTTP 200 for a real EUVD ID at development time (though the
  // page is a React SPA, so the actual rendered content wasn't verified
  // in a browser).
  enisa_added: (row) => row.enisa_id
    ? `https://euvd.enisa.europa.eu/vulnerability/${encodeURIComponent(row.enisa_id)}`
    : null,
  // CIRCL's per-entry KEV page is the one that actually displays the
  // date this column shows ("Status Updated At" / "First Seen At"). The
  // generic /vuln/{CVE} page only carries a small badge linking here,
  // with all four catalogs' entries mixed together, so the number here
  // couldn't be checked against it. Falls back to that generic page for
  // rows built before circl_entry_uuid existed.
  circl_added: (row) => row.circl_entry_uuid
    ? `https://vulnerability.circl.lu/known-exploited-vulnerabilities-catalog/${encodeURIComponent(row.circl_entry_uuid)}`
    : `https://vulnerability.circl.lu/vuln/${encodeURIComponent(row.cve_id)}`,
  // Shadowserver's Dashboard has no page per CVE. This is its time-series
  // chart narrowed to the one vulnerability: the attacking IP addresses
  // its honeypots counted per day, by country. The address is the one the
  // page itself gives as its canonical link for that choice (read
  // 2026-12-23). A CVE last seen within the 90 days of Shadowserver's
  // list gets those 90 days; an older one gets a year, the longest range
  // the page offers. One last seen longer ago than that is in none of the
  // chart's ranges (122 of 1,546 on 2026-12-23), so its checkmark opens
  // CIRCL's page for the CVE instead: CIRCL keeps a copy of Shadowserver's
  // record, and it is where this column's date for such a CVE comes from.
  shadowserver_added: (row) => {
    const days = shadowserverDaysSinceSeen(row);
    if (days !== Infinity && days > 365) return `https://vulnerability.circl.lu/vuln/${encodeURIComponent(row.cve_id)}`;
    return "https://dashboard.shadowserver.org/statistics/honeypot/vulnerability/time-series/"
      + `?date_range=${days < 90 ? 90 : 365}`
      + `&vulnerability=${encodeURIComponent(String(row.cve_id).toLowerCase())}`
      + "&dataset=unique_ips&limit=100&group_by=geo&style=stacked";
  },
  // Requires a (free) VulnCheck account to actually view -- there is no
  // public, unauthenticated per-CVE page for the VulnCheck community KEV.
  vulncheck_added: (row) => `https://console.vulncheck.com/cve/${encodeURIComponent(row.cve_id)}`,
};

// --- Shadowserver: how recently a CVE was seen attacked ---
// The day Shadowserver's list is for (meta.json's shadowserver_observed_on,
// set when meta.json arrives). "How long ago" is counted from it, not from
// today: it is the latest day anything could have been seen.
let shadowserverObservedOn = null;

// Whole days from a row's last sighting to the day of the list; Infinity
// when either is unknown.
function shadowserverDaysSinceSeen(row) {
  if (!row.shadowserver_last_seen || !shadowserverObservedOn) return Infinity;
  const days = Math.round((new Date(shadowserverObservedOn) - new Date(row.shadowserver_last_seen)) / 86400000);
  return Number.isFinite(days) ? Math.max(days, 0) : Infinity;
}

// What the two dates of a Shadowserver cell are, for its hover text.
function shadowserverCellNote(row) {
  const lines = [`First attack attempt seen by Shadowserver's honeypots: ${String(row.shadowserver_added).slice(0, 10)}`];
  if (row.shadowserver_last_seen) {
    const days = shadowserverDaysSinceSeen(row);
    const ago = days === Infinity ? ""
      : days === 0 ? ` (the latest day of Shadowserver's data)`
        : ` (${days} day${days === 1 ? "" : "s"} before the latest day of Shadowserver's data, ${shadowserverObservedOn})`;
    lines.push(`Latest: ${String(row.shadowserver_last_seen).slice(0, 10)}${ago}`);
  }
  return lines.join("\n");
}

// field -> what to add to a cell's hover text, for a catalog whose date
// needs saying what it is.
const CATALOG_CELL_NOTES = {
  shadowserver_added: shadowserverCellNote,
};

function catalogFormatter(field) {
  const urlBuilder = CATALOG_URL_BUILDERS[field];
  return function (cell) {
    const v = cell.getValue();
    if (!v) return '<span class="na-cell">-</span>';
    const row = cell.getRow().getData();
    // Emphasize the DATE hint itself (bold, full opacity instead of the
    // usual muted 0.5) rather than filling the whole cell's background,
    // when this is (one of) the earliest catalog(s) to list the CVE --
    // i.e. it's the catalog computeActiveSince's date actually came
    // from. A whole-cell fill reads as "notable" without saying why; the
    // date itself is the actual reason, so highlighting that directly is
    // both more precise and less visually loud scanning down a column.
    // Recomputed live, so excluding a catalog via its header x button
    // can hand this to whichever catalog is now earliest among what's
    // left. No new color introduced (stays greyscale, unlike the
    // earlier amber-fill version) so it can't clash with anything else.
    const isEarliest = !excludedCatalogs.has(field) && v === computeActiveSince(row);
    const cellNote = CATALOG_CELL_NOTES[field];
    const titleText = (isEarliest ? "Earliest listing among included catalogs" : "View on this catalog")
      + (cellNote ? `\n${cellNote(row)}` : "");
    const url = urlBuilder(row);
    // v is already the catalog's own "date added" (YYYY-MM-DD) -- shown
    // as a small hint next to the checkmark, same style as the CVSS
    // version / EPSS percentile hints elsewhere.
    const dateHintClass = isEarliest ? "cvss-version-hint earliest-date-hint" : "cvss-version-hint";
    const dateHint = ` <span class="${dateHintClass}">${escapeHtml(String(v).slice(0, 10))}</span>`;
    const mark = url
      ? `<a href="${url}" target="_blank" rel="noopener" class="catalog-link" title="${escapeHtml(titleText)}">&#x2713;</a>`
      : "&#x2713;";
    return mark + dateHint;
  };
}

const CATALOG_FIELDS = Object.keys(CATALOG_URL_BUILDERS);
const CATALOG_LABELS = {
  cisa_added: "CISA", enisa_added: "ENISA", circl_added: "CIRCL",
  shadowserver_added: "Shadowserver",
  vulncheck_added: "VulnCheck",
};

// Each catalog's own top-level page (not a per-CVE deep link, which is
// what the checkmark cells already link to -- this is just "what is
// this catalog").
const CATALOG_HOME_URLS = {
  cisa_added: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
  enisa_added: "https://euvd.enisa.europa.eu/",
  circl_added: "https://vulnerability.circl.lu/known-exploited-vulnerabilities-catalog/",
  // The whole list, not its top 100: the page's form starts at "Limit 100"
  // unless the address names the category and statistic.
  shadowserver_added: "https://dashboard.shadowserver.org/statistics/honeypot/vulnerability/monitoring/?category=monitoring&statistic=unique_ips",
  vulncheck_added: "https://console.vulncheck.com/browse/kev",
};

// What the link on a column's name opens, where "<name>'s KEV catalog"
// would be the wrong word for it.
const CATALOG_HOME_TITLES = {
  shadowserver_added: "Open Shadowserver's list of exploited vulnerabilities",
};

// Explains what "Yes" in this column actually scopes to -- shown on the
// column header (via catalogTitleFormatter), not per-cell, since it's a
// property of the whole column rather than any individual CVE.
const CATALOG_SCOPE_NOTES = {
  enisa_added: "Column shows ENISA's own EU-specific findings only -- excludes CVEs ENISA's EUVD simply mirrors from CISA KEV.",
  circl_added: "Column shows CIRCL's own original curation only -- excludes CVEs CIRCL mirrors from other sources such as CISA, ENISA, or Shadowserver. Date is the entry's \"Asserted At\" (the GCVE BCP-07 field that mirrors \"date added\" in other KEV lists), falling back to \"First Seen At\" on the few entries that omit it.",
  shadowserver_added: "Not a curated catalog: the CVEs that Shadowserver's honeypot sensors have seen attack attempts for. It shows that a flaw is being tried in the wild, not that an attack succeeded. Date is the first day an attempt was seen (the record starts in October 2023). Rest the mouse on a checkmark for the latest day.",
  vulncheck_added: "Requires a free VulnCheck account to view.",
};

// --- "Exclude this catalog from the union" -- a small x button in each
// catalog column's header. Excluding a catalog hides its column AND
// drops any row that ONLY qualified for the table through that catalog
// (i.e. isn't Yes in any of the still-active catalogs), since the whole
// table is built as "listed in at least one of these". Excluded
// catalogs stay recoverable via a chip in the toolbar rather than being
// gone for good -- there's no other way back once a column is hidden.
const excludedCatalogs = new Set();
const excludedCatalogsEl = document.getElementById("excluded-catalogs");

function renderExcludedChips() {
  excludedCatalogsEl.innerHTML = "";
  if (excludedCatalogs.size === 0) return;
  const label = document.createElement("span");
  label.classList.add("excluded-label");
  label.textContent = "Excluded:";
  excludedCatalogsEl.appendChild(label);
  for (const field of CATALOG_FIELDS) {
    if (!excludedCatalogs.has(field)) continue;
    const chip = document.createElement("button");
    chip.type = "button";
    chip.classList.add("excluded-chip");
    chip.textContent = `${CATALOG_LABELS[field]} ×`;
    chip.title = `Restore ${CATALOG_LABELS[field]}`;
    chip.addEventListener("click", () => restoreCatalog(field));
    excludedCatalogsEl.appendChild(chip);
  }
}

function excludeCatalog(field) {
  excludedCatalogs.add(field);
  const column = table.getColumn(field);
  if (column) column.hide();
  table.refreshFilter();
  table.redraw(true); // re-run formatters -- Active Since depends on excludedCatalogs, not just row data
  renderExcludedChips();
  updateURLFromState();
}

function restoreCatalog(field) {
  excludedCatalogs.delete(field);
  const column = table.getColumn(field);
  if (column) column.show();
  table.refreshFilter();
  table.redraw(true);
  renderExcludedChips();
  updateURLFromState();
}

// A row qualifies as long as it's Yes in at least one catalog that
// hasn't been excluded. Runs alongside (ANDed with) the normal header
// filters via table.addFilter -- see near table construction below.
function catalogUnionFilter(rowData) {
  return CATALOG_FIELDS.some((field) => !excludedCatalogs.has(field) && rowData[field]);
}

// Plain link-only column header (no exclude button, unlike
// catalogTitleFormatter) -- just the title text itself linking out to a
// reference page. The link fills the whole title, so the column's hover
// text (see COLUMN_HELP) has to sit on the link itself to be seen at all.
function linkTitleFormatter(label, url, help) {
  return function () {
    const link = document.createElement("a");
    link.classList.add("header-link");
    link.href = url;
    link.target = "_blank";
    link.rel = "noopener";
    link.textContent = label;
    link.title = help || `About ${label}`;
    link.addEventListener("click", (e) => e.stopPropagation());
    return link;
  };
}

function catalogTitleFormatter(field) {
  const label = CATALOG_LABELS[field];
  const homeUrl = CATALOG_HOME_URLS[field];
  const scopeNote = CATALOG_SCOPE_NOTES[field];
  return function () {
    const wrapper = document.createElement("span");
    wrapper.classList.add("catalog-header-title");

    const text = document.createElement("a");
    text.href = homeUrl;
    text.target = "_blank";
    text.rel = "noopener";
    text.textContent = label;
    const openText = CATALOG_HOME_TITLES[field] || `Open ${label}'s KEV catalog`;
    text.title = scopeNote ? `${openText}. ${scopeNote}` : openText;
    // Stops the click from also reaching Tabulator's own header-click
    // (sort) listener -- the link still navigates normally, this only
    // blocks the click from bubbling up to that ancestor listener.
    text.addEventListener("click", (e) => e.stopPropagation());

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.classList.add("catalog-hide-btn");
    closeBtn.textContent = "×";
    closeBtn.title = `Exclude ${label} from the table`;
    // Stops the click from also reaching Tabulator's own header-click
    // (sort) listener, which is attached higher up the same DOM chain.
    closeBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      excludeCatalog(field);
    });

    wrapper.appendChild(text);
    wrapper.appendChild(closeBtn);
    return wrapper;
  };
}

// --- A catalog column whose name is too long for its header ---
// Every catalog column has the same width. "Shadowserver", its x button
// and the sort arrow need a little more than that, and how much more
// depends on the visitor's font (the page uses the system's own). Left
// alone, the x slides under the arrow and the name ends in "...".
//
// So a name that does not fit is tightened until it does, in this order:
// the gaps around the x, then the space between the letters (to -0.6px at
// most), then the size of the letters (to 12px at least). A name that
// fits is not touched, so the other four headers stay exactly as they
// were. Everything is set on the elements themselves: nothing here
// depends on a style sheet, which a browser may still hold an older copy
// of right after an update.
const CATALOG_HEADER_GAP = 3; // px to keep between the x and the sort arrow

function fitCatalogHeaders() {
  for (const field of CATALOG_FIELDS) {
    const column = table.getColumn(field);
    if (!column || !column.isVisible()) continue; // a hidden header has no size to measure
    const el = column.getElement();
    const title = el.querySelector(".tabulator-col-title");
    const wrap = el.querySelector(".catalog-header-title");
    const arrow = el.querySelector(".tabulator-arrow");
    if (!title || !wrap || !arrow) continue;
    const name = wrap.querySelector("a");
    const closeBtn = wrap.querySelector(".catalog-hide-btn");
    // Start from the style sheet's own look every time (the column may
    // have been made wider since the last call).
    for (const [node, props] of [[title, ["paddingRight"]], [wrap, ["gap"]], [closeBtn, ["padding"]], [name, ["letterSpacing", "fontSize"]]]) {
      for (const prop of props) node.style[prop] = "";
    }
    // How far the x reaches past where it has to stop (positive = too far).
    const over = () => wrap.getBoundingClientRect().right + CATALOG_HEADER_GAP - arrow.getBoundingClientRect().left;
    if (over() <= 0) continue;

    // The title box keeps 25px clear on the right for the arrow, more
    // than the arrow takes; text reaching into that makes the box end it
    // with "...". Let the box run up to the arrow itself.
    title.style.paddingRight = `${Math.max(title.getBoundingClientRect().right - arrow.getBoundingClientRect().left, 0).toFixed(1)}px`;
    wrap.style.gap = "0.2rem";
    closeBtn.style.padding = "0 0.05rem";
    if (over() <= 0) continue;

    const letters = Math.max(name.textContent.length - 1, 1);
    name.style.letterSpacing = `${-Math.min(over() / letters, 0.6).toFixed(2)}px`;
    if (over() <= 0.3) continue;

    const width = name.getBoundingClientRect().width;
    const size = parseFloat(getComputedStyle(name).fontSize);
    name.style.fontSize = `${Math.max(size * (width - over()) / width, 12).toFixed(1)}px`;
  }
}

function presenceFilterFunc(headerValue, rowValue) {
  if (!headerValue || headerValue.length === 0) return true;
  const state = rowValue ? "yes" : "no";
  return headerValue.includes(state);
}

function presenceEmptyCheck(value) {
  return !value || value.length === 0;
}

// Stands in for "this row has no value at all" inside a multi-select,
// which needs a concrete key to put a checkbox against. Used by CVSS
// Score and by AV/AC/AT/PR/UI -- the catalog columns are strictly Yes/No.
const NONE_SENTINEL = "__none__";

// "The row's value is one of the ticked options", with an empty value
// standing in as NONE_SENTINEL. Same as Vulnrichment Viewer's function of
// the same name, plus the Array.isArray guard cvssSeverityFilterFunc
// below uses (a hand-edited link can carry anything here).
function multiSelectFilterFunc(headerValue, rowValue) {
  if (!Array.isArray(headerValue) || headerValue.length === 0) return true;
  const normalized = rowValue === null || rowValue === undefined || rowValue === "" ? NONE_SENTINEL : rowValue;
  return headerValue.includes(normalized);
}

// Multi-select option labels may carry a small muted hint (see
// CVSS_SEVERITY_SELECT_VALUES), so they're rendered as HTML. The
// collapsed trigger button is plain text, so it strips that back out.
function stripHtml(html) {
  const el = document.createElement("div");
  el.innerHTML = html;
  return el.textContent;
}

// --- Multi-select checkbox-dropdown header filter (Yes/No, or any small
// fixed vocabulary) -- a native <select multiple> would technically work
// but requires a non-obvious ctrl/cmd-click gesture to pick more than one
// option, so this builds a small custom popup instead.

const multiSelectPanels = [];

document.addEventListener("click", (e) => {
  for (const { container, panel } of multiSelectPanels) {
    if (!container.contains(e.target)) panel.hidden = true;
  }
});

// initialValue (optional): array of preselected values, e.g. from a
// shared/restored URL -- see restoreStateFromURL near the bottom.
function multiSelectHeaderFilter(valuesMap, initialValue) {
  return function (cell, onRendered, success) {
    const container = document.createElement("span");
    container.classList.add("multiselect-filter");

    const trigger = document.createElement("button");
    trigger.type = "button";
    trigger.classList.add("multiselect-trigger");
    trigger.textContent = "(All)";

    const panel = document.createElement("div");
    panel.classList.add("multiselect-panel");
    panel.hidden = true;
    multiSelectPanels.push({ container, panel });

    // Array.isArray guard, not just a truthiness check: a link shared
    // before this column became a multi-select can carry a plain string
    // here, and new Set("7") would spread it into single characters.
    const selected = new Set(Array.isArray(initialValue) ? initialValue : []);

    function refreshTrigger() {
      if (selected.size === 0) {
        trigger.textContent = "(All)";
        return;
      }
      const labels = Object.entries(valuesMap)
        .filter(([value]) => selected.has(value))
        .map(([, label]) => stripHtml(label));
      trigger.textContent = labels.join(", ");
      trigger.title = labels.join(", ");
    }

    for (const [value, label] of Object.entries(valuesMap)) {
      const row = document.createElement("label");
      row.classList.add("multiselect-option");
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.value = value;
      checkbox.checked = selected.has(value);
      checkbox.addEventListener("change", () => {
        if (checkbox.checked) {
          selected.add(value);
        } else {
          selected.delete(value);
        }
        refreshTrigger();
        success(selected.size ? Array.from(selected) : "");
      });
      const labelSpan = document.createElement("span");
      labelSpan.innerHTML = " " + label;
      row.appendChild(checkbox);
      row.appendChild(labelSpan);
      panel.appendChild(row);
    }

    refreshTrigger();
    // Register the restored value with Tabulator itself (not just the
    // checkboxes' visual state) so it's actually applied as a filter and
    // so a later table.getHeaderFilters() call (when re-serializing the
    // URL after some OTHER change) reports it correctly.
    if (selected.size) success(Array.from(selected));

    trigger.addEventListener("click", (e) => {
      e.stopPropagation();
      const opening = panel.hidden;

      for (const other of multiSelectPanels) {
        if (other.panel !== panel) other.panel.hidden = true;
      }

      if (opening) {
        // .multiselect-panel is "position: fixed", but Tabulator applies its
        // own CSS transform to the root .tabulator element (a no-op
        // identity matrix, but a transform nonetheless) -- per spec, ANY
        // transform value on an ancestor makes IT the containing block for
        // fixed-position descendants instead of the viewport. So position
        // relative to that element's rect, not the raw viewport-relative
        // getBoundingClientRect() values.
        const tableRect = document.querySelector(".tabulator").getBoundingClientRect();
        const rect = trigger.getBoundingClientRect();
        panel.style.top = `${rect.bottom - tableRect.top}px`;
        panel.style.left = `${rect.left - tableRect.left}px`;
      }
      panel.hidden = !opening;
    });

    container.appendChild(trigger);
    container.appendChild(panel);
    return container;
  };
}

// Pipe-delimited OR substring match, e.g. "forti|palo|sonic" matches any
// row whose value contains at least one of the segments (case-insensitive,
// each segment still a partial/substring match -- same as Tabulator's own
// default "like" behavior, just OR'd across multiple terms).
function pipeOrFilterFunc(headerValue, rowValue) {
  if (!headerValue) return true;
  const needles = String(headerValue).split("|").map((s) => s.trim().toLowerCase()).filter(Boolean);
  if (needles.length === 0) return true;
  const haystack = String(rowValue || "").toLowerCase();
  return needles.some((n) => haystack.includes(n));
}

// CVSS Score filters by severity CATEGORY rather than a numeric minimum:
// it covers the same "show me the worst ones" / "just the mid-range"
// needs without making anyone type a threshold, and unlike a min-score
// box it can express "Critical AND Low but not High". The column itself
// still displays and sorts the raw number (see cvssScoreFormatter).
//
// Roughly a third of rows carry no CVSS at all -- a min-score filter hid
// those silently, so they get their own checkbox instead of being
// lumped in with None (which in CVSS means a real 0.0 score).
const CVSS_SEVERITY_SELECT_VALUES = {
  CRITICAL: 'Critical <span class="cvss-version-hint">9.0-10.0</span>',
  HIGH: 'High <span class="cvss-version-hint">7.0-8.9</span>',
  MEDIUM: 'Medium <span class="cvss-version-hint">4.0-6.9</span>',
  LOW: 'Low <span class="cvss-version-hint">0.1-3.9</span>',
  NONE: 'None <span class="cvss-version-hint">0.0</span>',
  [NONE_SENTINEL]: "(No score)",
};

// The CVSS v3.x/v4.0 severity-rating table. Deriving this from the score
// rather than reading a stored baseSeverity is exact for those versions
// -- the spec defines the rating AS a function of the base score, so
// there's nothing extra to fetch. v2.0 predates the table (and has no
// Critical band), but exactly one row in the dataset is v2.0-primary and
// it sits below 9.0, so nothing is currently mislabelled by it.
function cvssSeverity(score) {
  if (score === null || score === undefined) return NONE_SENTINEL;
  if (score >= 9.0) return "CRITICAL";
  if (score >= 7.0) return "HIGH";
  if (score >= 4.0) return "MEDIUM";
  if (score > 0.0) return "LOW";
  return "NONE";
}

function cvssSeverityFilterFunc(headerValue, rowValue) {
  // A link shared while this column was still a min-score box carries a
  // numeric string. Treat that as "no filter" rather than matching
  // nothing, so an old link still opens on a usable table.
  if (!Array.isArray(headerValue) || headerValue.length === 0) return true;
  return headerValue.includes(cvssSeverity(rowValue));
}

// --- AV / AC / AT / PR / UI ---
// The base metrics of the very vector the CVSS Score column's number was
// computed from (build.py ships it as cvss_vector), split out in the
// browser so each can be shown and filtered on its own. Same five
// columns, hidden by default, as Vulnrichment Viewer.
//
// field -> its key inside the vector, which doubles as the column title.
// What each one stands for and what its values mean is in HELP_VECTOR,
// further down.
const VECTOR_COLUMNS = { cvss_av: "AV", cvss_ac: "AC", cvss_at: "AT", cvss_pr: "PR", cvss_ui: "UI" };

// Value vocabularies are fixed by the CVSS spec. v3.x and v4.0 share
// AV/AC/PR; UI differs (v3.x has N/R, v4.0 has N/P/A), so its select
// covers the union; AT exists in v4.0 only.
//
// Every select ends with "(No value)": 27% of this table's rows have no
// CVSS vector at all (1,700 of 6,301 on 2026-12-09), and AT is missing
// from every v3.x one, so ticking "N" alone would drop those rows without
// a trace. It is the same option Vulnrichment Viewer shows as "(No
// assessment)" at the top of each of these selects. There,
// multiSelectHeaderFilter adds that entry to every select by itself;
// this file's version of the function adds nothing, so the entry is
// spelled out here -- worded and placed like "(No score)" on the CVSS
// Score column next door.
//
// One thing does differ from Vulnrichment Viewer's selects: AC also
// offers "M". It only exists in v2.0, and the one row whose best vector
// is v2.0 (CVE-2014-0751, AV:N/AC:M/Au:N/...) has it; a value a cell can
// show should be one its filter can pick. That row's PR and UI stay
// empty: v2.0 has neither metric.
const VECTOR_SELECT_VALUES = {
  AV: { N: "N (Network)", A: "A (Adjacent)", L: "L (Local)", P: "P (Physical)", [NONE_SENTINEL]: "(No value)" },
  AC: {
    L: "L (Low)",
    M: 'M (Medium) <span class="cvss-version-hint">v2.0</span>',
    H: "H (High)",
    [NONE_SENTINEL]: "(No value)",
  },
  AT: {
    N: 'N (None) <span class="cvss-version-hint">v4.0</span>',
    P: 'P (Present) <span class="cvss-version-hint">v4.0</span>',
    [NONE_SENTINEL]: "(No value)",
  },
  PR: { N: "N (None)", L: "L (Low)", H: "H (High)", [NONE_SENTINEL]: "(No value)" },
  UI: {
    N: "N (None)",
    R: 'R (Required) <span class="cvss-version-hint">v3.x</span>',
    P: 'P (Passive) <span class="cvss-version-hint">v4.0</span>',
    A: 'A (Active) <span class="cvss-version-hint">v4.0</span>',
    [NONE_SENTINEL]: "(No value)",
  },
};

// "CVSS:3.1/AV:N/AC:L/PR:N/..." -> { CVSS: "3.1", AV: "N", AC: "L", ... }
function parseVectorComponents(vector) {
  const result = {};
  if (!vector) return result;
  for (const part of String(vector).split("/")) {
    const idx = part.indexOf(":");
    if (idx === -1) continue;
    result[part.slice(0, idx)] = part.slice(idx + 1);
  }
  return result;
}

// --- Trial columns: Attack type / Affected if ---
// Both come ready-made in kevs.json, worked out by the keyword rules in
// scripts/classify_cve.py from each CVE record's own wording. Nobody has
// read the CVE, so both are offered as a trial, hidden by default, and
// may be dropped again. To drop them: delete this block and the other
// lines in this file marked "trial columns", the three fields build.py
// adds to each row, and scripts/classify_cve.py.
const TRIAL_NOTE = "Trial column: picked by keyword rules from the CVE's own description, not by a person -- expect mistakes.";
const ATTACK_TYPE_TOOLTIP = "What the attacker gets, or one of four web techniques that go by their own name "
  + "(XSS, CSRF, SQL injection, SSRF). When a description names several effects, the worst one is shown. " + TRIAL_NOTE;
const AFFECTED_IF_TOOLTIP = "What has to be true of your own environment for this CVE to matter to you: something of yours "
  + "is reachable over the network (and how), someone opens something, the attacker is already on the machine, or the flaw is in "
  + 'a component built into your own application. "not stated" means the description does not say; "(likely)" marks an '
  + "inference. " + TRIAL_NOTE;

// Same labels, same order (worst first) as ATTACK_TYPES in classify_cve.py.
const ATTACK_TYPE_SELECT_VALUES = {
  "Code execution": "Code execution",
  "Privilege escalation": "Privilege escalation",
  "Auth bypass": "Auth bypass",
  "File write / upload": "File write / upload",
  "Path traversal": "Path traversal",
  "SQL injection": "SQL injection",
  "Information disclosure": "Information disclosure",
  SSRF: "SSRF",
  XSS: "XSS",
  CSRF: "CSRF",
  "Security feature bypass": "Security feature bypass",
  Spoofing: "Spoofing",
  "Denial of service": "Denial of service",
  "Memory corruption": 'Memory corruption <span class="cvss-version-hint">effect not stated</span>',
  [NONE_SENTINEL]: "(Not classified)",
};

// The Affected if cell shows a sentence; its filter works on the kind of
// sentence, which build.py ships next to it as affected_if_kind. Keys and
// labels as in AFFECTED_IF_KINDS in classify_cve.py.
const AFFECTED_IF_KIND_SELECT_VALUES = {
  web_mgmt: "Reachable: HTTP(S) · management interface",
  web_user: "Reachable: HTTP(S) · user-facing",
  web_unknown: "Reachable: HTTP(S) · side not stated",
  net_service: "Reachable: other network service",
  net_unknown: "Reachable: entry point not stated",
  component: "Built with: component in your own application",
  user_opens: "Someone opens: crafted page, link or file",
  local: "Attacker already inside: local access",
  [NONE_SENTINEL]: "(Not classified)",
};

// A row can be of two kinds at once ("management interface or user-facing
// (login portal)"); build.py ships those as "web_mgmt+web_user", and the
// row is kept when either is ticked.
function affectedIfKindFilterFunc(headerValue, rowValue, rowData) {
  if (!Array.isArray(headerValue) || headerValue.length === 0) return true;
  const kinds = rowData.affected_if_kind ? String(rowData.affected_if_kind).split("+") : [NONE_SENTINEL];
  return kinds.some((kind) => headerValue.includes(kind));
}

// --- "Changed recently" marks for the trial columns ---
// When a CVE's record is rewritten and that moves Attack type or Affected
// if to a different value, build.py leaves the old value and the day on
// the row (<column>_was / <column>_changed_at, kept for 60 days). A dot in
// front of the value points it out for the first two weeks, and the
// cell's tooltip says what it was before.
const CHANGE_MARK_DAYS = 14;

function changedRecently(dateStr) {
  const changed = dateStr ? Date.parse(`${dateStr}T00:00:00Z`) : NaN;
  return Number.isFinite(changed) && Date.now() - changed <= CHANGE_MARK_DAYS * 86400000;
}

function changeNote(rowData, field) {
  const at = rowData[`${field}_changed_at`];
  if (!at) return "";
  const was = rowData[`${field}_was`];
  return `changed ${at}, was: ${was === null || was === undefined || was === "" ? "(not classified)" : was}`;
}

function withChangeMark(formatter, field) {
  return function (cell) {
    const html = formatter(cell);
    const data = cell.getRow().getData();
    if (!changedRecently(data[`${field}_changed_at`])) return html;
    return `<span class="change-mark" title="${escapeHtml(changeNote(data, field))}">●</span> ${html}`;
  };
}

function trialCellTooltip(field) {
  return function (e, cell) {
    const note = changeNote(cell.getRow().getData(), field);
    const value = cell.getValue() || "";
    return note ? `${value}  [${note}]` : value;
  };
}

// --- Date range header filter, shared by Date Published / Active Since ---
// A single readonly text input backed by a Flatpickr range-mode calendar --
// click a start day then an end day, no typing.

function formatDateLocal(date) {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, "0");
  const d = String(date.getDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

// initialValue (optional): a { from, to } object (either side can be
// empty), e.g. from a shared/restored URL -- see restoreStateFromURL
// near the bottom.
function dateRangeHeaderFilter(initialValue) {
  return function (cell, onRendered, success) {
    const container = document.createElement("span");
    container.classList.add("range-filter");

    const input = document.createElement("input");
    input.type = "text";
    input.readOnly = true;
    input.placeholder = "Select range...";

    const clearBtn = document.createElement("button");
    clearBtn.type = "button";
    clearBtn.textContent = "×";
    clearBtn.title = "Clear";
    clearBtn.classList.add("range-clear");

    container.appendChild(input);
    container.appendChild(clearBtn);

    const restoredDates = initialValue
      ? [initialValue.from, initialValue.to].filter(Boolean)
      : [];

    onRendered(() => {
      const fp = flatpickr(input, {
        mode: "range",
        dateFormat: "Y-m-d",
        defaultDate: restoredDates.length ? restoredDates : undefined,
        onClose: (selectedDates) => {
          const [from, to] = selectedDates;
          success({
            from: from ? formatDateLocal(from) : "",
            to: to ? formatDateLocal(to) : "",
          });
        },
      });
      clearBtn.addEventListener("click", () => {
        fp.clear();
        success({ from: "", to: "" });
      });
    });

    // Register with Tabulator right away (see multiSelectHeaderFilter
    // for why) rather than waiting for flatpickr's onClose, which only
    // fires on user interaction.
    if (restoredDates.length) success(initialValue);

    return container;
  };
}

function dateRangeFilterFunc(headerValue, rowValue) {
  if (!headerValue || (!headerValue.from && !headerValue.to)) return true;
  if (!rowValue) return false;
  const rowDate = String(rowValue).slice(0, 10);
  if (headerValue.from && rowDate < headerValue.from) return false;
  if (headerValue.to && rowDate > headerValue.to) return false;
  return true;
}

function dateRangeEmptyCheck(value) {
  return !value || (!value.from && !value.to);
}

// --- Active Since, recomputed live from whichever catalogs are still
// active --- the stored active_since field is only the INITIAL value (min
// date-added across all the catalogs at build time); once a catalog is
// excluded via its header x button, this recomputes the min across the
// remaining ones instead, so the column stays consistent with what's
// still driving each row's presence in the table.
function computeActiveSince(rowData) {
  const dates = CATALOG_FIELDS
    .filter((field) => !excludedCatalogs.has(field) && rowData[field])
    .map((field) => rowData[field]);
  return dates.length ? dates.reduce((min, d) => (d < min ? d : min)) : null;
}

function activeSinceFormatter(cell) {
  const v = computeActiveSince(cell.getRow().getData());
  if (!v) return '<span class="na-cell">-</span>';
  return escapeHtml(String(v).slice(0, 10));
}

// Empty (no remaining catalog dates) rows sort to the bottom regardless
// of direction, matching alignEmptyValues:"bottom" semantics for the
// built-in string sorter -- needed here because the compared value isn't
// the raw field, so the built-in sorter can't be used directly.
function activeSinceSorter(a, b, aRow, bRow, column, dir) {
  const av = computeActiveSince(aRow.getData());
  const bv = computeActiveSince(bRow.getData());
  const aEmpty = !av, bEmpty = !bv;
  if (aEmpty && bEmpty) return 0;
  if (aEmpty) return dir === "asc" ? 1 : -1;
  if (bEmpty) return dir === "asc" ? -1 : 1;
  return av < bv ? -1 : av > bv ? 1 : 0;
}

function activeSinceFilterFunc(headerValue, rowValue, rowData) {
  return dateRangeFilterFunc(headerValue, computeActiveSince(rowData));
}

// Days between Date Published (cve.org) and First Listed -- how quickly
// this CVE was flagged as exploited after being published. Recomputed
// live from computeActiveSince, same as the First Listed column itself,
// so excluding a catalog updates this too. Can be negative when a
// catalog listed the CVE before cve.org's own publish date.
function computeDaysToActive(rowData) {
  const published = rowData.date_published;
  const activeSince = computeActiveSince(rowData);
  if (!published || !activeSince) return null;
  const publishedDate = new Date(published.slice(0, 10));
  const activeDate = new Date(activeSince);
  return Math.round((activeDate - publishedDate) / 86400000);
}

function daysToActiveFormatter(cell) {
  const days = computeDaysToActive(cell.getRow().getData());
  if (days === null) return '<span class="na-cell">-</span>';
  return escapeHtml(String(days));
}

function daysToActiveSorter(a, b, aRow, bRow, column, dir) {
  const av = computeDaysToActive(aRow.getData());
  const bv = computeDaysToActive(bRow.getData());
  const aEmpty = av === null, bEmpty = bv === null;
  if (aEmpty && bEmpty) return 0;
  if (aEmpty) return dir === "asc" ? 1 : -1;
  if (bEmpty) return dir === "asc" ? -1 : 1;
  return av - bv;
}

// --- What each column is, shown when the mouse rests on its name ---
// Set as native title attributes once the table is built (see tableBuilt
// below), like every other hover text on this page. "\n" starts a new
// line in the tooltip.
//
// Between the two "shared column help" marks is the wording for the
// columns Vulnrichment Viewer has too. That page carries the same lines,
// character for character: change them here, change them there.
// >>> shared column help
const HELP_CVE_ID = "The CVE identifier. Links to the CVE record on cve.org.";
const HELP_DATE_PUBLISHED = "When the CVE record was published on cve.org.";
const HELP_CVSS_SCORE = "CVSS base score: how severe the flaw is, from 0.0 to 10.0 "
  + "(Critical 9.0-10.0, High 7.0-8.9, Medium 4.0-6.9, Low 0.1-3.9).\n"
  + "Shows the highest CVSS version available for the CVE (v4.0 > v3.1 > v3.0 > v2.0). When both the CNA "
  + "(usually the vendor) and an ADP such as CISA give a score at that version, the CNA's is used.";
const HELP_VECTOR_SOURCE = "\nFrom the same CVSS vector as CVSS Score.";
const HELP_VECTOR = {
  AV: "Attack Vector (CVSS): from where the flaw can be exploited.\n"
    + "N = Network: remotely, over the network\n"
    + "A = Adjacent: only from the same local network (same subnet, Wi-Fi, Bluetooth)\n"
    + "L = Local: from a session on the machine itself, or by getting a user to open a malicious file\n"
    + "P = Physical: by touching the device" + HELP_VECTOR_SOURCE,
  AC: "Attack Complexity (CVSS): whether the attack works at will, or needs something more.\n"
    + "L = Low: no special conditions; the attacker can expect it to work every time\n"
    + "H = High: depends on conditions the attacker does not control, or on getting past built-in protections"
    + HELP_VECTOR_SOURCE,
  AT: "Attack Requirements (CVSS v4.0 only): whether the attack depends on how the vulnerable system happens "
    + "to be deployed or running.\n"
    + "N = None: no such condition\n"
    + "P = Present: needs one, for example winning a race condition or sitting on the network path\n"
    + "No value when the score is CVSS v3.x or older." + HELP_VECTOR_SOURCE,
  PR: "Privileges Required (CVSS): the access an attacker must already have before the attack.\n"
    + "N = None: no account or login\n"
    + "L = Low: an ordinary user account\n"
    + "H = High: administrator-level access" + HELP_VECTOR_SOURCE,
  UI: "User Interaction (CVSS): whether someone other than the attacker has to do something.\n"
    + "N = None: nobody has to do anything\n"
    + "R = Required: a user has to take some action (CVSS v3.x)\n"
    + "P = Passive: a user only has to use the system as usual, such as viewing a page (CVSS v4.0)\n"
    + "A = Active: a user has to do something specific, such as opening a file or dismissing a warning (CVSS v4.0)"
    + HELP_VECTOR_SOURCE,
};
const HELP_EPSS = "EPSS (Exploit Prediction Scoring System, by FIRST.org): the estimated probability that the CVE "
  + "will be exploited in the wild in the next 30 days.\n"
  + "Updated daily. Each value links to FIRST.org's own data for that CVE.";
const HELP_VENDOR = "The vendor of the affected product. Long values are cut short: rest the mouse on a cell to see all of it.\n"
  + 'In the filter, | means "or": forti|cisco matches either.';
const HELP_PRODUCT = "The affected product. Long values are cut short: rest the mouse on a cell to see all of it.\n"
  + 'In the filter, | means "or": fortios|pan-os matches either.';
// <<< shared column help

// The two columns worked out on this page. Their cells show the same text
// on hover (see the columns below). Vulnrichment Viewer has a Days column
// too, but it counts to a different date (its Active Since), so the
// wording there differs in exactly that.
const HELP_FIRST_LISTED = "Earliest date this CVE was added to any catalog still included in the table -- "
  + "excluding a catalog via its x button recalculates this";
const HELP_DAYS = "Days from Date Published to First Listed -- how quickly this CVE was flagged as exploited after "
  + "being published. Negative means a catalog listed it before cve.org's own publish date.";

// field -> hover text of the column's name. The catalog columns are
// not in here: their names are links with a hover text of their own (see
// catalogTitleFormatter).
const COLUMN_HELP = {
  cve_id: HELP_CVE_ID,
  date_published: HELP_DATE_PUBLISHED,
  active_since: HELP_FIRST_LISTED,
  days_to_active: HELP_DAYS,
  cvss_score: HELP_CVSS_SCORE,
  ...Object.fromEntries(Object.entries(VECTOR_COLUMNS).map(([field, key]) => [field, HELP_VECTOR[key]])),
  epss: HELP_EPSS,
  vendor: HELP_VENDOR,
  product: HELP_PRODUCT,
  attack_type: ATTACK_TYPE_TOOLTIP, // trial columns
  affected_if: AFFECTED_IF_TOOLTIP,
};

// --- Shareable-link state (filters/sort/excluded catalogs/hidden columns
// packed into a single ?s= URL param) --- parsed once, synchronously,
// before the columns array / table below are built, so restored values
// can be threaded into each header filter widget at construction time
// (see multiSelectHeaderFilter / dateRangeHeaderFilter above) rather than
// needing to reach into an already-built widget's internal state later.
const URL_STATE_PARAM = "s";

// Written into every link as `v`, and raised whenever a column is added.
// A link's `hidden` list can only speak for the columns that existed when
// the link was made; without this, opening an older link would turn every
// column added since then ON, because it isn't on that list. Links from
// before `v` existed count as version 1.
const URL_STATE_VERSION = 4;
// field -> the first version whose links know the column. Unlisted = 1.
const COLUMN_ADDED_IN_VERSION = {
  ...Object.fromEntries(Object.keys(VECTOR_COLUMNS).map((field) => [field, 2])),
  attack_type: 3, affected_if: 3, // trial columns
  shadowserver_added: 4,
};

function parseStateFromURL() {
  try {
    const raw = new URLSearchParams(location.search).get(URL_STATE_PARAM);
    if (!raw) return { present: false };
    const parsed = JSON.parse(decodeURIComponent(raw));
    return {
      present: true, // a link was actually shared -- see restoredState.present below
      version: Number.isInteger(parsed.v) ? parsed.v : 1,
      filters: parsed.filters || {},
      sorters: Array.isArray(parsed.sorters) ? parsed.sorters : null,
      excluded: Array.isArray(parsed.excluded) ? parsed.excluded : [],
      hidden: Array.isArray(parsed.hidden) ? parsed.hidden : [],
    };
  } catch (e) {
    return { present: false }; // malformed/tampered ?s= -- fall back to defaults rather than error out
  }
}

const restoredState = parseStateFromURL();
const restoredFilters = restoredState.filters || {};

const columns = [
  { title: "CVE ID", field: "cve_id", headerFilter: "input", formatter: cveLinkFormatter, frozen: true },
  {
    title: "Date Published", field: "date_published", width: 140, sorter: "string",
    sorterParams: { alignEmptyValues: "bottom" },
    headerFilter: dateRangeHeaderFilter(restoredFilters.date_published), headerFilterFunc: dateRangeFilterFunc,
    headerFilterEmptyCheck: dateRangeEmptyCheck, headerFilterLiveFilter: false,
    formatter: dateFormatter,
  },
  {
    title: "First Listed", field: "active_since", width: 140, sorter: activeSinceSorter,
    headerFilter: dateRangeHeaderFilter(restoredFilters.active_since), headerFilterFunc: activeSinceFilterFunc,
    headerFilterEmptyCheck: dateRangeEmptyCheck, headerFilterLiveFilter: false,
    formatter: activeSinceFormatter,
    tooltip: () => HELP_FIRST_LISTED,
  },
  {
    title: "Days", field: "days_to_active", sorter: daysToActiveSorter,
    visible: false,
    sorterParams: { alignEmptyValues: "bottom" },
    formatter: daysToActiveFormatter,
    tooltip: () => HELP_DAYS,
  },
  {
    title: "CVSS Score", field: "cvss_score", sorter: "number",
    sorterParams: { alignEmptyValues: "bottom" },
    headerFilter: multiSelectHeaderFilter(CVSS_SEVERITY_SELECT_VALUES, restoredFilters.cvss_score),
    headerFilterFunc: cvssSeverityFilterFunc, headerFilterEmptyCheck: presenceEmptyCheck,
    formatter: cvssScoreFormatter,
  },
  // AV, AC, AT, PR, UI -- kept right next to the score they belong to.
  ...Object.entries(VECTOR_COLUMNS).map(([field, key]) => ({
    title: key, field, visible: false,
    sorter: "string", sorterParams: { alignEmptyValues: "bottom" },
    headerFilter: multiSelectHeaderFilter(VECTOR_SELECT_VALUES[key], restoredFilters[field]),
    headerFilterFunc: multiSelectFilterFunc, headerFilterEmptyCheck: presenceEmptyCheck,
    formatter: naFormatter,
  })),
  {
    title: "EPSS", field: "epss", sorter: "number",
    visible: false,
    titleFormatter: linkTitleFormatter("EPSS", "https://www.first.org/epss/", HELP_EPSS),
    sorterParams: { alignEmptyValues: "bottom" },
    headerFilter: "input", headerFilterFunc: epssMinFilterFunc,
    headerFilterPlaceholder: "Min %", formatter: epssFormatter,
    tooltip: () => "FIRST.org EPSS: predicted probability of exploitation in the next 30 days, plus percentile rank among all scored CVEs. Updated daily.",
  },
  {
    title: "CISA", field: "cisa_added", width: 125, hozAlign: "center", sorter: "string", sorterParams: { alignEmptyValues: "bottom" },
    titleFormatter: catalogTitleFormatter("cisa_added"),
    headerFilter: multiSelectHeaderFilter({ yes: "Yes", no: "No" }, restoredFilters.cisa_added),
    headerFilterFunc: presenceFilterFunc, headerFilterEmptyCheck: presenceEmptyCheck,
    formatter: catalogFormatter("cisa_added"),
  },
  {
    title: "ENISA", field: "enisa_added", width: 125, hozAlign: "center", sorter: "string", sorterParams: { alignEmptyValues: "bottom" },
    titleFormatter: catalogTitleFormatter("enisa_added"),
    headerFilter: multiSelectHeaderFilter({ yes: "Yes", no: "No" }, restoredFilters.enisa_added),
    headerFilterFunc: presenceFilterFunc, headerFilterEmptyCheck: presenceEmptyCheck,
    formatter: catalogFormatter("enisa_added"),
  },
  {
    title: "CIRCL", field: "circl_added", width: 125, hozAlign: "center", sorter: "string", sorterParams: { alignEmptyValues: "bottom" },
    titleFormatter: catalogTitleFormatter("circl_added"),
    headerFilter: multiSelectHeaderFilter({ yes: "Yes", no: "No" }, restoredFilters.circl_added),
    headerFilterFunc: presenceFilterFunc, headerFilterEmptyCheck: presenceEmptyCheck,
    formatter: catalogFormatter("circl_added"),
  },
  // The same width as the other catalog columns. Its name, the x button
  // and the sort arrow do not quite fit in that: fitCatalogHeaders()
  // tightens the name until they do.
  {
    title: "Shadowserver", field: "shadowserver_added", width: 125, hozAlign: "center", sorter: "string", sorterParams: { alignEmptyValues: "bottom" },
    titleFormatter: catalogTitleFormatter("shadowserver_added"),
    headerFilter: multiSelectHeaderFilter({ yes: "Yes", no: "No" }, restoredFilters.shadowserver_added),
    headerFilterFunc: presenceFilterFunc, headerFilterEmptyCheck: presenceEmptyCheck,
    formatter: catalogFormatter("shadowserver_added"),
  },
  {
    title: "VulnCheck", field: "vulncheck_added", width: 125, hozAlign: "center", sorter: "string", sorterParams: { alignEmptyValues: "bottom" },
    titleFormatter: catalogTitleFormatter("vulncheck_added"),
    headerFilter: multiSelectHeaderFilter({ yes: "Yes", no: "No" }, restoredFilters.vulncheck_added),
    headerFilterFunc: presenceFilterFunc, headerFilterEmptyCheck: presenceEmptyCheck,
    formatter: catalogFormatter("vulncheck_added"),
  },
  {
    title: "Vendor", field: "vendor", headerFilter: "input",
    headerFilterFunc: pipeOrFilterFunc, headerFilterPlaceholder: "e.g. forti|palo|sonic",
    sorter: "string", sorterParams: { alignEmptyValues: "bottom" },
    formatter: truncateFormatter(50), tooltip: fullValueTooltip,
  },
  // minWidth: the last column shown takes whatever width is left over
  // (layout fitDataStretch), down to Tabulator's default minimum of 40px.
  // With the Shadowserver column added, a 1366px-wide window leaves this
  // one only a sliver (it read "P..." when that was tried). Below 160px
  // the table now scrolls sideways instead, as it already does when more
  // columns are switched on.
  {
    title: "Product", field: "product", minWidth: 160, headerFilter: "input",
    headerFilterFunc: pipeOrFilterFunc, headerFilterPlaceholder: "e.g. fortios|pan-os|sonicos",
    sorter: "string", sorterParams: { alignEmptyValues: "bottom" },
    formatter: truncateFormatter(50), tooltip: fullValueTooltip,
  },
  // Trial columns -- see ATTACK_TYPE_SELECT_VALUES above. Kept at the end,
  // next to the product they describe. Affected if has its width spelled
  // out: a column that starts hidden is only as wide as its title when it
  // is first shown, which would cut every sentence off after a few words.
  {
    title: "Attack type", field: "attack_type", visible: false,
    sorter: "string", sorterParams: { alignEmptyValues: "bottom" },
    headerFilter: multiSelectHeaderFilter(ATTACK_TYPE_SELECT_VALUES, restoredFilters.attack_type),
    headerFilterFunc: multiSelectFilterFunc, headerFilterEmptyCheck: presenceEmptyCheck,
    formatter: withChangeMark(naFormatter, "attack_type"), tooltip: trialCellTooltip("attack_type"),
  },
  {
    title: "Affected if", field: "affected_if", visible: false, width: 480,
    sorter: "string", sorterParams: { alignEmptyValues: "bottom" },
    headerFilter: multiSelectHeaderFilter(AFFECTED_IF_KIND_SELECT_VALUES, restoredFilters.affected_if),
    headerFilterFunc: affectedIfKindFilterFunc, headerFilterEmptyCheck: presenceEmptyCheck,
    formatter: withChangeMark(truncateFormatter(90), "affected_if"), tooltip: trialCellTooltip("affected_if"),
  },
];

const table = new Tabulator("#kev-table", {
  layout: "fitDataStretch",
  height: "75vh",
  columns,
  placeholder: "No data",
  columnDefaults: { headerFilterLiveFilter: true },
  initialSort: restoredState.sorters || [{ column: "active_since", dir: "desc" }],
});

table.on("tableBuilt", () => {
  // Say on hover what each column is: a native title on the column's name
  // (see COLUMN_HELP). The EPSS name is a link that got the same text when
  // it was made, because a link's own title is what the browser shows.
  for (const [field, help] of Object.entries(COLUMN_HELP)) {
    const helpTitleEl = table.getColumn(field).getElement().querySelector(".tabulator-col-title");
    if (helpTitleEl) helpTitleEl.title = help;
  }

  // Make every catalog column's name fit its header -- now, and again
  // whenever one of them comes back into view or is given another width.
  fitCatalogHeaders();
  table.on("columnVisibilityChanged", (column, visible) => { if (visible) fitCatalogHeaders(); });
  table.on("columnResized", fitCatalogHeaders);

  // "No data" (the placeholder set above) is meant for a genuinely empty
  // result -- e.g. filters that match nothing -- not for "hasn't loaded
  // yet", which looks identical and reads as the site being broken.
  // table.alert() is a separate overlay that can cover that first-load
  // window without touching the placeholder's own meaning. Cleared once
  // setData succeeds (or replaced with an error message on failure) below.
  table.alert("Loading data…");

  // Restore excluded catalogs / hidden columns / native-input header
  // filters from a shared link. Safe to run before data actually loads
  // (setData happens async, further below) -- Tabulator re-evaluates
  // filters/visibility once real rows arrive, same as the custom
  // header filter widgets above already registering their restored
  // value before data exists. Runs BEFORE the column-toggle panel is
  // built below, so its checkboxes reflect the restored visibility.
  for (const field of restoredState.excluded || []) {
    if (CATALOG_FIELDS.includes(field)) excludeCatalog(field);
  }
  if (restoredState.present) {
    // A link was actually shared, so its "hidden" list is authoritative
    // for every non-frozen column -- including showing Days/EPSS (hidden
    // by default in the column defs) if the sharer had turned them on.
    // Without a shared link at all, this whole block is skipped so a
    // bare visit keeps each column's own visible:false/true default.
    const hidden = new Set(restoredState.hidden || []);
    for (const col of table.getColumns()) {
      const field = col.getField();
      if (!field || field === "cve_id" || excludedCatalogs.has(field)) continue;
      // A column the link predates: the link says nothing about it either
      // way, so it keeps its own default (see URL_STATE_VERSION).
      if ((COLUMN_ADDED_IN_VERSION[field] || 1) > restoredState.version) continue;
      if (hidden.has(field)) col.hide(); else col.show();
    }
  }
  // Tabulator's own built-in "input" filter type -- unlike the custom
  // multiselect/date-range widgets above, this needs no special
  // construction-time wiring; setHeaderFilterValue handles both the
  // visible input's value and registering it as an active filter.
  for (const field of ["cve_id", "epss", "vendor", "product"]) {
    if (restoredFilters[field] !== undefined && restoredFilters[field] !== "") {
      table.setHeaderFilterValue(field, restoredFilters[field]);
    }
  }

  // Lets a user hide columns they don't care about. CVE ID is left out
  // since it's frozen/always needed to identify a row at all.
  const columnTogglePanel = document.getElementById("column-toggle-panel");
  for (const col of table.getColumns()) {
    const field = col.getField();
    if (!field || field === "cve_id") continue;
    const label = document.createElement("label");
    label.classList.add("column-toggle-option");
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.checked = col.isVisible();
    checkbox.addEventListener("change", () => {
      if (checkbox.checked) col.show(); else col.hide();
      // A column switched on at the far end of a table wider than the
      // window (the trial columns are) would otherwise appear off-screen,
      // and ticking its box would seem to do nothing. Done by hand:
      // Tabulator's own scrollToColumn() never settles on this table.
      if (checkbox.checked) {
        requestAnimationFrame(() => {
          const holder = document.querySelector("#kev-table .tabulator-tableholder");
          const header = col.getElement();
          if (!holder || !header) return;
          const rightEdge = header.offsetLeft + header.offsetWidth;
          if (rightEdge > holder.scrollLeft + holder.clientWidth) holder.scrollLeft = rightEdge - holder.clientWidth;
        });
      }
      updateURLFromState();
    });
    label.appendChild(checkbox);
    label.appendChild(document.createTextNode(" " + col.getDefinition().title));
    // The same hover text as on the column's name: most of the columns
    // with an abbreviation for a name start hidden, so this list is where
    // a visitor first meets them.
    if (COLUMN_HELP[field]) label.title = COLUMN_HELP[field];
    columnTogglePanel.appendChild(label);
  }
});

// Simplest reliable reset: reload at the bare URL (no ?s=) rather than
// hand-rolling code to clear every filter/sorter/exclusion/column
// individually -- that's exactly what a fresh page load with no shared
// state already does correctly, so this just re-enters that same path.
document.getElementById("reset-view-btn").addEventListener("click", () => {
  location.href = location.pathname;
});

const columnToggleBtn = document.getElementById("column-toggle-btn");
const columnTogglePanelEl = document.getElementById("column-toggle-panel");
columnToggleBtn.addEventListener("click", (e) => {
  e.stopPropagation();
  columnTogglePanelEl.hidden = !columnTogglePanelEl.hidden;
});
document.addEventListener("click", (e) => {
  if (!columnTogglePanelEl.hidden && !columnTogglePanelEl.contains(e.target) && e.target !== columnToggleBtn) {
    columnTogglePanelEl.hidden = true;
  }
});

// Runs ANDed with all header filters. A no-op while excludedCatalogs is
// empty (every row is Yes in at least one catalog, by construction of
// the dataset itself), so this is safe to leave permanently attached.
table.addFilter(catalogUnionFilter);

let totalRowCount = 0;
const filterCountEl = document.getElementById("filter-count");

table.on("dataFiltered", (filters, rows) => {
  filterCountEl.textContent = rows.length === totalRowCount
    ? `${totalRowCount.toLocaleString()} rows`
    : `${rows.length.toLocaleString()} / ${totalRowCount.toLocaleString()} rows match`;
  updateURLFromState();
});

table.on("dataSorted", () => updateURLFromState());

// dataFiltered/dataSorted both fire once as an intrinsic part of the
// initial setData() call (applying the default sort/restored filters to
// the newly-arrived rows), before that call's own promise resolves --
// without this guard, that automatic first firing would stamp a ?s= onto
// a bare visit that never asked for one, or clobber a shared link's own
// ?s= with a re-derived copy before restoration (tableBuilt-time, before
// there was any data) had actually taken hold. Flipped true once
// table.setData(...).then() resolves, further below.
let initialLoadComplete = false;

// Packs current filters/sort/excluded-catalogs/hidden-columns into the
// ?s= URL param (replaceState, not pushState -- filtering/sorting
// shouldn't spam browser history) so the address bar itself is always a
// shareable link to the current view. Restored by parseStateFromURL /
// restoredFilters above, read once at page load.
function updateURLFromState() {
  if (!initialLoadComplete) return;

  const filters = {};
  for (const f of table.getHeaderFilters()) {
    filters[f.field] = f.value;
  }
  const sorters = table.getSorters().map((s) => ({ column: s.field, dir: s.dir }));
  const hidden = table.getColumns()
    .filter((c) => c.getField() && c.getField() !== "cve_id" && !c.isVisible())
    .map((c) => c.getField());
  const excluded = Array.from(excludedCatalogs);

  const url = new URL(location.href);
  const hasState = Object.keys(filters).length > 0 || sorters.length > 0 || hidden.length > 0 || excluded.length > 0;
  if (hasState) {
    const state = { v: URL_STATE_VERSION, filters, sorters, excluded, hidden };
    url.searchParams.set(URL_STATE_PARAM, encodeURIComponent(JSON.stringify(state)));
  } else {
    url.searchParams.delete(URL_STATE_PARAM);
  }
  history.replaceState(null, "", url);
}

// Reads location.href fresh at click time (not a static href baked in
// ahead of time) so sharing also carries along whatever filtered/sorted
// view is currently active via ?s=, same link a user would get from the
// address bar itself.
const SHARE_TEXT = "KEV Cross-Catalog Viewer -- compare CISA, ENISA, CIRCL, Shadowserver, and VulnCheck.";

function setupShareLink(id, buildUrl) {
  const el = document.getElementById(id);
  if (!el) return;
  el.addEventListener("click", (e) => {
    e.preventDefault();
    window.open(buildUrl(location.href, SHARE_TEXT), "_blank", "noopener");
  });
}

setupShareLink("share-x", (url, text) =>
  `https://twitter.com/intent/tweet?url=${encodeURIComponent(url)}&text=${encodeURIComponent(text)}`);
setupShareLink("share-linkedin", (url) =>
  `https://www.linkedin.com/sharing/share-offsite/?url=${encodeURIComponent(url)}`);
setupShareLink("share-reddit", (url, text) =>
  `https://www.reddit.com/submit?url=${encodeURIComponent(url)}&title=${encodeURIComponent(text)}`);
setupShareLink("share-whatsapp", (url, text) =>
  `https://wa.me/?text=${encodeURIComponent(text + " " + url)}`);
// The link LINE documents for a share button with an icon of one's own:
// https://developers.line.biz/en/docs/line-social-plugins/install-guide/using-line-share-buttons/
setupShareLink("share-line", (url, text) =>
  `https://social-plugins.line.me/lineit/share?url=${encodeURIComponent(url)}&text=${encodeURIComponent(text)}`);
// The two ways to share that Facebook documents need its script loaded on
// the page (Share Button) or a registered app id (Share Dialog). This
// plain link needs neither, and is not in those documents. Like LinkedIn
// it takes only the URL: the preview text comes from the og: tags.
setupShareLink("share-facebook", (url) =>
  `https://www.facebook.com/sharer/sharer.php?u=${encodeURIComponent(url)}`);

// No row cap: this dataset is the union of the catalogs, about 6,500
// rows in all (2026-12), so even a fully unfiltered export is a small,
// fast CSV. (Vulnrichment Viewer, about 240,000 rows, had a 5,000-row cap
// until 2026-12-16. It has none now either; its button says "Exporting…"
// while the file is built, which there takes seconds.)
const exportStatus = document.getElementById("export-status");

document.getElementById("export-csv").addEventListener("click", () => {
  exportStatus.textContent = "";
  exportStatus.classList.remove("error");
  table.download("csv", "kevs-export.csv");
});

// >>> shared CVE list
// =====================================================================
// The visitor's own list of CVE IDs
//
// "Paste CVE list" in the toolbar opens a dialog. Any text pasted there
// (a scanner report, say) is searched for CVE IDs, and the table is then
// limited to those CVEs -- on top of whatever the header filters do; they
// are left alone.
//
// The list is not sent anywhere. It is written after the # of the link in
// the address bar, so that the link shows the same list to whoever opens
// it, just as it shows them the same filters (see "The list in the link"
// below). A browser does not send that part of a link to the site: the
// list goes only to the people the link is given to. (As first published,
// on 2026-12-22, the list was kept out of the link.)
//
// Vulnrichment Viewer and KEV Cross-Catalog Viewer carry the same code
// between the two "shared CVE list" marks, character for character,
// except for what sits between the "this page" marks: change the rest
// here, change it there.
// =====================================================================
const cveListControlsEl = document.getElementById("cve-list-controls");
const cveListOpenBtn = document.getElementById("cve-list-open");
const cveListChipEl = document.getElementById("cve-list-chip");
const cveListEditBtn = document.getElementById("cve-list-edit");
const cveListRemoveBtn = document.getElementById("cve-list-remove");
const cveListDialog = document.getElementById("cve-list-dialog");
const cveListForm = document.getElementById("cve-list-form");
const cveListInput = document.getElementById("cve-list-input");
const cveListSummaryEl = document.getElementById("cve-list-summary");
const cveListCopyBtn = document.getElementById("cve-list-copy-missing");
const cveListCancelBtn = document.getElementById("cve-list-cancel");
const cveListApplyBtn = document.getElementById("cve-list-apply");
const cveListWhereEl = document.getElementById("cve-list-where");

// Used only when all of it is there: the markup (index.html), its rules
// (style.css sets --cve-list-ready on the dialog) and a browser that has
// <dialog>. Right after a deploy this script can meet the previous
// index.html or style.css in a returning visitor's browser (GitHub Pages
// lets it keep each file for 10 minutes); the button then stays hidden.
const cveListAvailable = Boolean(
  cveListControlsEl && cveListOpenBtn && cveListChipEl && cveListEditBtn && cveListRemoveBtn
  && cveListDialog && typeof cveListDialog.showModal === "function"
  && cveListForm && cveListInput && cveListSummaryEl && cveListCopyBtn && cveListCancelBtn && cveListApplyBtn
  && getComputedStyle(cveListDialog).getPropertyValue("--cve-list-ready").trim() === "1");

// Putting the list in the link came later, and is checked for on its own,
// for the same reason. The index.html from before it says in the dialog
// that the list is not part of the link: with that one, the list is then
// kept out of the link, and a list in a link is not read. The index.html
// that goes with this script leaves that sentence to this script (the
// empty #cve-list-where).
const cveListLinkAvailable = Boolean(cveListAvailable && cveListWhereEl);

// >>> this page
// The order the table is put in when a list is applied. null: left as it
// is. (Vulnrichment Viewer sorts by BOD 26-04 deadline; this page has no
// such column.)
const CVE_LIST_SORT = null;

// After the counts in the dialog: what it means for an ID to be missing
// from the table.
const CVE_LIST_MISSING_NOTE = "A CVE that is not in this table was not found in any of the five catalogs "
  + "(ENISA and CIRCL: their own findings only).";

// Whether the link this page was opened with says how the table is sorted
// (a list that came in the same link then leaves the order to it). Only
// matters where CVE_LIST_SORT is set, so not on this page.
const CVE_LIST_LINK_HAS_SORT = restoredState.present;
// <<< this page

// A Set of CVE IDs while a list is applied, null otherwise. The filter is
// attached to the table for good and keeps every row while there is no
// list; Tabulator combines it with the header filters.
let cveListIds = null;
let cveListInLink = false;      // whether that list is also written into the link

function cveListFilter(rowData) {
  return !cveListIds || cveListIds.has(rowData.cve_id);
}

table.on("tableBuilt", () => table.addFilter(cveListFilter));

// Every CVE ID in a text, each once, in the standard spelling and in the
// order they first appear. Takes any letter case, the dashes that word
// processors and PDFs put where a hyphen was, and underscores (file
// names). An ID must not run on from a letter or a digit before it.
const CVE_ID_RE = /(?:^|[^A-Za-z0-9])CVE[-_\u2010-\u2015\u2212\uFF0D](\d{4})[-_\u2010-\u2015\u2212\uFF0D](\d{4,})/gi;

function extractCveIds(text) {
  const ids = new Set();
  for (const match of String(text).matchAll(CVE_ID_RE)) ids.add(`CVE-${match[1]}-${match[2]}`);
  return Array.from(ids);
}

// ---- The list in the link ------------------------------------------------
// Written after the # of the link, as "#cves=<list>~<check>".
//
// <list>: the IDs by year, the years joined by "~". A year is "2024-" and
// then its numbers, smallest first, joined by ".": the first number as it
// is, each later one as its distance from the one before, all in base 36.
// CVE-2024-3400, CVE-2024-21887 and CVE-2026-0708 make
// "2024-2mg.e9j~2026-jo". Only characters that nothing has to escape in a
// link, and far fewer of them: measured on the two viewers' data
// (2026-12-22), 100 IDs with numbers close to each other take 222 to 279
// characters and 1,000 IDs about 2,500, where the IDs spelled out take
// 1,400 and 14,000. (A number written with more zeros in front than an
// ID has, as in CVE-2024-00123, keeps them: each is a "0" in front of its
// step.)
//
// <check>: 4 characters worked out from <list>. A link that was cut off
// or changed on its way does not pass, and is then not applied at all:
// part of a list would look like the answer for the whole of it.
//
// A link written by hand may spell the IDs out instead
// ("#cves=CVE-2024-3400,CVE-2026-0708"). Those carry no check.
const CVE_LIST_LINK_KEY = "cves";
const CVE_LIST_LINK_MAX = 1000;   // the most IDs a list may have to be put in the link

function cveListCheck(list) {
  let sum = 0;
  for (let i = 0; i < list.length; i++) sum = (sum * 31 + list.charCodeAt(i)) % 1679616;   // 36^4
  return sum.toString(36).padStart(4, "0");
}

// "" when there is nothing to write. (A number of 16 digits or more is
// left out: no CVE ID is that long, and it could not be counted exactly.)
function encodeCveList(ids) {
  const byYear = new Map();
  for (const id of ids) {
    const m = /^CVE-(\d{4})-(\d{4,15})$/.exec(id);
    if (!m) continue;
    const n = Number(m[2]);
    const zeros = m[2].length - String(n).padStart(4, "0").length;   // more zeros in front than the ID has
    if (!byYear.has(m[1])) byYear.set(m[1], []);
    byYear.get(m[1]).push({ n, zeros });
  }
  if (byYear.size === 0) return "";
  const list = Array.from(byYear.keys()).sort().map((year) => {
    let before = 0;
    const steps = byYear.get(year).sort((a, b) => a.n - b.n || a.zeros - b.zeros).map(({ n, zeros }) => {
      const step = "0".repeat(zeros) + (n - before).toString(36);
      before = n;
      return step;
    });
    return `${year}-${steps.join(".")}`;
  }).join("~");
  return `${list}~${cveListCheck(list)}`;
}

// The IDs of a list as a link has it, or null when it is not whole.
function decodeCveList(value) {
  if (/^\s*CVE/i.test(value)) {
    const spelled = extractCveIds(value);
    return spelled.length ? spelled : null;
  }
  const text = value.trim().toLowerCase();
  const cut = text.lastIndexOf("~");
  if (cut < 1 || cveListCheck(text.slice(0, cut)) !== text.slice(cut + 1)) return null;
  const ids = [];
  for (const group of text.slice(0, cut).split("~")) {
    const m = /^(\d{4})-([0-9a-z]+(?:\.[0-9a-z]+)*)$/.exec(group);
    if (!m) return null;
    let n = 0;
    for (const step of m[2].split(".")) {
      // A step of nothing but zeros is 0, with one zero fewer in front.
      const zeros = /^0+$/.test(step) ? step.length - 1 : step.length - step.replace(/^0+/, "").length;
      n += parseInt(step.slice(zeros), 36);
      if (!Number.isSafeInteger(n)) return null;
      ids.push(`CVE-${m[1]}-${"0".repeat(zeros)}${String(n).padStart(4, "0")}`);
    }
  }
  return ids;
}

// What the link says about a list: null (nothing), { ids } or
// { damaged: true }.
function readCveListFromUrl() {
  const prefix = `#${CVE_LIST_LINK_KEY}=`;
  if (!location.hash.startsWith(prefix)) return null;
  let ids = null;
  try {
    ids = decodeCveList(decodeURIComponent(location.hash.slice(prefix.length)));
  } catch (err) {
    // not even text: damaged
  }
  return ids ? { ids } : { damaged: true };
}

// Puts the list into the link, or takes it out. The rest of the link (the
// view: filters, sort order, columns) is not touched here, and the code
// that writes the view leaves the part after # as it finds it.
function writeCveListToUrl(value) {
  const url = new URL(location.href);
  if (!value && !url.hash.startsWith(`#${CVE_LIST_LINK_KEY}=`)) return;   // nothing of ours there
  url.hash = value ? `${CVE_LIST_LINK_KEY}=${value}` : "";
  history.replaceState(null, "", url);
}

let cveListRows = null;         // the table's data, as the page handed it over (see cveListReady)
let knownIds = null;            // every CVE ID in it; built when first needed (cveListKnown)
let dialogIds = [];             // the IDs in the dialog's text at the moment
let dialogMissing = [];         // those of them that are not in the table's data
let sortBeforeCveList = null;   // the sort order from before the list was applied
let cveListLinkDamaged = false; // the link the page was opened with has a list that is not whole

// Every CVE ID in the table's data. Read from the rows the page loaded,
// not from table.getData(): that one hands out a copy of every row, which
// on Vulnrichment Viewer's 240,000 rows took 4 seconds, where this takes
// about 0.1 (measured 2026-12-22). Those 4 seconds used to pass between
// the first press of "Paste CVE list" and the dialog.
function cveListKnown() {
  if (!knownIds) knownIds = new Set(cveListRows.map((row) => row.cve_id));
  return knownIds;
}

// In the dialog, after index.html's "Your list is not sent anywhere.":
// where the list does go.
const CVE_LIST_IN_LINK_NOTE = "It becomes part of the link in the address bar, which the Share buttons also use: "
  + "whoever gets the link sees the list.";
const CVE_LIST_NOT_IN_LINK_NOTE = `It is too long to put in the link (a link carries up to ${CVE_LIST_LINK_MAX.toLocaleString()} CVE IDs), `
  + "so it stays in this browser tab only.";
const CVE_LIST_LINK_DAMAGED = "The CVE list in this link is damaged or cut off, so it was not applied. "
  + "Ask for the link again, or paste the list here.";

// A list in the link the page is opened with is taken before the data
// arrives: the table is then limited to it from its first drawing on. The
// chip follows once the data is in (cveListReady). Until then nothing else
// can have set a list -- the button is still off.
function takeCveListFromUrl() {
  const linked = cveListLinkAvailable ? readCveListFromUrl() : null;
  cveListIds = linked && linked.ids ? new Set(linked.ids) : null;
  cveListInLink = Boolean(cveListIds);
  cveListLinkDamaged = Boolean(linked && linked.damaged);
}

takeCveListFromUrl();

function refreshCveListSummary() {
  dialogIds = extractCveIds(cveListInput.value);
  // The table's IDs are only asked for once there is an ID to look up: the
  // dialog itself then opens at once, and the moment it takes to collect
  // them (see cveListKnown) falls where text has just been pasted.
  const known = dialogIds.length ? cveListKnown() : null;
  dialogMissing = known ? dialogIds.filter((id) => !known.has(id)) : [];
  const total = dialogIds.length;
  const missing = dialogMissing.length;
  if (total === 0) {
    cveListSummaryEl.textContent = cveListInput.value.trim() ? "No CVE IDs in this text." : "No CVE IDs yet.";
  } else {
    cveListSummaryEl.textContent = `${total.toLocaleString()} CVE ${total === 1 ? "ID" : "IDs"} found: `
      + `${(total - missing).toLocaleString()} in this table, ${missing.toLocaleString()} not. ${CVE_LIST_MISSING_NOTE}`;
  }
  cveListApplyBtn.disabled = total === 0;
  cveListCopyBtn.hidden = missing === 0;
  cveListCopyBtn.textContent = `Copy the ${missing.toLocaleString()} not in this table`;
  if (cveListLinkAvailable) {
    cveListWhereEl.textContent = total > CVE_LIST_LINK_MAX ? CVE_LIST_NOT_IN_LINK_NOTE : CVE_LIST_IN_LINK_NOTE;
  }
}

function openCveListDialog() {
  cveListInput.value = cveListIds ? Array.from(cveListIds).join("\n") : "";
  refreshCveListSummary();
  cveListDialog.showModal();
  cveListInput.focus();
}

// A link with a list that is not whole: said in the dialog, where a list
// can be pasted in its place. The table shows every CVE.
function showDamagedCveListLink() {
  if (!cveListDialog.open) openCveListDialog();
  cveListSummaryEl.textContent = CVE_LIST_LINK_DAMAGED;
}

function sortersNow() {
  return table.getSorters().map((s) => ({ column: s.field, dir: s.dir }));
}

// setSort() writes into the objects it is given (each column name becomes
// the column itself), so it always gets copies: the lists passed here are
// compared and used again.
function setSorters(sorters) {
  table.setSort(sorters.map((s) => ({ column: s.column, dir: s.dir })));
}

// The button while there is no list, the chip while there is one. (The
// has-list class is for style.css: on a narrow screen the button is not
// shown, but the chip is.) The chip says where the list is: "List in
// link" while the link carries it -- which is also what someone who
// opened such a link reads -- and "Your list" while it is in this page
// only (a list too long for a link).
function refreshCveListChip() {
  const applied = Boolean(cveListIds);
  cveListOpenBtn.hidden = applied;
  cveListChipEl.hidden = !applied;
  cveListControlsEl.classList.toggle("has-list", applied);
  if (!applied) return;
  const known = cveListKnown();
  let found = 0;
  for (const id of cveListIds) if (known.has(id)) found++;
  cveListEditBtn.textContent = `${cveListInLink ? "List in link" : "Your list"}: `
    + `${found.toLocaleString()} of ${cveListIds.size.toLocaleString()} found`;
}

// Limits the table to the CVEs of the list and puts it in CVE_LIST_SORT
// order, in one refresh of the table. The header filters stay as they are.
// The list is also written into the link, unless it is too long for one
// (a list that was in the link is then taken out). fromLink: the list was
// read from the link, which is left as it is.
function applyCveList(ids, fromLink) {
  if (!cveListIds) sortBeforeCveList = sortersNow();
  cveListIds = new Set(ids);
  const forLink = !fromLink && cveListLinkAvailable && cveListIds.size <= CVE_LIST_LINK_MAX ? encodeCveList(cveListIds) : "";
  cveListInLink = Boolean(fromLink) || forLink !== "";
  table.blockRedraw();
  try {
    table.refreshFilter();
    if (CVE_LIST_SORT) setSorters(CVE_LIST_SORT);
  } finally {
    table.restoreRedraw();
  }
  refreshCveListChip();
  if (!fromLink) writeCveListToUrl(forLink);
}

// Back to every CVE, and the list out of the link. The sort order returns
// to what it was, unless the visitor has chosen another one since. (For a
// list that came in a link there is no "what it was": the order stays.)
function removeCveList() {
  if (!cveListIds) return;
  cveListIds = null;
  cveListInLink = false;
  table.blockRedraw();
  try {
    table.refreshFilter();
    if (CVE_LIST_SORT && sortBeforeCveList && JSON.stringify(sortersNow()) === JSON.stringify(CVE_LIST_SORT)) {
      setSorters(sortBeforeCveList);
    }
  } finally {
    table.restoreRedraw();
  }
  refreshCveListChip();
  writeCveListToUrl("");
}

function copyText(text, done) {
  // For a browser without the clipboard API, or one that refuses it: a
  // selection inside the dialog, copied the old way.
  const fallback = () => {
    const holder = document.createElement("textarea");
    holder.value = text;
    cveListForm.appendChild(holder);
    holder.select();
    try {
      if (document.execCommand("copy")) done();
    } finally {
      holder.remove();
    }
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done, fallback);
  } else {
    fallback();
  }
}

if (cveListAvailable) {
  cveListOpenBtn.addEventListener("click", openCveListDialog);
  cveListEditBtn.addEventListener("click", openCveListDialog);
  cveListRemoveBtn.addEventListener("click", removeCveList);
  cveListCancelBtn.addEventListener("click", () => cveListDialog.close());
  // The dialog element itself is only ever hit on its backdrop (its
  // padding is on the form inside it): a click there closes it.
  cveListDialog.addEventListener("click", (e) => {
    if (e.target === cveListDialog) cveListDialog.close();
  });

  // Counting as the text changes, but not on every keystroke of a paste
  // that can be megabytes long.
  let summaryTimer = 0;
  cveListInput.addEventListener("input", () => {
    clearTimeout(summaryTimer);
    summaryTimer = setTimeout(refreshCveListSummary, 150);
  });

  cveListCopyBtn.addEventListener("click", () => {
    copyText(dialogMissing.join("\n"), () => { cveListCopyBtn.textContent = "Copied"; });
  });

  cveListForm.addEventListener("submit", (e) => {
    e.preventDefault();
    clearTimeout(summaryTimer);
    refreshCveListSummary();   // the text may be newer than the last count
    if (dialogIds.length === 0) return;
    const ids = dialogIds;
    cveListDialog.close();
    // Narrowing the table can keep the page busy for a moment (Vulnrichment
    // Viewer has 240,000 rows): let the browser paint the closed dialog
    // first. Two frames, because the first callback runs before the paint.
    requestAnimationFrame(() => requestAnimationFrame(() => applyCveList(ids)));
  });

  if (cveListLinkAvailable) {
    // The part of the link after # changed while the page stayed: the
    // visitor opened another link to this page, or edited the address.
    // (Not this script's own writing of it: replaceState does not come
    // here.)
    window.addEventListener("hashchange", () => {
      if (!cveListRows) {   // the data is not in yet: as when the page was opened
        takeCveListFromUrl();
        return;
      }
      const linked = readCveListFromUrl();
      if (linked && linked.ids) applyCveList(linked.ids, true);
      else if (linked) showDamagedCveListLink();
      else if (cveListInLink) removeCveList();
    });
  }

  // The button is shown from the start, and switched on once the data is
  // in (cveListReady).
  cveListControlsEl.hidden = false;
}

// Called once the data is in the table, with the rows that were loaded:
// there is now something to check a list against.
function cveListReady(rows) {
  if (!cveListAvailable) return;
  cveListRows = rows;
  cveListOpenBtn.disabled = false;
  if (cveListIds) {
    // A list that came in the link (takeCveListFromUrl): the table is
    // already limited to it.
    if (CVE_LIST_SORT && !CVE_LIST_LINK_HAS_SORT) {
      sortBeforeCveList = sortersNow();
      setSorters(CVE_LIST_SORT);
    }
    refreshCveListChip();
  } else if (cveListLinkDamaged) {
    showDamagedCveListLink();
  }
}
// <<< shared CVE list

// A source build.py could not fetch for this build keeps what it had in
// the previous one, so that one source being down does not stop the rest
// from updating. "last updated" alone would then overstate how fresh that
// source's part of the table is -- so each such source gets a line of its
// own under it. Normally there is none (and a meta.json written before
// 2026-12-10 has neither field).
const SOURCE_LABELS = {
  cisa: "CISA", enisa: "ENISA", circl: "CIRCL", shadowserver: "Shadowserver", vulncheck: "VulnCheck", epss: "EPSS",
};

function showCarriedOverSources(meta) {
  const fetchedAt = meta.fetched_at || {};
  const status = document.getElementById("status");
  for (const key of meta.carried_over || []) {
    if (!SOURCE_LABELS[key]) continue;
    const line = document.createElement("div");
    line.className = "stale-source";
    line.textContent = `${SOURCE_LABELS[key]} could not be fetched`
      + (fetchedAt[key] ? ` — showing it as of ${fetchedAt[key]}` : " — showing what was fetched last");
    line.title = "Sources not listed here are up to date. This one is picked up again by the first update that can fetch it.";
    status.parentNode.appendChild(line);
  }
}

// "no-cache" (not "no-store") -- forces a revalidation request every load
// rather than trusting GitHub Pages' CDN cache headers blindly, but still
// lets the server return a cheap 304 when the data hasn't changed.
fetch("data/meta.json", { cache: "no-cache" })
  .then((res) => {
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  })
  .then((meta) => {
    // build.py now writes generated_at without a fractional-seconds
    // component, but this strips one anyway in case an older meta.json
    // (from before that fix) is still live.
    const generatedAt = meta.generated_at.replace(/\.\d+(?=(Z|[+-]\d{2}:?\d{2})?$)/, "");
    document.getElementById("status").textContent =
      `${meta.cve_count.toLocaleString()} CVEs / last updated: ${generatedAt}`;
    showCarriedOverSources(meta);
    // Absent from a meta.json written before the Shadowserver column
    // existed: its cells then say when, but not how long ago.
    shadowserverObservedOn = meta.shadowserver_observed_on || null;
    totalRowCount = meta.cve_count;
    return fetch("data/kevs.json", { cache: "no-cache" });
  })
  .then((res) => {
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  })
  .then((rows) => {
    // AV/AC/AT/PR/UI are not in kevs.json as such -- derive them here
    // from each row's cvss_vector (null when there is no vector, or when
    // the vector has no such metric, e.g. AT in a v3.x one).
    for (const row of rows) {
      const components = parseVectorComponents(row.cvss_vector);
      for (const [field, key] of Object.entries(VECTOR_COLUMNS)) {
        row[field] = components[key] || null;
      }
    }

    // dataFiltered/dataSorted fire internally as part of setData's own
    // rendering, before the promise it returns resolves -- initialLoadComplete
    // must flip only after that settles, or the guard in updateURLFromState()
    // above wouldn't actually catch that first automatic firing.
    return table.setData(rows).then(() => {
      table.clearAlert();
      initialLoadComplete = true;
      cveListReady(rows);
    });
  })
  .catch((err) => {
    document.getElementById("status").textContent = `Failed to load data: ${err.message}`;
    table.alert(`Failed to load data: ${escapeHtml(err.message)}`, "error");
  });
