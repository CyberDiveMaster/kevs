"""Fetch the Shadowserver Foundation's "Exploited vulnerabilities" list: the
vulnerabilities its honeypot sensors have seen attack attempts for.

Unlike the four KEV catalogs, nobody curates this list. A CVE is on it
because a sensor matched an attempt against one of Shadowserver's
signatures -- evidence that the flaw is being tried in the wild, not that
an attack succeeded anywhere.

Where it is read from
---------------------
1. Shadowserver's Dashboard: the primary source, and what decides which
   CVEs are listed.

     https://dashboard.shadowserver.org/statistics/honeypot/vulnerability/monitoring/
         ?embed=true&category=monitoring&statistic=unique_ips

   This is the request the page itself makes to fill its table (the HTML
   of the page has no CVE in it). The answer is JSON whose "content" is
   that table as HTML: every vulnerability seen in the last 90 days. No
   "limit" is sent -- the page's form starts at 100, which would cut the
   list to its top 100. No key is needed. (Shadowserver's documented API
   has a method for the same data, honeypot/exploited-vulnerabilities, but
   its wiki says "Access to methods in this module are limited to members
   of the honeypot group".)

   Each row's "Details" link carries a day (...popup/?timestamp=YYYY-MM-DD):
   the latest day the vulnerability was seen. Checked against the table's
   own figures on 2026-12-23, on all 1,378 CVEs: the day is the list's own
   day exactly where "1d" is above zero, 1 to 6 days back where only "7d
   avg" is, 7 to 29 where only "30d avg" is, 30 to 89 for the rest.

   What the table does not say is when a vulnerability was FIRST seen, and
   a vulnerability leaves it once it has gone 90 days unseen.

2. CIRCL's vulnerability-lookup, which imports the list from that API as
   an origin of its own ("Shadowserver") and keeps, for every entry,
   Shadowserver's first-seen day. Read for that date, and for entries that
   left the 90-day table before this project started reading it.

   It runs behind the Dashboard, which is why it is not the source of the
   list itself. Measured on 2026-12-23: its newest entries were recorded
   at 01:00 UTC two days after the day they describe (first seen
   2026-12-21, recorded 2026-12-23T01:00:01Z), while the Dashboard had the
   list for 2026-12-22 by 12:36 UTC that day. Of the Dashboard's 1,378
   CVEs, 11 were not in the mirror: 2 first seen on the latest day, and 9
   seen on 2026-12-06. In the 1,367 both had, the Dashboard's last-seen
   day was the later one in 309 and the earlier one in none.

3. The previous build (see REMEMBERS): a CVE that was listed stays listed
   -- an attack that was seen has been seen -- and a date, once given, is
   only ever replaced by an earlier one.

When the Dashboard cannot be read
---------------------------------
The list is then the mirror's, about a day behind (see `via`). This is
not a rare case: on GitHub's hosted runners, where the scheduled build
runs, the Dashboard could not be reached when this was first deployed.
The run of 2026-12-24 01:02 UTC had all three of its connection attempts
time out (ConnectTimeout), while the same request from an office network
at 01:14 UTC was answered in ten seconds. The Dashboard is still tried
first on every run, briefly (DASHBOARD_TIMEOUT, DASHBOARD_TRIES), so that
its list is used wherever and whenever it can be reached.

What the date is
----------------
date_added is the first day Shadowserver's honeypots saw the vulnerability
attacked: the mirror's date where it has one, otherwise the earliest day
this project has seen the Dashboard report (for a CVE new to the list,
the day in its row). The earliest dates bunch on 2023-10-13 and 2023-10-14
(383 entries on 2026-12-23), which looks like the day this tracking began:
for a vulnerability already under attack by then, the date says when
Shadowserver started counting.

No auth. Not CVE-only (CNVD-..., EDB-... IDs appear too); those are
skipped, as in fetch_circl.py, since this project is keyed by CVE ID.
"""
import datetime
import re
from html.parser import HTMLParser

from http_util import get_json

DASHBOARD_URL = "https://dashboard.shadowserver.org/statistics/honeypot/vulnerability/monitoring/"
DASHBOARD_PARAMS = {"embed": "true", "category": "monitoring", "statistic": "unique_ips"}
# The table's column names are read as text, so ask for the English page.
DASHBOARD_HEADERS = {"Accept": "application/json", "Accept-Language": "en"}
# The list had 1,378 CVEs when this was written. Far fewer means the page
# has changed (or has started cutting the list to its top 100): better to
# keep the previous build's entries than to take a fragment for the list.
MIN_ROWS = 500
# (seconds to connect, seconds to answer) and how many times to try. Kept
# short on the connecting side: where the Dashboard cannot be reached at
# all, every run pays this before it turns to the mirror -- 3 tries of
# 120s each made the first run with this source six minutes longer.
DASHBOARD_TIMEOUT = (15, 120)
DASHBOARD_TRIES = 2

MIRROR_URL = "https://vulnerability.circl.lu/api/kev/"
MIRROR_PER_PAGE = 1000
# The "Shadowserver" origin, as listed at
# https://vulnerability.circl.lu/kev-catalogs (read on 2026-12-23).
MIRROR_ORIGIN_UUID = "c8fb6bf1-f81f-4cb8-95b1-eadbb3b54ee8"

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_ROW_DAY = re.compile(r"[?&]timestamp=(\d{4}-\d{2}-\d{2})")
_LIST_DAY = re.compile(r"Showing results for\s+(\d{4}-\d{2}-\d{2})")

# build.py hands fetch() what the previous build had for this catalog.
REMEMBERS = True

# Set by fetch(): the day the list is for ("YYYY-MM-DD") -- the latest day
# anything on it could have been seen -- and where the list came from:
# "dashboard", or "mirror" when the Dashboard could not be read.
observed_on = None
via = None


def _day(text):
    """text as "YYYY-MM-DD" when it is a real date, else None."""
    try:
        return datetime.date.fromisoformat(text).isoformat()
    except (TypeError, ValueError):
        return None


class _Table(HTMLParser):
    """The Dashboard table: the column names, and for every row its cells
    (text, and data-value: the number behind a rounded figure) and the day
    in its "Details" link."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.header, self.rows = [], []
        self._in_head, self._row, self._cell, self._row_day = False, None, None, None

    def handle_starttag(self, tag, attrs):
        if tag == "thead":
            self._in_head = True
        elif tag == "tr":
            self._row, self._row_day = [], None
        elif tag in ("td", "th") and self._row is not None:
            self._cell = {"text": [], "value": dict(attrs).get("data-value")}
        elif tag == "a" and self._row is not None and self._row_day is None:
            day = _ROW_DAY.search(dict(attrs).get("data-url") or "")
            if day:
                self._row_day = _day(day.group(1))

    def handle_data(self, data):
        if self._cell is not None:
            self._cell["text"].append(data)

    def handle_endtag(self, tag):
        if tag == "thead":
            self._in_head = False
        elif tag in ("td", "th") and self._cell is not None:
            self._cell["text"] = " ".join("".join(self._cell["text"]).split())
            self._row.append(self._cell)
            self._cell = None
        elif tag == "tr" and self._row is not None:
            if self._in_head:
                self.header = [cell["text"] for cell in self._row]
            elif self._row:
                self.rows.append((self._row, self._row_day))
            self._row = None


def _number(cell):
    for text in (cell["value"], cell["text"].replace(",", "")):
        try:
            return float(text)
        except (TypeError, ValueError):
            continue
    return 0.0


def parse_dashboard(payload):
    """({cve_id: {"last_seen": "YYYY-MM-DD" or None}}, the day the list is
    for) out of the Dashboard's answer.

    Raises when the answer does not look like the table this was written
    for, so that a changed page is treated like a failed fetch."""
    html = payload["content"]
    table = _Table()
    table.feed(html)
    if "Vulnerability" not in table.header:
        raise RuntimeError(f"the Dashboard's table has other columns than expected: {table.header}")
    id_column = table.header.index("Vulnerability")
    latest_column = table.header.index("1d") if "1d" in table.header else None

    # The heading says which day the list is for; the latest day in any
    # row's link is the same day, and does not depend on the heading's
    # wording.
    heading = _LIST_DAY.search(html)
    day = (_day(heading.group(1)) if heading else None) or max(
        (row_day for _cells, row_day in table.rows if row_day), default=None)
    if not day:
        raise RuntimeError("the Dashboard's answer does not say which day it is for")

    listed = {}
    for cells, row_day in table.rows:
        if len(cells) != len(table.header):
            continue
        cve_id = cells[id_column]["text"].upper()
        if not CVE_RE.match(cve_id):
            continue  # CNVD-..., EDB-...
        if row_day is None and latest_column is not None and _number(cells[latest_column]) > 0:
            row_day = day  # no link to read, but a figure for the latest day
        listed[cve_id] = {"last_seen": row_day}
    if len(listed) < MIN_ROWS:
        raise RuntimeError(f"the Dashboard's table has only {len(listed)} CVEs (expected {MIN_ROWS} or more)")
    return listed, day


def fetch_dashboard():
    return parse_dashboard(get_json(DASHBOARD_URL, headers=DASHBOARD_HEADERS, params=DASHBOARD_PARAMS,
                                    retries=DASHBOARD_TRIES, timeout=DASHBOARD_TIMEOUT))


def fetch_mirror():
    """{cve_id: {"first_seen": "YYYY-MM-DD", "last_seen": "YYYY-MM-DD" or
    None}} from CIRCL's copy of the list (GCVE BCP-07, the shape
    fetch_circl.py reads)."""
    result = {}
    page = 1
    while True:
        resp = get_json(MIRROR_URL, params={
            "vulnerability_lookup_origin": MIRROR_ORIGIN_UUID,
            "page": page, "per_page": MIRROR_PER_PAGE,
        })
        rows = resp.get("data", [])
        if not rows:
            break
        for row in rows:
            cve_id = (row.get("vulnerability") or {}).get("vulnId")
            if not cve_id or not CVE_RE.match(cve_id):
                continue
            # first_seen_at is GCVE BCP-07's "earliest known exploitation
            # activity based on technical observation" -- what a honeypot
            # sighting is. asserted_at held the same value on every entry
            # when this was written; it is the fallback.
            timestamps = row.get("timestamps") or {}
            first_seen = _day((timestamps.get("first_seen_at") or timestamps.get("asserted_at") or "")[:10])
            if not first_seen:
                continue
            last_seen = _day((timestamps.get("last_seen_at") or "")[:10])
            existing = result.get(cve_id)
            if existing is None:
                result[cve_id] = {"first_seen": first_seen, "last_seen": last_seen}
            else:  # the same CVE under more than one entry
                existing["first_seen"] = min(existing["first_seen"], first_seen)
                existing["last_seen"] = max(filter(None, (existing["last_seen"], last_seen)), default=None)
        if page * MIRROR_PER_PAGE >= (resp.get("metadata") or {}).get("count", 0):
            break
        page += 1
    return result


def merge(listed, day, mirror, previous):
    """One entry per CVE that the Dashboard lists now, the mirror has, or
    the previous build had:

      date_added  first day seen attacked: the earliest day any of the
                  three knows of. For a CVE new to the list that the
                  mirror does not have yet, that is the day in its row.
      last_seen   latest day seen attacked: the latest of the three's
                  last-seen days (None when none of them has one)
    """
    result = {}
    for cve_id in set(listed) | set(mirror) | set(previous):
        on_list, mirrored, before = listed.get(cve_id) or {}, mirror.get(cve_id) or {}, previous.get(cve_id) or {}
        first = [d for d in (mirrored.get("first_seen"), before.get("date_added")) if d]
        last = [d for d in (on_list.get("last_seen"), mirrored.get("last_seen"), before.get("last_seen")) if d]
        result[cve_id] = {
            # A last-seen day counts too: seen on a day means first seen
            # by that day at the latest. With no day at all (a CVE on the
            # list whose row has none to read), the list's own day.
            "date_added": min(first + last) if first or last else day,
            "last_seen": max(last) if last else None,
        }
    return result


def fetch(previous=None):
    """See merge() for what comes back. `previous` is the same thing from
    the previous build ({} or None on the first one).

    The Dashboard and the mirror are both asked. With both, the Dashboard
    decides what is listed and the mirror adds the first-seen days. With
    the Dashboard alone, CVEs new to the list are dated by their row
    until the mirror can be read again. With the mirror alone, the list is
    the mirror's, about a day behind. With neither, this raises, and
    build.py keeps the previous build's entries as they are."""
    global observed_on, via
    previous = previous or {}
    listed, day, dashboard_error = {}, None, None
    try:
        listed, day = fetch_dashboard()
    except Exception as exc:  # noqa: BLE001 -- whatever went wrong, the mirror is next
        dashboard_error = exc
    try:
        mirror = fetch_mirror()
        if not mirror:
            raise RuntimeError("the mirror came back empty")
    except Exception as exc:  # noqa: BLE001 -- whatever went wrong, the answer is the same
        if dashboard_error is not None:
            raise dashboard_error from exc
        # The kind of error only: workflow annotations are public.
        print(f"::warning::Shadowserver's first-seen dates could not be read from CIRCL's mirror "
              f"({type(exc).__name__}); CVEs new to the list are dated by the Dashboard alone until it can be read again")
        mirror = {}
    result = merge(listed, day, mirror, previous)
    if dashboard_error is None:
        via = "dashboard"
        new = sorted(cve_id for cve_id in listed if cve_id not in previous) if previous else []
        print(f"  Dashboard: {len(listed)} CVEs seen in the 90 days to {day}; "
              f"mirror: {len(mirror)}; kept from the previous build only: "
              f"{sum(1 for c in result if c not in listed and c not in mirror)}"
              + (f"; new to the list: {', '.join(new[:20])}{' ...' if len(new) > 20 else ''}" if new else ""))
    else:
        # Not a warning: where the Dashboard cannot be reached, this is
        # what every run does, and meta.json says so (shadowserver_via).
        via = "mirror"
        day = max((entry["last_seen"] for entry in result.values() if entry["last_seen"]), default=None)
        print(f"  Dashboard could not be read ({type(dashboard_error).__name__}); "
              f"the list is CIRCL's mirror of it: {len(mirror)} CVEs, latest sighting {day}; "
              f"kept from the previous build only: {sum(1 for c in result if c not in mirror)}")
    observed_on = day
    return result


if __name__ == "__main__":
    rows = fetch()
    print(f"Shadowserver: {len(rows)} CVEs (list of {observed_on})")
