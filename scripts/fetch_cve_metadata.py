"""Look up Date Published / CVSS (score, version, vector) / Vendor /
Product for a CVE from the official CVE List on GitHub
(CVEProject/cvelistV5): one small JSON file per CVE, read from
raw.githubusercontent.com.

Until 2026-12 this asked the CVE Services API instead
(cveawg.mitre.org/api/cve/{id}). The records are the same either way --
the repository is generated from that API every few minutes, and of 22
CVEs fetched from both on 2026-12-08, 20 came back as identical JSON and
the other 2 (not published yet) were a 404 on both. What the repository
has and the API lacks is a log of which records changed
(cves/deltaLog.json), and that is the reason for the move: a cache entry
that already had a date and a score used to be final, so a score its CNA
revised afterwards stayed wrong here (on 2026-12-08 CVE-2018-7602 still
showed 9.8 against a record that said 8.1). Now an entry is read again
whenever the log says its record changed -- see _needs_reread().

The old version also paused 6 seconds between requests for a "5
requests/30s" limit the API turned out not to have (its responses
advertise 25,000 a minute, shared by every caller). Nothing here pauses
between requests. GitHub does limit unauthenticated downloads from
raw.githubusercontent.com (its changelog of 2025-05-08) without saying
where the limit is: reading all 6,344 cached records in one go from a
desktop on 2026-12-09 took about 24 minutes and was never refused, and
the first run on a GitHub-hosted runner, the same day, read all 6,345
without a refusal either (the whole build step, EPSS refresh included,
took 6m18s). That is one run from each place, not a guarantee, so a
refusal (429/403) is still treated as something that will happen: the
run waits once, and if refused again it saves what it has and leaves the
rest for the next run.

Vendor / Product are NOT primarily taken from here: the viewer shows
VulnCheck KEV's names (see fetch_vulncheck.py) and uses this module's
cna_vendor/cna_product only for the few CVEs VulnCheck lacks a name for.
The reason is that many CNA records (especially ones assigned by "mitre"
itself as a fallback for reporters without their own CNA) leave
vendor/product as a literal "n/a" placeholder rather than filling in
structured `affected` data -- roughly 40% of this project's dataset.
Until 2026-11 those gaps were filled from NVD's CPE data instead; that
lookup is gone.

Results are cached in data/cve_metadata_cache.json (committed to the
repo), so a normal run reads only the CVEs newly added to a KEV catalog
plus the handful whose record changed since the last run. Reading every
record again happens only on the first run after a field was added to
what the cache keeps (the vector on 2026-12-09; title, description and
CWEs for the trial columns on 2026-12-10), and any time the change log no
longer reaches back to the last run (it keeps about 30 days).

Lookups stop once CVE_METADATA_MAX_MINUTES have gone by; whatever is left
waits for the next run, and what was read so far is still saved. Without
that a run is all-or-nothing, which is what stalled the workflow from
2026-11-05: ~2,600 weekly re-checks had drifted onto the same day, and at
6s apiece the job hit its 240-minute timeout before it could save a
single one -- so the next run faced the same 2,600, and so on for over a
week.
"""
import datetime
import json
import os
import re
import time

import requests

from http_util import USER_AGENT

CVE_RE = re.compile(r"^CVE-(\d{4})-(\d{4,7})$")
CVELIST_RAW_BASE = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"
DELTA_LOG_URL = f"{CVELIST_RAW_BASE}/deltaLog.json"

# A safety net, not a pace: reading every record in the cache took about
# 24 minutes when measured (see the module docstring, which also says
# what this guards against).
DEFAULT_MAX_MINUTES = 120

# A CVE with no record at all is usually one a KEV catalog listed *before*
# its CNA published it -- precisely the case this viewer exists to surface
# (it's what makes Days negative). The change log reports the record as
# "new" once it appears, so these are picked up through _needs_reread()
# like any other change; the timers below only keep that one case from
# depending on the log alone. CVE-2026-85706 is the worked example of why
# the gap matters: CISA/Previdian/VulnCheck all listed it 2026-09-11 and
# the record was published 2026-09-12 02:46Z, so a weekly retry would have
# left it blank (and Days empty instead of -1) until 09-18.
#
# Recent IDs therefore retry roughly every other run. An old CVE still
# missing a record is a different animal -- withdrawn, rejected, or never
# published -- and will most likely never fill in, so it keeps the long
# interval.
UNPUBLISHED_RECHECK_INTERVAL = datetime.timedelta(days=7)
RECENT_UNPUBLISHED_RECHECK_INTERVAL = datetime.timedelta(hours=6)
RECENT_YEARS = 2

# raw.githubusercontent.com may keep serving the previous copy of a file
# for a few minutes after it changes (Cache-Control: max-age=300), so a
# record read right after the log reported a change could still be the
# old one. Anything the log reports within this long before a read is
# therefore read once more on the following run.
DELTA_OVERLAP = datetime.timedelta(hours=1)

# The log's real reach is taken from the log itself. This stands in for
# it only on a run where the log could not be read, so that a log that
# stays unreadable degrades into "re-read each record about once a
# month" instead of into never re-reading anything.
ASSUMED_LOG_SPAN = datetime.timedelta(days=30)

# Give up on the rest of a run's lookups after this many failures in a
# row: by then it is the network or the host, not the individual records.
MAX_CONSECUTIVE_FAILURES = 20

# One wait of at most this long when asked to slow down; a second refusal
# in the same run ends the lookups instead.
MAX_THROTTLE_WAIT_SECONDS = 120
DEFAULT_THROTTLE_WAIT_SECONDS = 60

# v4.0 > v3.1 > v3.0 > v2.0, matching the convention already used by
# Vulnrichment Viewer (see cvss-version-hint in that project's app.js).
CVSS_KEYS_BY_VERSION = ["cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"]

# Every field kept from a record. An entry missing one of these keys was
# written before that field existed and is read again (see _needs_reread).
# title / description / cwes are only there for classify_cve.py (the
# trial Attack type and Affected if columns): the wording is kept, not
# the labels worked out from it, so that a change to the rules reaches
# every row on the next build without reading a single record again.
RECORD_FIELDS = ("date_published", "date_updated", "cvss_score", "cvss_version", "cvss_vector", "cna_vendor", "cna_product",
                 "title", "description", "cwes")

# A few records carry a whole commit message or advisory as their
# description; the rules only look for a handful of phrases, which sit in
# the opening sentences. Cut where the cache would otherwise grow for
# nothing.
DESCRIPTION_MAX_CHARS = 1000
CWE_RE = re.compile(r"CWE-\d+")


class _Throttled(Exception):
    """raw.githubusercontent.com answered 429 or 403."""

    def __init__(self, retry_after):
        super().__init__("throttled")
        self.retry_after = retry_after


def _parse_time(value):
    """ISO 8601 string -> timezone-aware datetime, or None if it isn't one."""
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed


def record_url(cve_id):
    """cves/<year>/<number minus its last three digits>xxx/<id>.json --
    e.g. CVE-2024-3400 -> cves/2024/3xxx/, CVE-2026-105966 -> cves/2026/105xxx/."""
    match = CVE_RE.match(cve_id)
    year, number = match.group(1), match.group(2)
    return f"{CVELIST_RAW_BASE}/{year}/{number[:-3]}xxx/{cve_id}.json"


def _pick_cvss(metrics_lists):
    """metrics_lists: list of (source, metrics-array) pairs, CNA first.
    Score, version and vector all come from the same metric, so the
    AV/AC/AT/PR/UI the viewer derives from the vector always belong to
    the score shown next to them."""
    for key in CVSS_KEYS_BY_VERSION:
        for _source, metrics in metrics_lists:
            for metric in metrics or []:
                cvss = metric.get(key)
                if cvss and cvss.get("baseScore") is not None:
                    return cvss.get("baseScore"), cvss.get("version"), cvss.get("vectorString")
    return None, None, None


def _parse_record(record):
    cna = record.get("containers", {}).get("cna", {})
    adp_list = record.get("containers", {}).get("adp", []) or []

    metrics_lists = [("cna", cna.get("metrics", []))]
    for adp in adp_list:
        metrics_lists.append(("adp", adp.get("metrics", [])))
    cvss_score, cvss_version, cvss_vector = _pick_cvss(metrics_lists)

    vendors, products = [], []
    for affected in cna.get("affected", []) or []:
        v, p = affected.get("vendor"), affected.get("product")
        if v and v not in vendors:
            vendors.append(v)
        if p and p not in products:
            products.append(p)

    # The CNA's English description, and every CWE the CNA or an ADP
    # (CISA's Vulnrichment adds one to many records) put on the record.
    description = None
    for entry in cna.get("descriptions", []) or []:
        if str(entry.get("lang", "")).lower().startswith("en") and entry.get("value"):
            description = " ".join(str(entry["value"]).split())[:DESCRIPTION_MAX_CHARS]
            break
    cwes = []
    for container in [cna] + list(adp_list):
        for problem_type in container.get("problemTypes", []) or []:
            for entry in problem_type.get("descriptions", []) or []:
                for cwe in CWE_RE.findall(f"{entry.get('cweId') or ''} {entry.get('description') or ''}"):
                    if cwe not in cwes:
                        cwes.append(cwe)

    return {
        "date_published": record.get("cveMetadata", {}).get("datePublished"),
        # When anything in the record last changed -- the CNA's part or an
        # ADP's. Kept in the cache only, for looking into "which state of
        # the record did this value come from?"; build.py does not ship
        # it. (It was a "Record Updated" column for a few hours on
        # 2026-12-10 and came out again: nearly every update is an ADP
        # adding metadata the table does not use, so the date moving told
        # a reader nothing about the row in front of them.)
        "date_updated": record.get("cveMetadata", {}).get("dateUpdated"),
        "cvss_score": cvss_score,
        "cvss_version": cvss_version,
        "cvss_vector": cvss_vector,
        "cna_vendor": "; ".join(vendors) or None,
        "cna_product": "; ".join(products) or None,
        "title": " ".join(str(cna["title"]).split()) if cna.get("title") else None,
        "description": description,
        "cwes": cwes or None,
    }


def _fetch_cve_record(session, cve_id):
    """Returns the RECORD_FIELDS of this CVE as a dict -- every value None
    when the list has no such record (a 404: reserved, not published yet).
    Returns None on a transient failure, so the caller leaves the cache as
    it was and the next run tries again. Raises _Throttled on a 429/403."""
    for attempt in range(2):
        try:
            resp = session.get(record_url(cve_id), timeout=30)
            if resp.status_code == 404:
                return dict.fromkeys(RECORD_FIELDS)
            if resp.status_code in (429, 403):
                raise _Throttled(resp.headers.get("Retry-After"))
            resp.raise_for_status()
            return _parse_record(resp.json())
        except (requests.RequestException, ValueError):
            if attempt == 0:
                time.sleep(2)
    return None


def _throttle_wait_seconds(retry_after):
    """How long to wait before the one retry, or None for "don't bother"."""
    try:
        wait = float(retry_after) if retry_after is not None else DEFAULT_THROTTLE_WAIT_SECONDS
    except ValueError:
        wait = DEFAULT_THROTTLE_WAIT_SECONDS
    return wait if 0 <= wait <= MAX_THROTTLE_WAIT_SECONDS else None


def _load_delta_log(session):
    """Reads cvelistV5's change log: a list, newest first, of one entry per
    repository update (roughly every 7 minutes), each with a `fetchTime`
    and the records that update added (`new`) or rewrote (`updated`). On
    2026-12-09 it was 26 MB of JSON (1.6 MB as actually transferred,
    gzip-compressed), 3,687 entries covering the previous 30 days.

    Returns (changes, oldest, newest) -- `changes` maps a CVE ID to the
    time of the latest entry that lists it -- or None when the log can't
    be read or isn't in that shape."""
    try:
        resp = session.get(DELTA_LOG_URL, timeout=120)
        resp.raise_for_status()
        log = resp.json()
    except (requests.RequestException, ValueError):
        return None
    if not isinstance(log, list):
        return None

    changes = {}
    oldest = newest = None
    for update in log:
        if not isinstance(update, dict):
            continue
        fetched_at = _parse_time(update.get("fetchTime"))
        if fetched_at is None:
            continue
        if oldest is None or fetched_at < oldest:
            oldest = fetched_at
        if newest is None or fetched_at > newest:
            newest = fetched_at
        # `error` has been empty in every entry seen so far; if it ever
        # names a record, that record is at least worth another look.
        for kind in ("new", "updated", "error"):
            for item in update.get(kind) or []:
                cve_id = item.get("cveId") if isinstance(item, dict) else None
                if cve_id and (cve_id not in changes or changes[cve_id] < fetched_at):
                    changes[cve_id] = fetched_at
    if oldest is None:
        return None
    return changes, oldest, newest


def _unpublished_recheck_interval(cve_id, now):
    match = CVE_RE.match(cve_id)
    if match and int(match.group(1)) >= now.year - (RECENT_YEARS - 1):
        return RECENT_UNPUBLISHED_RECHECK_INTERVAL
    return UNPUBLISHED_RECHECK_INTERVAL


def _needs_reread(cve_id, entry, now, changes, log_oldest, synced_through):
    """True when this cache entry may no longer match its record.

    changes / log_oldest: from _load_delta_log(). synced_through: the
    point up to which a previous run left the whole cache caught up with
    the log (see ensure_metadata), or None."""
    # Written before one of the fields existed.
    if any(field not in entry for field in RECORD_FIELDS):
        return True
    read_at = _parse_time(entry.get("checked_at"))
    if read_at is None:
        return True

    if entry.get("date_published") is None and now - read_at >= _unpublished_recheck_interval(cve_id, now):
        return True

    # The entry is known good up to `verified`: shortly before it was last
    # read, or -- once that is further back than the log reaches -- the
    # point the cache as a whole was last caught up to. Without the
    # second half every entry would fall off the end of the log 30 days
    # after it was read and be fetched again for nothing.
    verified = read_at - DELTA_OVERLAP
    if synced_through is not None and synced_through > verified:
        verified = synced_through
    if verified < log_oldest:
        return True  # the log can't say what happened in between
    changed_at = changes.get(cve_id)
    return changed_at is not None and changed_at > verified


def _newest_first(cve_id):
    match = CVE_RE.match(cve_id)
    return -int(match.group(1)), -int(match.group(2))


def load_cache(path):
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def save_cache(path, cache):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cache, f, indent=1, sort_keys=True)
        f.write("\n")


def load_state(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            state = json.load(f)
    except (OSError, ValueError):
        return {}
    return state if isinstance(state, dict) else {}


def save_state(path, state):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=1, sort_keys=True)
        f.write("\n")


def ensure_metadata(cve_ids, cache_path, state_path):
    """Brings the cache up to date for `cve_ids` and returns (cache, number
    of records read).

    state_path holds one value, `synced_through`: a time such that every
    entry in the cache reflects every change the log reported up to then.
    It only moves forward on a run that finished everything it set out to
    read, and it is always written (null until the first such run) so the
    workflow's `git add` of it can't fail on a missing file."""
    now = datetime.datetime.now(datetime.timezone.utc)
    cache = load_cache(cache_path)
    synced_through = _parse_time(load_state(state_path).get("synced_through"))

    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT

    delta = _load_delta_log(session)
    if delta is None:
        print("  WARNING: could not read cvelistV5's change log (deltaLog.json); "
              "records changed since the last run are not re-read this time")
        changes, log_oldest, log_newest = {}, now - ASSUMED_LOG_SPAN, None
    else:
        changes, log_oldest, log_newest = delta
        print(f"  change log covers {log_oldest.isoformat(timespec='seconds')} to {log_newest.isoformat(timespec='seconds')}; "
              f"cache caught up through {synced_through.isoformat(timespec='seconds') if synced_through else '(never)'}")

    # Never-seen CVEs first: a newly listed CVE with no date at all matters
    # more than a re-read, and the time budget may cut the list short.
    # Re-reads cover every entry in the cache, not only today's `cve_ids`
    # -- `synced_through` speaks for the whole cache, so a CVE that drops
    # out of every catalog and later comes back must not have gone stale
    # in between. Newest IDs first, for the same "may be cut short" reason.
    never_seen = [c for c in cve_ids if CVE_RE.match(c) and c not in cache]
    rereads = sorted(
        (c for c in cache
         if CVE_RE.match(c) and _needs_reread(c, cache[c], now, changes, log_oldest, synced_through)),
        key=_newest_first,
    )
    due = never_seen + rereads
    print(f"  to read: {len(never_seen)} new to the cache, {len(rereads)} to read again")

    budget_seconds = 60 * float(os.environ.get("CVE_METADATA_MAX_MINUTES", DEFAULT_MAX_MINUTES))
    started_at = time.monotonic()

    fetched = failed = consecutive_failures = 0
    throttle_waits_left = 1
    stopped_because = None
    index = 0
    while index < len(due):
        if time.monotonic() - started_at > budget_seconds:
            stopped_because = "time budget reached"
            break
        cve_id = due[index]
        try:
            fields = _fetch_cve_record(session, cve_id)
        except _Throttled as throttled:
            wait = _throttle_wait_seconds(throttled.retry_after)
            if throttle_waits_left and wait is not None:
                throttle_waits_left -= 1
                print(f"  raw.githubusercontent.com asked to slow down after {index} lookup(s); waiting {wait:.0f}s once")
                time.sleep(wait)
                continue  # same CVE again
            stopped_because = "raw.githubusercontent.com is refusing requests"
            break
        index += 1
        if fields is None:
            # Transient failure -- leave uncached (or stale), retry next run.
            failed += 1
            consecutive_failures += 1
            if consecutive_failures >= MAX_CONSECUTIVE_FAILURES:
                stopped_because = f"{consecutive_failures} lookups failed in a row"
                break
            continue
        consecutive_failures = 0
        cache[cve_id] = {**fields, "checked_at": now.isoformat()}
        fetched += 1

    left = len(due) - index
    if stopped_because:
        print(f"  {stopped_because}; {left} lookup(s) left for the next run")
    if failed:
        print(f"  {failed} lookup(s) failed and will be tried again next run")
    if fetched:
        save_cache(cache_path, cache)

    # Only a run with nothing outstanding may claim the cache is caught up.
    # The overlap is subtracted here too, so the changes reported just
    # before this run's reads are looked at once more by the next one.
    if log_newest is not None and not left and not failed:
        caught_up = log_newest - DELTA_OVERLAP
        if synced_through is None or caught_up > synced_through:
            synced_through = caught_up
    save_state(state_path, {"synced_through": synced_through.isoformat() if synced_through else None})
    return cache, fetched
