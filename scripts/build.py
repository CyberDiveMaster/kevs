"""Orchestrator: fetch the 4 KEV catalogs and Shadowserver's list of
vulnerabilities seen attacked, take their union, look up
Date Published / CVSS for every CVE from the official CVE Program record,
name its Vendor / Product from VulnCheck KEV (the CVE Program record only
where VulnCheck has none), and export docs/data/kevs.json + meta.json for
the static Tabulator viewer.

A catalog that cannot be fetched keeps the entries it had in the previous
build (see fetch_catalogs): a transient API outage must never make a CVE
look like it "isn't listed" in a catalog it is actually in, and one
source being down must not stop the others from updating -- which is
what happened until 2026-12-10, when a failed fetch aborted the whole
build. EPSS is treated the same way (see epss_scores). meta.json says
which sources were carried over and since when, and the viewer shows it.
The build still aborts when there is nothing to carry over, or when no
catalog at all could be fetched. The one exception is a catalog that has
never been fetched (one just added): the build goes on without it.
"""
import datetime
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(__file__))

import classify_cve  # trial columns (Attack type / Affected if)
import fetch_cisa
import fetch_circl
import fetch_enisa
import fetch_epss
import fetch_shadowserver
import fetch_vulncheck
from fetch_cve_metadata import ensure_metadata

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE_PATH = os.path.join(REPO_ROOT, "data", "cve_metadata_cache.json")
# How far the cache above is caught up with cvelistV5's change log -- see
# fetch_cve_metadata.ensure_metadata(). Committed alongside the cache.
CVELIST_SYNC_PATH = os.path.join(REPO_ROOT, "data", "cvelist_sync.json")
EPSS_CACHE_PATH = os.path.join(REPO_ROOT, "data", "epss_cache.json")
DOCS_DATA_DIR = os.path.join(REPO_ROOT, "docs", "data")

# --- "Changed recently" marks for the trial columns ---
# What a CVE is and whom it affects becomes clearer in the days after it
# is listed, and its record is rewritten to match. When a rewrite moves a
# trial column to a different value, the row remembers the old value and
# the day, so the viewer can point at what moved instead of leaving
# readers to re-check every row.
#
# The memory is the published kevs.json itself: each build reads the one
# it is about to replace. A value that differs because the *rules* were
# edited is not news about the CVE, so nothing is marked on a build whose
# classify_cve.py differs from the one behind the previous kevs.json
# (meta.json carries its fingerprint).
TRACKED_COLUMNS = ("attack_type", "affected_if")
CHANGE_MARK_KEEP_DAYS = 60


def rules_fingerprint():
    with open(classify_cve.__file__, "rb") as f:
        # Same on a Windows checkout (CRLF) as on the runner (LF).
        return hashlib.sha256(f.read().replace(b"\r\n", b"\n")).hexdigest()[:12]


def load_previous_build():
    """({cve_id: row}, meta.json as a dict) of the build this one is about
    to replace; ({}, {}) when there is none to read."""
    try:
        with open(os.path.join(DOCS_DATA_DIR, "kevs.json"), "r", encoding="utf-8") as f:
            rows = json.load(f)
        with open(os.path.join(DOCS_DATA_DIR, "meta.json"), "r", encoding="utf-8") as f:
            meta = json.load(f)
    except (OSError, ValueError):
        return {}, {}
    if not isinstance(rows, list) or not isinstance(meta, dict):
        return {}, {}
    return {row["cve_id"]: row for row in rows if isinstance(row, dict) and row.get("cve_id")}, meta


# --- Catalogs: fetch each, and keep the previous build's entries for one
# that cannot be fetched ---
CATALOGS = (
    ("cisa", "CISA KEV", fetch_cisa),
    ("enisa", "ENISA EUVD", fetch_enisa),
    ("circl", "CIRCL KEV", fetch_circl),
    # Not a curated list like the other four: what Shadowserver's honeypots
    # have seen attacked (see fetch_shadowserver.py). Added 2026-12, and
    # placed where its column is in the viewer.
    ("shadowserver", "Shadowserver", fetch_shadowserver),
    ("vulncheck", "VulnCheck KEV", fetch_vulncheck),
)


def previous_catalog(key, previous_rows):
    """What this catalog's fetch() returned for the previous build, put
    back together from that build's rows."""
    if key == "cisa":
        return {c: r["cisa_added"] for c, r in previous_rows.items() if r.get("cisa_added")}
    if key == "enisa":
        return {c: {"date_added": r["enisa_added"], "enisa_id": r.get("enisa_id")}
                for c, r in previous_rows.items() if r.get("enisa_added")}
    if key == "circl":
        return {c: {"date_added": r["circl_added"], "entry_uuid": r.get("circl_entry_uuid")}
                for c, r in previous_rows.items() if r.get("circl_added")}
    if key == "shadowserver":
        return {c: {"date_added": r["shadowserver_added"], "last_seen": r.get("shadowserver_last_seen")}
                for c, r in previous_rows.items() if r.get("shadowserver_added")}
    # VulnCheck. A row's vendor / product are VulnCheck's wherever it had
    # them (see main), so handing them back as VulnCheck's keeps them.
    return {c: {"date_added": r["vulncheck_added"], "vendor": r.get("vendor"), "product": r.get("product")}
            for c, r in previous_rows.items() if r.get("vulncheck_added")}


def _error_text(exc):
    """An error's own wording for the run's log, so a source that was
    carried over can still be diagnosed from it (the traceback that used
    to end the build is gone). Everything after a "?" in a URL is dropped:
    VulnCheck's download link is pre-signed, and the signature is there.
    Kept to one line, so that nothing in it can start a line of its own
    (a line starting with "::" is a command to the workflow runner)."""
    one_line = " ".join(str(exc).split())
    return re.sub(r"\?[^\s'\")]*", "?...", one_line)[:600]


def _never_fetched(key, previous_meta):
    """True for a catalog the published data has never had: no build has
    recorded fetching it, and the previous one counted no entry of it."""
    return (key not in (previous_meta.get("fetched_at") or {})
            and not (previous_meta.get("source_counts") or {}).get(key))


def fetch_catalogs(previous_rows, previous_meta, now):
    """Returns ({key: entries}, {key: when it was last fetched}, [keys
    carried over from the previous build]).

    A catalog counts as failed when its fetch raises -- or returns nothing
    at all, since every one of them has had entries for as long as this
    project has existed and an empty answer has only ever meant something
    was wrong at the other end. A failed catalog keeps what the previous
    build had for it, and the next run that can fetch it again simply uses
    what it gets: nothing else has to be undone.

    The warning names the kind of error only: workflow annotations are
    readable by anyone, signed in or not. The error's wording goes to the
    log instead (see _error_text)."""
    fetched_at = dict(previous_meta.get("fetched_at") or {})
    catalogs, carried_over, failed = {}, [], 0
    for key, label, module in CATALOGS:
        print(f"Fetching {label}...")
        try:
            if getattr(module, "REMEMBERS", False):
                # A source that only shows a moving window (Shadowserver:
                # the last 90 days) is handed what the previous build had,
                # and returns it with today's list merged in.
                entries = module.fetch(previous_catalog(key, previous_rows))
            else:
                entries = module.fetch()
            if not entries:
                raise RuntimeError("the catalog came back empty")
            fetched_at[key] = now.isoformat()
        except Exception as exc:  # noqa: BLE001 -- whatever went wrong, the answer is the same
            failed += 1
            entries = previous_catalog(key, previous_rows)
            if not entries and not (previous_rows and _never_fetched(key, previous_meta)):
                raise  # nothing to fall back on: better no build than one without this catalog
            if not entries:
                # A catalog added to CATALOGS since the previous build,
                # which no build has managed to fetch yet. There is nothing
                # of it to lose, so the build goes on without it (its
                # column stays empty) and the next run tries again: one
                # source being unreachable must not stop the others from
                # updating, on its first day either.
                print(f"  failed: {type(exc).__name__}: {_error_text(exc)}")
                print(f"::warning::{label} could not be fetched ({type(exc).__name__}) "
                      "and has never been fetched before; building without it")
                catalogs[key] = {}
                continue
            carried_over.append(key)
            # A build from before this existed did not record it; its own
            # time is when all four were last fetched.
            fetched_at.setdefault(key, previous_meta.get("generated_at"))
            print(f"  failed: {type(exc).__name__}: {_error_text(exc)}")
            print(f"::warning::{label} could not be fetched ({type(exc).__name__}); "
                  f"keeping its {len(entries)} entries as of {fetched_at[key]}")
        print(f"  {len(entries)} CVEs")
        catalogs[key] = entries
    if failed == len(CATALOGS):
        raise SystemExit("No catalog could be fetched; leaving the published data as it is.")
    return catalogs, fetched_at, carried_over


def epss_scores(cve_ids, previous_meta, fetched_at, carried_over, now):
    """(EPSS scores for the rows, the day FIRST scored them for). Adds to
    fetched_at / carried_over the same way fetch_catalogs does for a
    catalog.

    FIRST.org publishes one file a day (~13:30 UTC). Every run downloads
    it and reads its score date. When that is the day the cache was built
    from, the cache is used as it is. When it is newer -- or the file
    scores a CVE the cache has nothing for, such as one listed since --
    the scores and their trend are worked out again, so a new day's scores
    show up with the first run after FIRST publishes them. (Until
    2026-12-11 only a dedicated daily schedule and manual runs looked; see
    fetch_epss.py.)

    A download that fails keeps the cached scores instead of stopping the
    build, and the next run looks again."""
    cached = fetch_epss.load_cache(EPSS_CACHE_PATH)
    cached_date = previous_meta.get("epss_score_date")
    print("Checking EPSS scores at FIRST.org...")
    try:
        score_date, current = fetch_epss.fetch_current(cve_ids)
        if not current:
            raise RuntimeError("the EPSS file had none of these CVEs")
        not_cached = sum(1 for cve_id in current if cve_id not in cached)
        if score_date is not None and score_date == cached_date and not not_cached:
            fetched_at["epss"] = now.isoformat()
            print(f"  still the scores of {score_date}: using the {len(cached)} cached")
            return cached, cached_date
        print(f"  scores of {score_date} (cached: {cached_date}), {not_cached} CVE(s) not in the cache: "
              "working out the trend (1d/7d/30d before)...")
        epss_data = fetch_epss.add_trends(current, score_date)
    except Exception as exc:  # noqa: BLE001 -- same as for a catalog
        carried_over.append("epss")
        print(f"  failed: {type(exc).__name__}: {_error_text(exc)}")
        print(f"::warning::EPSS could not be fetched ({type(exc).__name__}); "
              f"keeping the {len(cached)} cached scores" + (f" of {cached_date}" if cached_date else ""))
        return cached, cached_date
    fetch_epss.save_cache(EPSS_CACHE_PATH, epss_data)
    fetched_at["epss"] = now.isoformat()
    print(f"  refreshed {len(epss_data)} CVEs")
    return epss_data, score_date


def mark_changes(rows, previous_rows, same_rules, today):
    """Adds <column>_was / <column>_changed_at to the rows whose trial
    column differs from the previous build, and carries earlier marks
    over until they are CHANGE_MARK_KEEP_DAYS old. Returns how many marks
    are new."""
    keep_from = (today - datetime.timedelta(days=CHANGE_MARK_KEEP_DAYS)).isoformat()
    marked = 0
    for row in rows:
        previous = previous_rows.get(row["cve_id"])
        if previous is None:
            continue  # newly listed: nothing to compare with
        for column in TRACKED_COLUMNS:
            was_key, at_key = f"{column}_was", f"{column}_changed_at"
            # Only a value that was there and is now different counts. A
            # row getting its first value is not a change: that is what
            # every row does once its record has been read (after a re-read
            # that was cut short, hundreds would do it at once), and what a
            # CVE listed ahead of its record does on the day it is published.
            if same_rules and previous.get(column) is not None and previous[column] != row[column]:
                row[was_key], row[at_key] = previous[column], today.isoformat()
                marked += 1
            elif previous.get(at_key) and previous[at_key] >= keep_from:
                row[was_key], row[at_key] = previous.get(was_key), previous[at_key]
    return marked


def main():
    generated_at = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    # The build this one replaces: what to keep for a catalog that cannot
    # be fetched, and what the trial columns said last time.
    previous_rows, previous_meta = load_previous_build()

    catalogs, fetched_at, carried_over = fetch_catalogs(previous_rows, previous_meta, generated_at)
    cisa, enisa, circl, shadowserver, vulncheck = (catalogs[key] for key, _label, _module in CATALOGS)
    # The day Shadowserver's list is for. A build that could not fetch the
    # list keeps the day of the one it is showing.
    shadowserver_observed_on = fetch_shadowserver.observed_on or previous_meta.get("shadowserver_observed_on")
    # Where the list came from: Shadowserver's Dashboard, or CIRCL's mirror
    # of it (about a day behind) when the Dashboard could not be read.
    shadowserver_via = fetch_shadowserver.via or previous_meta.get("shadowserver_via")

    all_cve_ids = sorted(set(cisa) | set(enisa) | set(circl) | set(vulncheck) | set(shadowserver))
    print(f"Union: {len(all_cve_ids)} unique CVEs")

    # Vendor / Product come from VulnCheck wherever it has both; the CVE
    # record's own names only matter for the handful of CVEs where it
    # doesn't. Counted here just for the log.
    named_by_vulncheck = sum(
        1 for c in all_cve_ids
        if c in vulncheck and vulncheck[c]["vendor"] and vulncheck[c]["product"]
    )
    print(f"Vendor/Product: VulnCheck names {named_by_vulncheck} CVEs, "
          f"{len(all_cve_ids) - named_by_vulncheck} fall back to the CVE record")

    print("Resolving CVE metadata from cvelistV5 (Date Published / CVSS / fallback Vendor / Product)...")
    metadata, fetched = ensure_metadata(all_cve_ids, CACHE_PATH, CVELIST_SYNC_PATH)
    print(f"  read {fetched} record(s), {len(metadata)} cached total")

    epss_data, epss_score_date = epss_scores(all_cve_ids, previous_meta, fetched_at, carried_over, generated_at)

    rows = []
    for cve_id in all_cve_ids:
        enisa_entry = enisa.get(cve_id)
        circl_entry = circl.get(cve_id)
        vulncheck_entry = vulncheck.get(cve_id) or {}
        shadowserver_entry = shadowserver.get(cve_id) or {}
        catalog_dates = {
            "cisa_added": cisa.get(cve_id),
            "enisa_added": enisa_entry["date_added"] if enisa_entry else None,
            "circl_added": circl_entry["date_added"] if circl_entry else None,
            # Not a listing date like the other four: the first day
            # Shadowserver's honeypots saw the CVE attacked (see
            # fetch_shadowserver.py).
            "shadowserver_added": shadowserver_entry.get("date_added"),
            "vulncheck_added": vulncheck_entry.get("date_added"),
        }
        present_dates = [d for d in catalog_dates.values() if d]
        active_since = min(present_dates) if present_dates else None

        meta = metadata.get(cve_id, {})
        date_published = meta.get("date_published")
        # Static baseline (every catalog included) for CSV export -- the
        # viewer recomputes this live from whichever catalogs are still
        # included when one is excluded via its header x button, same as
        # active_since itself. Can be negative: a catalog sometimes lists
        # a CVE as exploited before cve.org's own record is published.
        days_to_active = None
        if active_since and date_published:
            days_to_active = (
                datetime.date.fromisoformat(active_since)
                - datetime.date.fromisoformat(date_published[:10])
            ).days
        # Per field, not per row: VulnCheck occasionally has a vendor but
        # no product. The cve.org value is passed through as-is, so a CNA
        # that wrote a literal "n/a" still shows as "n/a".
        vendor = vulncheck_entry.get("vendor") or meta.get("cna_vendor")
        product = vulncheck_entry.get("product") or meta.get("cna_product")
        epss_entry = epss_data.get(cve_id) or {}
        # Trial columns: keyword rules over the record's own wording,
        # worked out afresh on every build (see classify_cve.py). All
        # three stay None for a CVE whose record is not published yet.
        attack_type = classify_cve.attack_type(meta.get("title"), meta.get("description"), meta.get("cwes"))
        affected_if_kind, affected_if = classify_cve.affected_if(
            meta.get("title"), meta.get("description"), meta.get("cwes"), meta.get("cvss_vector"), vendor, product)
        rows.append({
            "cve_id": cve_id,
            "date_published": date_published,
            "cvss_score": meta.get("cvss_score"),
            "cvss_version": meta.get("cvss_version"),
            # The vector cvss_score was computed from. The viewer splits
            # it into its AV / AC / AT / PR / UI columns in the browser.
            "cvss_vector": meta.get("cvss_vector"),
            "epss": epss_entry.get("epss"),
            "epss_percentile": epss_entry.get("percentile"),
            # Change vs. the longest of 30d/7d/1d ago that actually has a
            # snapshot for this CVE -- None/{} when not even yesterday's
            # snapshot has it (e.g. published within the last day).
            "epss_trend_window": epss_entry.get("trend_window_days"),
            "epss_trend_delta": epss_entry.get("trend_delta"),
            "epss_deltas": epss_entry.get("deltas") or {},
            "vendor": vendor,
            "product": product,
            "attack_type": attack_type,
            "affected_if": affected_if,
            "affected_if_kind": affected_if_kind,
            "active_since": active_since,
            "days_to_active": days_to_active,
            "enisa_id": enisa_entry["enisa_id"] if enisa_entry else None,
            # Both only exist to build per-entry deep links in the viewer.
            "circl_entry_uuid": circl_entry["entry_uuid"] if circl_entry else None,
            # The latest day Shadowserver saw it attacked. How recent that
            # is, is counted from meta.shadowserver_observed_on (the day
            # the list is for), not from today.
            "shadowserver_last_seen": shadowserver_entry.get("last_seen"),
            **catalog_dates,
        })

    # "Changed recently" marks, against the build read at the top of main
    # (its kevs.json is overwritten just below).
    rules = rules_fingerprint()
    previous_rules = previous_meta.get("rules")
    marked = mark_changes(rows, previous_rows, previous_rules == rules, generated_at.date())
    print(f"Trial columns: {marked} value(s) changed since the previous build"
          + ("" if previous_rules == rules else " (rules differ from the previous build's, so nothing is marked)"))

    os.makedirs(DOCS_DATA_DIR, exist_ok=True)
    with open(os.path.join(DOCS_DATA_DIR, "kevs.json"), "w", encoding="utf-8") as f:
        json.dump(rows, f, separators=(",", ":"))

    meta_out = {
        "generated_at": generated_at.isoformat(),
        "rules": rules,
        "cve_count": len(rows),
        "source_counts": {
            "cisa": len(cisa),
            "enisa": len(enisa),
            "circl": len(circl),
            "shadowserver": len(shadowserver),
            "vulncheck": len(vulncheck),
        },
        # The day Shadowserver's list is for: the latest day a row's
        # shadowserver_last_seen could be.
        "shadowserver_observed_on": shadowserver_observed_on,
        # "dashboard" or "mirror" (see fetch_shadowserver.py).
        "shadowserver_via": shadowserver_via,
        # When each source (the catalogs, and "epss") was last
        # actually fetched, and the ones this build could not fetch and
        # shows as they were then (normally none). The viewer says so
        # under "last updated".
        "fetched_at": fetched_at,
        "carried_over": carried_over,
        # The day FIRST scored the EPSS values shown for. The next build
        # compares it with FIRST's current file to tell whether there is
        # anything newer to work out.
        "epss_score_date": epss_score_date,
    }
    with open(os.path.join(DOCS_DATA_DIR, "meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta_out, f, indent=1)

    print(f"Wrote {len(rows)} rows to docs/data/kevs.json")


if __name__ == "__main__":
    main()
