"""Orchestrator: fetch all 4 KEV catalogs, take their union, look up
Date Published / CVSS for every CVE from the official CVE Program record,
name its Vendor / Product from VulnCheck KEV (the CVE Program record only
where VulnCheck has none), and export docs/data/kevs.json + meta.json for
the static Tabulator viewer.

Any single source failing raises and aborts the whole build (non-zero
exit) rather than silently exporting a partial dataset -- a transient
API outage should never make a CVE look like it "isn't listed" in a
catalog it's actually in. The next scheduled run retries from scratch.
"""
import datetime
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import classify_cve  # trial columns (Attack type / Affected if)
import fetch_cisa
import fetch_circl
import fetch_enisa
import fetch_epss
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
    """({cve_id: row}, rules fingerprint) of the kevs.json this build is
    about to replace; ({}, None) when there is none to read."""
    try:
        with open(os.path.join(DOCS_DATA_DIR, "kevs.json"), "r", encoding="utf-8") as f:
            rows = json.load(f)
        with open(os.path.join(DOCS_DATA_DIR, "meta.json"), "r", encoding="utf-8") as f:
            meta = json.load(f)
    except (OSError, ValueError):
        return {}, None
    return {row["cve_id"]: row for row in rows if isinstance(row, dict) and row.get("cve_id")}, meta.get("rules")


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
    print("Fetching CISA KEV...")
    cisa = fetch_cisa.fetch()
    print(f"  {len(cisa)} CVEs")

    print("Fetching ENISA EUVD...")
    enisa = fetch_enisa.fetch()
    print(f"  {len(enisa)} CVEs")

    print("Fetching CIRCL KEV...")
    circl = fetch_circl.fetch()
    print(f"  {len(circl)} CVEs")

    print("Fetching VulnCheck KEV...")
    vulncheck = fetch_vulncheck.fetch()
    print(f"  {len(vulncheck)} CVEs")

    all_cve_ids = sorted(set(cisa) | set(enisa) | set(circl) | set(vulncheck))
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

    # EPSS only changes once/day (FIRST.org publishes ~13:30 UTC) -- only
    # re-download the bulk CSV on the workflow's dedicated daily schedule
    # (REFRESH_EPSS=true, 14:30 UTC); every other run just reuses whatever
    # was cached last, since re-fetching hourly would gain nothing.
    if os.environ.get("REFRESH_EPSS") == "true":
        print("Refreshing EPSS scores + trend from FIRST.org (current + 1d/7d/30d)...")
        epss_data = fetch_epss.fetch_with_trends(all_cve_ids)
        fetch_epss.save_cache(EPSS_CACHE_PATH, epss_data)
        print(f"  refreshed {len(epss_data)} CVEs")
    else:
        epss_data = fetch_epss.load_cache(EPSS_CACHE_PATH)
        print(f"Using cached EPSS scores ({len(epss_data)} CVEs, not refreshed this run)")

    rows = []
    for cve_id in all_cve_ids:
        enisa_entry = enisa.get(cve_id)
        circl_entry = circl.get(cve_id)
        vulncheck_entry = vulncheck.get(cve_id) or {}
        catalog_dates = {
            "cisa_added": cisa.get(cve_id),
            "enisa_added": enisa_entry["date_added"] if enisa_entry else None,
            "circl_added": circl_entry["date_added"] if circl_entry else None,
            "vulncheck_added": vulncheck_entry.get("date_added"),
        }
        present_dates = [d for d in catalog_dates.values() if d]
        active_since = min(present_dates) if present_dates else None

        meta = metadata.get(cve_id, {})
        date_published = meta.get("date_published")
        # Static baseline (all 4 catalogs included) for CSV export -- the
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
            # When the record last changed -- the "Record Updated" column.
            "date_updated": meta.get("date_updated"),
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
            **catalog_dates,
        })

    # "Changed recently" marks -- before the previous kevs.json is
    # overwritten just below.
    generated_at = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    rules = rules_fingerprint()
    previous_rows, previous_rules = load_previous_build()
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
            "vulncheck": len(vulncheck),
        },
    }
    with open(os.path.join(DOCS_DATA_DIR, "meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta_out, f, indent=1)

    print(f"Wrote {len(rows)} rows to docs/data/kevs.json")


if __name__ == "__main__":
    main()
