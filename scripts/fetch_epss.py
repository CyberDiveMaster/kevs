"""Fetch EPSS (Exploit Prediction Scoring System) scores from FIRST.org.

FIRST publishes a single bulk CSV covering every scored CVE, refreshed
once daily (~13:30 UTC) -- https://www.first.org/epss/data. No auth, no
per-CVE rate limit; one download covers the whole union. Historical
snapshots are available too, one gzip CSV per calendar day back to
2021-04-14, at a date-stamped URL -- used here to compute a trend
(change over the longest of 30d/7d/1d that actually has data for that
CVE, since KEV catalogs often flag a CVE within days of publication,
before 30 days of EPSS history even exists for it). These are fetched
fresh each time and never stored in the repo, so this doesn't grow
repo size over time -- only the small per-CVE result ends up cached.

Every run downloads the current file (fetch_current) and reads the day
it was scored for from its first line. build.py works the trend out
again (add_trends: three more downloads) only when that day is newer
than the one data/epss_cache.json was built from, or the file scores a
CVE the cache has nothing for; otherwise it reuses the cache.

Until 2026-12-11 only a dedicated daily schedule (14:30 UTC) and manual
runs re-downloaded anything. GitHub ran that schedule 2 to 22 hours late,
so a new day's scores went unseen for most of that day. Running late
also skewed the trend: its windows were counted back from the day of the
run, and a run between 00:00 and 13:30 UTC still gets yesterday's file as
"current" -- so "1 day ago" was that same file and the 1-day change was
0 for every CVE. The windows are now counted back from the score date.
"""
import csv
import datetime
import gzip
import io
import json
import os
import re

import requests

from http_util import USER_AGENT

CURRENT_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
DATED_URL = "https://epss.empiricalsecurity.com/epss_scores-{date}.csv.gz"

# Longest first -- fetch_with_trends() picks the first of these that
# actually has a historical snapshot for a given CVE, so the earliest
# possible history in the SPECIFICATION is more true a signal, but the
# 1d fallback is what makes freshly-published/freshly-KEV-listed CVEs
# (which VulnCheck in particular flags very quickly) show a trend at all
# instead of always "-".
TREND_WINDOWS_DAYS = [30, 7, 1]


# The first line of every file, e.g.
# "#model_version:v2026.06.15,score_date:2026-12-10T12:00:21Z"
_SCORE_DATE = re.compile(r"score_date:(\d{4}-\d{2}-\d{2})")


def _parse_bulk_csv(content_bytes, wanted):
    """(the day the file was scored for as "YYYY-MM-DD", or None when its
    first line does not say; {cve_id: {"epss", "percentile"}})"""
    result = {}
    with gzip.GzipFile(fileobj=io.BytesIO(content_bytes)) as gz:
        text = io.TextIOWrapper(gz, encoding="utf-8")
        found = _SCORE_DATE.search(next(text))  # a comment line, not CSV
        for row in csv.DictReader(text):
            cve_id = row["cve"]
            if cve_id in wanted:
                result[cve_id] = {"epss": float(row["epss"]), "percentile": float(row["percentile"])}
    return (found.group(1) if found else None), result


def _fetch_url(url, wanted):
    resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=60)
    resp.raise_for_status()
    return _parse_bulk_csv(resp.content, wanted)


def fetch_current(cve_ids):
    """(score date, {cve_id: {"epss": float, "percentile": float}}) from
    FIRST's current file -- one download."""
    return _fetch_url(CURRENT_URL, set(cve_ids))


def fetch(cve_ids):
    """Current EPSS scores only -- {cve_id: {"epss": float, "percentile": float}}."""
    return fetch_current(cve_ids)[1]


def add_trends(current, score_date):
    """The scores fetch_current returned, plus a trend computed against
    whichever of 30d/7d/1d before score_date actually has a snapshot for
    that CVE (FIRST's archive only goes back to 2021-04-14, and a CVE
    published more recently than the window obviously has no earlier
    snapshot either).

    Returns {cve_id: {"epss", "percentile", "trend_window_days",
    "trend_delta", "deltas"}}, where trend_window_days/trend_delta are
    the primary (longest-available) window and its epss delta, and
    "deltas" holds every window that had data (keyed by the window as a
    string, e.g. {"7": 0.123}), for a fuller tooltip. Both are None/{}
    when not even the day before's snapshot has this CVE.

    A day FIRST has no file for (it answers 403 or 404) just leaves that
    window out. Any other failure is raised: the caller keeps what it had
    and tries again, rather than storing a day's scores without a trend.
    """
    wanted = set(current)
    # Counted back from the day the scores are for, not from today: the
    # two differ on any run before FIRST's daily publish (~13:30 UTC).
    if score_date:
        base = datetime.date.fromisoformat(score_date)
    else:
        base = datetime.datetime.now(datetime.timezone.utc).date()
    historical = {}
    for days in TREND_WINDOWS_DAYS:
        date_str = (base - datetime.timedelta(days=days)).isoformat()
        try:
            historical[days] = _fetch_url(DATED_URL.format(date=date_str), wanted)[1]
        except requests.HTTPError as exc:
            if exc.response is None or exc.response.status_code not in (403, 404):
                raise
            historical[days] = {}

    result = {}
    for cve_id, cur in current.items():
        deltas = {}
        for days in TREND_WINDOWS_DAYS:
            past = historical.get(days, {}).get(cve_id)
            if past is not None:
                deltas[str(days)] = cur["epss"] - past["epss"]

        trend_window_days, trend_delta = None, None
        for days in TREND_WINDOWS_DAYS:  # longest first
            if str(days) in deltas:
                trend_window_days, trend_delta = days, deltas[str(days)]
                break

        result[cve_id] = {
            "epss": cur["epss"],
            "percentile": cur["percentile"],
            "trend_window_days": trend_window_days,
            "trend_delta": trend_delta,
            "deltas": deltas,
        }
    return result


def fetch_with_trends(cve_ids):
    """fetch_current and add_trends in one go."""
    score_date, current = fetch_current(cve_ids)
    return add_trends(current, score_date)


def load_cache(path):
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def save_cache(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, separators=(",", ":"), sort_keys=True)
        f.write("\n")


if __name__ == "__main__":
    sample = fetch_with_trends(["CVE-2021-44228", "CVE-2014-0160"])
    print(json.dumps(sample, indent=1))
