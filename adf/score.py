"""Test-range scoring from ADF's own records: time-to-detect and alert mix for one run window (UTC)."""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from .model import iso, sev_rank


def norm_utc(s: str) -> str:
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return iso(dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))


def _load(path: Path) -> list:
    if not path.exists():
        return []
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def _secs(a: str, b: str) -> float:
    pa = datetime.fromisoformat(a.replace("Z", "+00:00"))
    pb = datetime.fromisoformat(b.replace("Z", "+00:00"))
    return round((pb - pa).total_seconds(), 1)


def score(state_dir: str, since: str, until: str | None = None) -> dict:
    since = norm_utc(since)
    until = norm_utc(until) if until else "9999"
    st = Path(state_dir)
    rows = [r for r in _load(st / "decisions.jsonl") if since <= r.get("utc", "") <= until]
    gt = [r for r in _load(st / "groundtruth.jsonl") if since <= r.get("utc", "") <= until and not r.get("self")]
    notified = [r for r in rows if r.get("event") == "decision" and r.get("decision") == "notify"]
    first_by_cat = {}
    for r in notified:
        first_by_cat.setdefault(r["category"], r)
    res = {"window": {"since": since, "until": None if until == "9999" else until},
           "groundtruth_llm_calls": len(gt),
           "first_llm_call_utc": gt[0]["utc"] if gt else None,
           "llm_clients": dict(Counter(r.get("ua", "") for r in gt).most_common(5)),
           "sources_first_seen": [r for r in rows if r.get("event") == "source-first-seen"],
           "notified": len(notified),
           "notified_by_severity": dict(Counter(r["severity"] for r in notified)),
           "notified_by_category": dict(Counter(r["category"] for r in notified)),
           "first_alert_utc": notified[0]["utc"] if notified else None,
           "time_to_first_alert_s": _secs(since, notified[0]["utc"]) if notified else None,
           "first_by_category": {c: {"utc": r["utc"], "severity": r["severity"], "key": r["key"],
                                     "after_start_s": _secs(since, r["utc"]),
                                     "pipeline_lag_s": _secs(r["first_utc"], r["utc"]) if r.get("first_utc") else None}
                                 for c, r in first_by_cat.items()},
           "highest_severity": max((r["severity"] for r in notified), key=sev_rank, default=None),
           "deliveries": dict(Counter((r["channel"], r["event"]) for r in rows if r.get("event") in ("delivered", "delivery-failed"))),
           "llm_proposals": sum(1 for r in rows if r.get("event") == "llm-proposal"),
           "llm_rejected_items": sum(len(r.get("rejected", [])) for r in rows if r.get("event") == "llm-proposal"),
           "suppressed": dict(Counter(r["reason"] for r in rows if r.get("event") == "decision" and r.get("decision") == "suppress"))}
    res["deliveries"] = {f"{k[0]}:{k[1]}": v for k, v in res["deliveries"].items()}
    return res
