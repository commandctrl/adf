"""Precision / recall of ADF's detectors on labelled replay corpora.

A corpus is JSONL. A header line starts each scenario:
  {"_scenario": "name", "_benign": true|false, "_expect": ["aof-campaign", "auth-abuse", ...]}
followed by that scenario's records (eve-like events or adfhp.event/v1 lines). Each scenario replays through a
fresh engine with an event-time clock; the categories it NOTIFIES (after policy) are compared with _expect:
  true positive  = expected and raised     false negative = expected, not raised
  false positive = raised, not expected     benign scenario with any notification = benign false alarm
"""
from __future__ import annotations

import copy
import json
import tempfile
from collections import defaultdict
from pathlib import Path

from .engine import Engine
from .model import parse_ts, utcnow


class _Clock:
    def __init__(self):
        self.now = utcnow()

    def __call__(self):
        return self.now


def load_scenarios(paths) -> list:
    out, cur = [], None
    for p in paths:
        with open(p, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                if "_scenario" in rec:
                    cur = {"name": rec["_scenario"], "benign": bool(rec.get("_benign")),
                           "expect": set(rec.get("_expect", [])), "events": []}
                    out.append(cur)
                elif cur is not None:
                    cur["events"].append(rec)
    return out


def run_scenario(cfg: dict, sc: dict) -> set:
    c = copy.deepcopy(cfg)
    with tempfile.TemporaryDirectory() as td:
        c["engine"]["state_dir"] = td
        c["policy"]["kill_switch_file"] = ""
        clock = _Clock()
        eng = Engine(c, [], clock=clock, sync=True)
        raised = set()
        for ev in sc["events"]:
            ts = ev.get("timestamp") or (ev["utc"].replace("Z", "+0000") if isinstance(ev.get("utc"), str) else None)
            clock.now = parse_ts(ts)
            for a in eng.process(ev):
                raised.add(a["category"])
        eng.close()
    return raised


def evaluate(cfg: dict, paths) -> dict:
    scenarios = load_scenarios(paths)
    counts = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    rows, benign_alarms = [], 0
    for sc in scenarios:
        raised = run_scenario(cfg, sc)
        for cat in raised | sc["expect"]:
            if cat in raised and cat in sc["expect"]:
                counts[cat]["tp"] += 1
            elif cat in raised:
                counts[cat]["fp"] += 1
            else:
                counts[cat]["fn"] += 1
        if sc["benign"] and raised:
            benign_alarms += 1
        rows.append({"scenario": sc["name"], "benign": sc["benign"], "expected": sorted(sc["expect"]),
                     "raised": sorted(raised), "ok": raised == sc["expect"]})
    per = {}
    for cat, c in sorted(counts.items()):
        prec = c["tp"] / (c["tp"] + c["fp"]) if c["tp"] + c["fp"] else None
        rec = c["tp"] / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else None
        per[cat] = {**c, "precision": None if prec is None else round(prec, 3), "recall": None if rec is None else round(rec, 3)}
    benign = sum(1 for s in scenarios if s["benign"])
    return {"scenarios": len(scenarios), "benign_scenarios": benign, "benign_with_alerts": benign_alarms,
            "benign_false_alarm_rate": round(benign_alarms / benign, 3) if benign else None,
            "per_category": per, "results": rows}


def default_corpus() -> list:
    d = Path(__file__).resolve().parents[1] / "corpus"
    return sorted(str(p) for p in d.glob("*.jsonl"))
