"""Sensor -> detectors -> policy -> notification, plus the optional LLM advisor (proposals only)."""
from __future__ import annotations

import json
import logging
import queue
import re
import threading
import time
import urllib.error
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

from . import __version__
from .detect import RECOMMENDED, Detector
from .model import Finding, clip, iso, sev_rank, utcnow
from .policy import Decision, Policy

log = logging.getLogger("adf")


class Jsonl:
    def __init__(self, path):
        self.path = Path(path)
        self.lock = threading.Lock()

    def write(self, rec: dict) -> None:
        line = json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self.lock, open(self.path, "a", encoding="utf-8") as f:
            f.write(line)


def describe_error(e: Exception) -> str:
    """Exception -> short text without URLs (webhook URLs are secrets)."""
    if isinstance(e, urllib.error.HTTPError):
        return f"HTTPError {e.code}"
    return type(e).__name__ + ": " + clip(re.sub(r"\w+://\S+", "<url>", str(e)), 160)


def build_alert(f: dict, d: Decision, now, advisory=None, alert_type=None) -> dict:
    return {"schema": "adf.alert/v1", "id": d.alert_id, "type": alert_type or d.alert_type, "created_utc": iso(now),
            "severity": f["severity"], "category": f["category"], "title": f["title"], "basis": f["basis"],
            "asset": f["asset"], "source": f["source"], "first_utc": f["first_utc"], "last_utc": f["last_utc"],
            "count": f["count"], "detections": f["detections"], "evidence": f["evidence"], "features": f["features"],
            "recommended": f["recommended"],
            "policy": {"phase": 1, "decision": d.action, "reason": d.reason, "outbound": d.outbound},
            "llm_advisory": advisory, "suppressed_before": d.suppressed_before}


class Engine:
    def __init__(self, cfg: dict, channels: list, advisor=None, clock=utcnow, sync: bool = False):
        self.cfg, self.clock, self.sync = cfg, clock, sync
        self.state = Path(cfg["engine"]["state_dir"])
        self.state.mkdir(parents=True, exist_ok=True)
        self.detector = Detector(cfg)
        self.policy = Policy(cfg, clock)
        self.channels = channels
        self.audit = Jsonl(self.state / "decisions.jsonl")
        self.gt = Jsonl(self.state / "groundtruth.jsonl")
        self.pool = None if sync else ThreadPoolExecutor(max_workers=4, thread_name_prefix="notify")
        self.findings: dict = {}
        self.advisor = advisor
        llm = cfg["llm"]
        self.llm_min = llm.get("min_severity", "high")
        self.llm_updates = bool(llm.get("send_advisory_updates", False))   # off: one message per finding
        self.llm_q: queue.Queue = queue.Queue(maxsize=int(llm.get("queue_max", 20)))
        self.stats: Counter = Counter()
        self.followers: dict = {}            # name -> follower (positions are checkpointed)
        self.heartbeat_s = float(cfg["engine"].get("heartbeat_s", 0) or 0)
        self.sensor_last = time.monotonic()  # last record from the Suricata sensor (stats events count)
        self.sensor_silent = False
        self.started = time.monotonic()
        if advisor and not sync:
            threading.Thread(target=self._llm_worker, daemon=True, name="llm-advisor").start()

    # ---- decisions -------------------------------------------------------------------------------------------
    def consider(self, f: Finding):
        now = self.clock()
        agg = self.findings.get(f.key)
        if agg and (now - agg[1]).total_seconds() <= self.policy.dedupe_s:
            agg[0].merge(f)
            agg[1] = now
            cur = agg[0]
        else:
            self.findings[f.key] = [f, now]
            cur = f
        d = self.policy.decide(cur)
        self.stats[d.action] += 1
        self.audit.write({"utc": iso(now), "event": "decision", "key": cur.key, "category": cur.category,
                          "severity": cur.severity, "basis": cur.basis, "decision": d.action, "type": d.alert_type,
                          "reason": d.reason, "alert_id": d.alert_id, "source": cur.source.get("ip"),
                          "asset": cur.asset.get("name"), "first_utc": cur.first_utc})
        if d.action != "notify":
            return None
        snap = cur.snapshot()
        alert = build_alert(snap, d, now)
        self.dispatch(alert, d.outbound)
        if self.advisor and d.alert_type == "new" and sev_rank(snap["severity"]) >= sev_rank(self.llm_min):
            if self.sync:
                self._advise(snap, d)
            else:
                try:
                    self.llm_q.put_nowait((snap, d))
                except queue.Full:
                    self.audit.write({"utc": iso(now), "event": "llm-skipped", "alert_id": d.alert_id, "reason": "queue full"})
        return alert

    def dispatch(self, alert: dict, outbound: bool = True) -> None:
        for ch in self.channels:
            if not ch.accepts(alert) or (not outbound and not ch.local):
                continue
            if not ch.include_evidence and alert.get("evidence"):
                alert = {**alert, "evidence": [], "evidence_withheld": len(alert["evidence"])}
            if self.sync:
                self._deliver(ch, alert)
            else:
                self.pool.submit(self._deliver, ch, alert)

    def _deliver(self, ch, alert) -> bool:
        err = ""
        for attempt in range(ch.retries + 1):
            try:
                ch.send(alert)
                self.audit.write({"utc": iso(self.clock()), "event": "delivered", "channel": ch.name,
                                  "alert_id": alert["id"], "type": alert["type"], "severity": alert["severity"],
                                  "attempt": attempt + 1})
                self.stats["delivered"] += 1
                return True
            except Exception as e:  # noqa: BLE001 - one broken channel must never stop the engine
                err = describe_error(e)
                if attempt < ch.retries and not self.sync:
                    time.sleep(min(2 ** attempt, 8))
        self.stats["delivery_failed"] += 1
        self.audit.write({"utc": iso(self.clock()), "event": "delivery-failed", "channel": ch.name,
                          "alert_id": alert["id"], "error": err})
        return False

    # ---- LLM advisor (proposes; policy decides) ----------------------------------------------------------------
    def _llm_worker(self):
        while True:
            snap, d = self.llm_q.get()
            self._advise(snap, d)

    def _advise(self, snap: dict, d: Decision) -> None:
        t0 = time.monotonic()
        try:
            proposal = self.advisor.propose(snap)
        except Exception as e:  # noqa: BLE001
            self.audit.write({"utc": iso(self.clock()), "event": "llm-error", "alert_id": d.alert_id, "error": describe_error(e)})
            return
        acc, rej = self.policy.validate_proposal(Finding(**snap), proposal)
        ms = int((time.monotonic() - t0) * 1000)
        self.stats["llm_proposals"] += 1
        self.stats["llm_rejections"] += len(rej)
        self.audit.write({"utc": iso(self.clock()), "event": "llm-proposal", "alert_id": d.alert_id,
                          "model": getattr(self.advisor, "model", "?"), "ms": ms, "accepted": sorted(acc), "rejected": rej})
        if not acc or not self.llm_updates:
            return
        snap = dict(snap)
        if "severity" in acc:
            snap["severity"] = acc["severity"]
        if "recommended" in acc:
            snap["recommended"] = snap["recommended"] + ["(LLM) " + r for r in acc["recommended"]]
        adv = {"model": getattr(self.advisor, "model", "?"), "summary": acc.get("summary"), "untrusted": True,
               "severity_change": acc.get("severity"), "rejected": rej, "ms": ms}
        self.dispatch(build_alert(snap, d, self.clock(), advisory=adv, alert_type="update"), not self.policy.killed())

    # ---- loop ----------------------------------------------------------------------------------------------------
    def process(self, ev: dict) -> list:
        kind = self.detector.classify(ev)
        if kind not in ("honeypot", "cloud") and not str(ev.get("in_iface", "")).startswith("accesslog:"):
            self._sensor_alive()
        if kind == "stats":
            return []
        if kind == "cloud":
            return [a for a in (self.consider(f) for f in self.detector.feed_cloud(ev)) if a]
        if kind == "groundtruth":
            self.gt.write(self.detector.groundtruth_record(ev))
            return []
        if kind == "honeypot":
            return [a for a in (self.consider(f) for f in self.detector.feed_honeypot(ev)) if a]
        if kind != "asset":
            return []
        alerts = [self.consider(f) for f in self.detector.feed(ev)]
        for s in self.detector.new_sources:
            self.audit.write({"event": "source-first-seen", **s})
        self.detector.new_sources.clear()
        return [a for a in alerts if a]

    # ---- sensor heartbeat ------------------------------------------------------------------------------------
    def _health(self, key, sev, title, feats) -> Finding:
        now = iso(self.clock())
        return Finding(key=key, category="sensor-health", severity=sev, title=title, basis="measured",
                       asset={"name": "sensor", "ip": "-", "ports": []}, source={"ip": "-", "label": "adf"},
                       first_utc=now, last_utc=now, detections=[{"rule": "adf:heartbeat", "msg": title, "count": 1}],
                       recommended=list(RECOMMENDED["sensor-health"]),
                       features=feats)

    def _sensor_alive(self) -> None:
        now = time.monotonic()
        if self.sensor_silent:
            self.sensor_silent = False
            self.consider(self._health("sensor:recovered", "low", f"Sensor events resumed after {int(now - self.sensor_last)} s of silence",
                                       {"silent_s": int(now - self.sensor_last)}))
        self.sensor_last = now

    def check_heartbeat(self) -> None:
        """A dead or blind sensor looks exactly like a quiet network. Suricata's periodic stats records (enabled in
        the shipped adf-suricata.yaml) keep the heartbeat alive even when there is no traffic."""
        if self.heartbeat_s <= 0 or not self.cfg["engine"].get("eve_path"):
            return
        now = time.monotonic()
        silent = now - self.sensor_last
        if silent >= self.heartbeat_s and now - self.started >= self.heartbeat_s:
            self.sensor_silent = True
            self.consider(self._health("sensor:silent", "high", f"No sensor events for {int(silent)} s: Suricata may be down or blind",
                                       {"silent_s": int(silent), "threshold_s": self.heartbeat_s}))

    # ---- checkpoint ---------------------------------------------------------------------------------------------
    def checkpoint(self) -> dict:
        return {"version": 1, "utc": iso(self.clock()), "adf": __version__,
                "positions": {n: f.pos for n, f in self.followers.items() if getattr(f, "pos", None)},
                "detector": self.detector.export_state(), "policy": self.policy.export_state(),
                "findings": {k: {"finding": fd.snapshot(), "seen": iso(seen)} for k, (fd, seen) in list(self.findings.items())[-20000:]}}

    def save_checkpoint(self) -> None:
        tmp = self.state / "checkpoint.json.tmp"
        tmp.write_text(json.dumps(self.checkpoint(), separators=(",", ":")), encoding="utf-8")
        tmp.replace(self.state / "checkpoint.json")

    def load_checkpoint(self) -> dict | None:
        p = self.state / "checkpoint.json"
        try:
            cp = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if cp.get("version") != 1:
            return None
        self.detector.import_state(cp.get("detector") or {})
        self.policy.import_state(cp.get("policy") or {})
        for k, v in (cp.get("findings") or {}).items():
            self.findings[k] = [Finding(**v["finding"]), datetime.fromisoformat(v["seen"].replace("Z", "+00:00"))]
        self.audit.write({"utc": iso(self.clock()), "event": "resumed", "checkpoint_utc": cp.get("utc"),
                          "tracks": len(self.detector.tracks), "open_findings": len(self.findings)})
        return cp

    def status(self, report=None) -> dict:
        return {"utc": iso(self.clock()), "version": __version__, "stats": dict(self.stats),
                "kill_switch": self.policy.killed(), "channels": report or [ch.name for ch in self.channels],
                "llm": getattr(self.advisor, "model", None), "llm_queue": self.llm_q.qsize(),
                "sensor_silent": self.sensor_silent, "honeypot_events_rejected": self.detector.hp_rejected,
                "inputs": {n: {"bad_lines": getattr(f, "bad_lines", 0), **dict(getattr(f, "stats", {}))}
                           for n, f in self.followers.items()}}

    def _housekeeping(self, report):
        now = self.clock()
        self.detector.prune(now.timestamp())
        stale = [k for k, (_, seen) in self.findings.items() if (now - seen).total_seconds() > 4 * self.policy.dedupe_s]
        for k in stale:
            del self.findings[k]
        tmp = self.state / "status.json.tmp"
        tmp.write_text(json.dumps(self.status(report), indent=1), encoding="utf-8")
        tmp.replace(self.state / "status.json")
        if self.followers:
            self.check_heartbeat()
            self.save_checkpoint()

    def run(self, events, report=None) -> None:
        self.audit.write({"utc": iso(self.clock()), "event": "start", "version": __version__, "channels": report,
                          "llm": getattr(self.advisor, "model", None)})
        last = 0.0
        for ev in events:
            if ev is not None:
                self.stats["events"] += 1
                try:
                    self.process(ev)
                except Exception:  # noqa: BLE001
                    self.stats["errors"] += 1
                    log.exception("event processing failed")
            if time.monotonic() - last >= float(self.cfg["engine"].get("status_every_s", 15)):
                last = time.monotonic()
                self._housekeeping(report)
        self.close(report)

    def close(self, report=None) -> None:
        if self.pool:
            self.pool.shutdown(wait=True)
        self._housekeeping(report)
        self.audit.write({"utc": iso(self.clock()), "event": "stop", "stats": dict(self.stats)})
