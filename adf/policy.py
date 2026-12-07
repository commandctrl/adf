"""Deterministic policy engine: the only component that decides. The LLM may only propose.

Phase 1 hard limits (config cannot widen them):
  - the only action is "notify"; anything else an LLM proposes is rejected and audited
  - an LLM may never lower a deterministic severity (prompt-injected "this is benign" cannot suppress an alert)
  - an LLM may raise severity by at most llm_max_severity_raise levels
Plus: dedupe window with update/reminder semantics, hourly rate caps, and a kill switch file that limits
delivery to local channels (file/stdout) while it exists.
"""
from __future__ import annotations

import os
from collections import deque
from dataclasses import dataclass
from datetime import datetime

from .model import SEVERITIES, Finding, clip, iso, new_alert_id, sev_rank, utcnow

PHASE1_ACTIONS = frozenset({"notify"})


@dataclass
class Decision:
    action: str               # "notify" | "suppress"
    reason: str
    alert_type: str = "new"   # new | update | reminder
    alert_id: str = ""
    outbound: bool = True     # False while the kill switch is active
    suppressed_before: int = 0


class Policy:
    def __init__(self, cfg: dict, clock=utcnow):
        p = cfg.get("policy", {})
        self.clock = clock
        self.allowed_actions = frozenset(p.get("allowed_actions", ["notify"])) & PHASE1_ACTIONS
        self.min_severity = p.get("min_severity", "low")
        self.dedupe_s = float(p.get("dedupe_window_s", 300))
        self.reminder_s = float(p.get("reminder_s", 900))
        self.max_per_hour = int(p.get("max_alerts_per_hour", 60))
        self.max_critical_per_hour = int(p.get("max_critical_per_hour", 30))
        self.kill_file = p.get("kill_switch_file", "/etc/adf/KILL")
        self.llm_max_raise = max(0, int(p.get("llm_max_severity_raise", 1)))
        self._open: dict = {}
        self._sent: deque = deque()
        self._suppressed = 0

    def killed(self) -> bool:
        return bool(self.kill_file) and os.path.exists(self.kill_file)

    def _rate_ok(self, now, severity) -> bool:
        while self._sent and (now - self._sent[0][0]).total_seconds() > 3600:
            self._sent.popleft()
        if severity == "critical":
            return sum(1 for _, s in self._sent if s == "critical") < self.max_critical_per_hour
        return sum(1 for _, s in self._sent if s != "critical") < self.max_per_hour

    def decide(self, f: Finding) -> Decision:
        now = self.clock()
        if sev_rank(f.severity) < sev_rank(self.min_severity):
            return Decision("suppress", f"below min_severity {self.min_severity}")
        st = self._open.get(f.key)
        if st and (now - st["last_seen"]).total_seconds() <= self.dedupe_s:
            st["last_seen"] = now
            if st["last_sent"] is None:
                alert_type, reason = "new", "new finding (earlier send was rate-capped)"
            elif sev_rank(f.severity) > sev_rank(st["severity"]):
                alert_type, reason = "update", f"severity raised {st['severity']} -> {f.severity}"
            elif (now - st["last_sent"]).total_seconds() >= self.reminder_s:
                alert_type, reason = "reminder", "activity continues"
            else:
                return Decision("suppress", "duplicate within dedupe window", "update", st["id"])
        else:
            st = {"id": new_alert_id(now), "severity": f.severity, "last_seen": now, "last_sent": None}
            self._open[f.key] = st
            alert_type, reason = "new", "new finding"
        if not self._rate_ok(now, f.severity):
            self._suppressed += 1
            return Decision("suppress", "hourly rate cap", alert_type, st["id"])
        if sev_rank(f.severity) > sev_rank(st["severity"]):
            st["severity"] = f.severity
        st["last_sent"] = now
        self._sent.append((now, f.severity))
        sup, self._suppressed = self._suppressed, 0
        outbound = not self.killed()
        if not outbound:
            reason += "; kill switch active - local channels only"
        return Decision("notify", reason, alert_type, st["id"], outbound, sup)

    # ---- checkpoint / restore --------------------------------------------------------------------------------
    def export_state(self) -> dict:
        return {"open": {k: {"id": v["id"], "severity": v["severity"], "last_seen": iso(v["last_seen"]),
                             "last_sent": iso(v["last_sent"]) if v["last_sent"] else None}
                         for k, v in list(self._open.items())[-20000:]},
                "sent": [[iso(t), s] for t, s in self._sent], "suppressed": self._suppressed}

    def import_state(self, st: dict) -> None:
        def dt(v):
            return datetime.fromisoformat(v.replace("Z", "+00:00")) if v else None
        for k, v in (st.get("open") or {}).items():
            self._open[k] = {"id": v["id"], "severity": v["severity"], "last_seen": dt(v["last_seen"]),
                             "last_sent": dt(v.get("last_sent"))}
        self._sent = deque((dt(t), s) for t, s in st.get("sent", []))
        self._suppressed = int(st.get("suppressed", 0))

    def validate_proposal(self, f: Finding, proposal) -> tuple:
        """LLM output -> (accepted fields, rejected reasons). Never raises on malformed input."""
        acc, rej = {}, []
        if not isinstance(proposal, dict):
            return acc, ["proposal is not a JSON object"]
        summary = proposal.get("summary")
        if isinstance(summary, str) and summary.strip():
            acc["summary"] = clip(summary.strip(), 600)
        sev = proposal.get("severity")
        if sev is not None:
            if sev not in SEVERITIES:
                rej.append(f"unknown severity {clip(sev, 20)!r}")
            elif sev_rank(sev) < sev_rank(f.severity):
                rej.append(f"LLM may not lower severity ({f.severity} -> {sev})")
            elif sev_rank(sev) - sev_rank(f.severity) > self.llm_max_raise:
                rej.append(f"raise {f.severity} -> {sev} exceeds {self.llm_max_raise} level(s)")
            elif sev != f.severity:
                acc["severity"] = sev
        actions = proposal.get("actions", [])
        if not isinstance(actions, list):
            rej.append("actions is not a list")
        else:
            for a in actions[:10]:
                if isinstance(a, str) and a in self.allowed_actions:
                    acc.setdefault("actions", []).append(a)
                else:
                    rej.append(f"action not allowed in phase 1: {clip(a, 60)!r}")
        recs = proposal.get("recommended", [])
        if isinstance(recs, list):
            recs = [clip(r, 160) for r in recs[:3] if isinstance(r, str) and r.strip()]
            if recs:
                acc["recommended"] = recs
        return acc, rej
