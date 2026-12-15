"""Core types and output-safety helpers.

Everything that came off the wire (URIs, headers, bodies, user agents) is attacker-controlled. It is only ever
stored through clip(), and rendered for humans through defang().
"""
from __future__ import annotations

import copy
import re
import secrets
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

SEVERITIES = ("info", "low", "medium", "high", "critical")
CATEGORIES = ("exploit-success", "canary", "vuln-confirmed", "ioc-match", "deception", "aof-campaign", "auth-abuse",
              "sensor-health", "attack-attempt", "recon", "auth-context",
              "tool-fingerprint", "cloud-recon", "cloud-change", "cloud-credential", "test")


def sev_rank(s: str) -> int:
    return SEVERITIES.index(s) if s in SEVERITIES else 0


def max_sev(a: str, b: str) -> str:
    return a if sev_rank(a) >= sev_rank(b) else b


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_ts(s: str) -> datetime:
    """Suricata eve timestamp, e.g. 2026-12-07T06:16:19.349519+0000 -> aware UTC datetime."""
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z").astimezone(timezone.utc)
    except (TypeError, ValueError):
        return utcnow()


def new_alert_id(now: datetime) -> str:
    return "adf-" + now.strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)


# control chars, C1, zero-width and bidi overrides (Trojan-Source style display tricks)
_UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩﻿]")


def clip(value, n: int = 200) -> str:
    """Attacker-controlled value -> bounded single-line string without control/bidi characters."""
    s = _UNSAFE.sub("?", "" if value is None else str(value))
    return s if len(s) <= n else s[: n - 1] + "…"


def defang(s: str) -> str:
    """For human-facing channels: stop chat/email clients turning attacker strings into live links or mentions."""
    s = re.sub(r"(?i)\bhttp(s?)://", r"hxxp\1[://]", s)
    s = re.sub(r"(?i)\b(ftp|file|javascript|data):", r"\1[:]", s)
    return s.replace("@", "[@]")


@dataclass
class Finding:
    key: str                  # dedupe key
    category: str             # one of CATEGORIES
    severity: str             # one of SEVERITIES
    title: str
    basis: str                # "measured" (signature hit / counted) or "inferred" (heuristic)
    asset: dict
    source: dict
    first_utc: str
    last_utc: str
    count: int = 1
    detections: list = field(default_factory=list)   # [{"rule", "msg", "count"}]
    evidence: list = field(default_factory=list)     # clipped request/response facts, newest last
    recommended: list = field(default_factory=list)
    features: dict = field(default_factory=dict)     # detector numbers (campaign tempo etc.)

    def merge(self, other: "Finding", max_evidence: int = 5) -> None:
        self.severity = max_sev(self.severity, other.severity)
        self.last_utc = max(self.last_utc, other.last_utc)
        self.count += other.count
        for d in other.detections:
            mine = next((x for x in self.detections if x["rule"] == d["rule"]), None)
            if mine:
                mine["count"] += d.get("count", 1)
            elif len(self.detections) < 20:
                self.detections.append(dict(d))
        self.evidence = (self.evidence + other.evidence)[-max_evidence:]
        if other.features:
            self.features = dict(other.features)
        if other.title and other.severity == self.severity:
            self.title = other.title

    def snapshot(self) -> dict:
        return copy.deepcopy(asdict(self))
