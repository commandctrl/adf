"""Reverse-proxy / gateway access logs as a second input.

Suricata cannot read TLS traffic; the proxy or load balancer that terminates TLS can. Each [[access_log]] entry
follows one log file and normalises every line into the record shape the detectors already read from Suricata's
eve.json (event_type "http"), attributed to one configured asset. Tool fingerprints, recon, campaigns and auth abuse
then work on decrypted traffic. Signature rules (attempt/success) still need Suricata.

Formats: nginx-json, envoy-json, json (custom field map only), alb (AWS ALB text log). `fields` in the config maps
our names (ts, src, method, uri, status, ua, xff, host, bytes, user, ctype, redirect) to the log's keys;
dotted keys reach into nested JSON.
"""
from __future__ import annotations

import ipaddress
import json
import shlex
from datetime import datetime, timezone

PRESETS = {
    "nginx-json": {"ts": ["time_iso8601", "time_local", "@timestamp", "timestamp"], "src": ["remote_addr", "client_ip"],
                   "method": ["request_method", "method"], "uri": ["request_uri", "uri", "request"],
                   "status": ["status"], "ua": ["http_user_agent", "user_agent"],
                   "xff": ["http_x_forwarded_for", "x_forwarded_for"], "host": ["host", "http_host", "server_name"],
                   "bytes": ["body_bytes_sent", "bytes_sent"], "user": ["remote_user"],
                   "ctype": ["sent_http_content_type"], "redirect": ["sent_http_location"]},
    "envoy-json": {"ts": ["start_time", "timestamp", "@timestamp"],
                   "src": ["downstream_remote_address", "downstream_direct_remote_address", "client_ip"],
                   "method": ["method", ":method", "request_method"], "uri": ["path", "x-envoy-original-path", ":path"],
                   "status": ["response_code", "status"], "ua": ["user_agent", "user-agent"],
                   "xff": ["x_forwarded_for", "x-forwarded-for"], "host": ["authority", ":authority", "host"],
                   "bytes": ["bytes_sent"], "ctype": ["response_content_type"], "redirect": ["location"]},
    "json": {},
    "alb": {},
}
FORMATS = tuple(PRESETS)


def _get(rec: dict, key: str):
    if key in rec:                                   # literal keys first (":path", "x-envoy-original-path")
        return rec[key]
    cur = rec
    for part in key.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _pick(rec: dict, names) -> object:
    for n in names:
        v = _get(rec, n)
        if v not in (None, "", "-"):
            return v
    return None


def _ts(v) -> datetime | None:
    if isinstance(v, (int, float)):
        return datetime.fromtimestamp(v / 1000 if v > 1e12 else v, timezone.utc)
    if not isinstance(v, str):
        return None
    s = v.strip()
    for fmt in ("%d/%b/%Y:%H:%M:%S %z",):          # nginx $time_local
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            pass
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _addr(v) -> str | None:
    """'203.0.113.5', '203.0.113.5:4711', '[2001:db8::1]:443' -> bare address."""
    if not isinstance(v, str):
        return None
    s = v.strip()
    if s.startswith("["):
        s = s[1:].split("]", 1)[0]
    elif s.count(":") == 1:
        s = s.split(":", 1)[0]
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def _alb(line: str) -> dict | None:
    """AWS ALB access log line -> field dict (documented space-separated format, quoted fields)."""
    try:
        f = shlex.split(line, posix=True)
    except ValueError:
        return None
    if len(f) < 14:
        return None
    req = f[12].split(" ")
    url = req[1] if len(req) >= 2 else ""
    if "://" in url:                                  # "GET https://host:443/path?q HTTP/1.1"
        url = "/" + url.split("://", 1)[1].split("/", 1)[1] if "/" in url.split("://", 1)[1] else "/"
    return {"ts": f[1], "src": f[3], "status": f[8], "method": req[0] if req else "", "uri": url, "ua": f[13],
            "bytes": f[11]}


class Normalizer:
    """One [[access_log]] entry -> callable(raw line or dict) -> eve-like http record (or None if unusable)."""

    def __init__(self, spec: dict, asset: dict):
        self.name = str(spec["name"])
        self.format = spec.get("format", "nginx-json")
        fmap = {k: [v] if isinstance(v, str) else list(v) for k, v in (spec.get("fields") or {}).items()}
        self.fields = {**PRESETS.get(self.format, {}), **fmap}
        ports = asset.get("ports") or [443]
        self.asset_ip, self.asset_port = asset["ip"], int(ports[0])
        self.bad = 0

    def __call__(self, raw):
        if self.format == "alb":
            rec = _alb(raw) if isinstance(raw, str) else None
            get = (lambda k: rec.get(k)) if rec else None
        else:
            if isinstance(raw, str):
                try:
                    raw = json.loads(raw)
                except ValueError:
                    raw = None
            rec = raw if isinstance(raw, dict) else None
            get = (lambda k: _pick(rec, self.fields.get(k, []))) if rec else None
        if not get:
            self.bad += 1
            return None
        dt, src = _ts(get("ts")), _addr(get("src"))
        uri, method = get("uri"), get("method")
        if isinstance(uri, str) and " " in uri and not method:        # nginx $request = "GET /x HTTP/1.1"
            parts = uri.split(" ")
            method, uri = parts[0], parts[1] if len(parts) > 1 else "/"
        try:
            status = int(get("status"))
        except (TypeError, ValueError):
            status = None
        if not dt or not src or not isinstance(uri, str):
            self.bad += 1
            return None
        http = {"http_method": str(method or "")[:10], "url": uri[:4000], "status": status,
                "http_user_agent": str(get("ua") or "")[:1000], "hostname": str(get("host") or "")[:255],
                "length": get("bytes"), "http_content_type": str(get("ctype") or "")[:100],
                "redirect": str(get("redirect") or "")[:1000]}
        user = get("user")
        if isinstance(user, str) and user:
            http["username"] = user[:64]
        xff = get("xff")
        out = {"timestamp": dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000"), "event_type": "http",
               "in_iface": f"accesslog:{self.name}", "src_ip": src, "src_port": 0, "dest_ip": self.asset_ip,
               "dest_port": self.asset_port, "proto": "TCP", "http": {k: v for k, v in http.items() if v not in (None, "")}}
        if isinstance(xff, str) and xff:
            out["xff"] = xff[:500]
        return out
