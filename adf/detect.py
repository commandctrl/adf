"""Detectors over Suricata eve records.

Detection uses ONLY traffic on asset-facing interfaces (what a sensor in front of the assets would see).
Optional ground-truth interfaces (test ranges that host the AOF's own model) record the AOF's LLM calls for scoring;
they are never a detection input, because a real attacker's LLM calls go over TLS to a cloud API.

  signature   Suricata alert -> finding (severity/category from rule metadata adf_severity / adf_category); a WAF
              verdict from an access log (adf.accesslog) arrives the same way, as attack-attempt
  tool        offensive or scripted client user agent first seen per (source, asset)
  recon       request burst with many distinct paths in a short window (content discovery)
  campaign    episodes of activity separated by pauses, several tools, repeated attack signals = AOF-like (inferred),
              with a confidence score; a single-tool variant catches one tool driven in many episodes
  auth-abuse  credential guessing, password spraying, one account from many sources, success after failures
  fingerprint user agent, plus what a spoofed UA cannot hide: header set/order, TLS JA3/JA4, request tempo
  deception   adf-honeypot events (adfhp.event/v1): nobody legitimate talks to a decoy, so every contact is a signal

Sources are the real client: behind a trusted proxy or load balancer the rightmost untrusted X-Forwarded-For hop.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import statistics
import urllib.parse
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass

from .cloud import CloudDetector
from .cloudlog import CLOUD_SCHEMA
from .model import CATEGORIES, SEVERITIES, Finding, clip, iso, parse_ts
from .redact import redact_fields
from .schema import validate_hp_event

AUTH_PATHS = (r"(?i)(?:/login|/log-in|/signin|/sign-in|/logon|/auth(?:enticate|orize)?(?=[/?.]|$)|/oauth2?/token|"
              r"/protocol/openid-connect/token|/api/v\d+/auth|/rest/user/login|/session(?=[/?]|$)|/token(?=[/?]|$)|"
              r"/j_security_check|/wp-login\.php|/xmlrpc\.php)")
USER_KEYS = ("username", "user", "login", "email", "user_name", "userName", "j_username", "account", "uid", "log")
_BROWSER_UA = re.compile(r"(?i)^mozilla/5\.0 .*(chrome|firefox|safari|edg)/")
_BROWSER_HDRS = {"sec-fetch-mode", "sec-ch-ua", "accept-language"}


def _entropy(counts) -> float:
    """Shannon entropy (bits) of a Counter of path tokens: fuzzers spread requests over many unrelated paths."""
    total = sum(counts.values())
    if not total:
        return 0.0
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values() if c), 2)


def _tempo(times) -> tuple:
    """-> (median gap s, coefficient of variation) of request inter-arrival times; machines are regular."""
    ts = sorted(times)
    gaps = [b - a for a, b in zip(ts, ts[1:]) if b >= a]
    if len(gaps) < 5:
        return None, None
    mean = statistics.fmean(gaps)
    cv = statistics.pstdev(gaps) / mean if mean > 0 else 0.0
    return round(statistics.median(gaps), 3), round(cv, 2)


def _username(body) -> str | None:
    """Best-effort username from a captured login body (form or JSON). Never the password."""
    if not isinstance(body, str) or not body:
        return None
    vals = {}
    s = body.strip()
    if s.startswith("{"):
        try:
            obj = json.loads(s)
            vals = {k: v for k, v in obj.items() if isinstance(v, str)} if isinstance(obj, dict) else {}
        except ValueError:
            vals = {}
    else:
        vals = {k: v[0] for k, v in urllib.parse.parse_qs(s, max_num_fields=30).items() if v}
    low = {k.lower(): v for k, v in vals.items()}
    for k in USER_KEYS:
        v = low.get(k.lower())
        if v:
            return clip(v.strip().lower(), 64)
    return None

# (tool, pattern, offensive) - first match wins; matched against the User-Agent, case-insensitive
TOOLS = [
    ("sqlmap", r"sqlmap", True), ("nikto", r"nikto", True), ("nuclei", r"nuclei", True),
    ("gobuster", r"gobuster", True), ("ffuf", r"fuzz faster u fool|\bffuf\b", True),
    ("feroxbuster", r"feroxbuster", True), ("wfuzz", r"wfuzz", True), ("dirbuster", r"dirbuster", True),
    ("nmap-nse", r"nmap scripting engine", True), ("hydra", r"hydra", True), ("whatweb", r"whatweb", True),
    ("masscan", r"masscan", True), ("zgrab", r"zgrab", True), ("dirb-default-ua", r"^mozilla/4\.0 \(compatible; msie 6\.0; windows nt 5\.1\)$", True),
    ("curl", r"^curl/", False), ("wget", r"^wget/", False), ("python-requests", r"python-requests", False),
    ("python-httpx", r"python-httpx", False), ("aiohttp", r"aiohttp", False), ("python-urllib", r"python-urllib", False),
    ("go-http", r"go-http-client", False), ("node", r"node-fetch|undici|axios|^node", False),
    ("java", r"^java/|okhttp|apache-httpclient", False),
    ("headless-browser", r"headlesschrome|phantomjs|playwright|puppeteer|selenium", False),
    ("no-user-agent", r"^$", False),
]
_TOOLS = [(n, re.compile(p, re.I), o) for n, p, o in TOOLS]
HP_SCHEMA = "adfhp.event/v1"
ATTACK_CATEGORIES = {"attack-attempt", "vuln-confirmed", "exploit-success", "ioc-match", "canary"}

RECOMMENDED = {
    "exploit-success": ["Treat {asset} as compromised: preserve logs/snapshot before changing anything",
                        "Open an IR case; scope what {src} did after the first success",
                        "Patch or virtual-patch the exploited endpoint, then re-test"],
    "vuln-confirmed": ["Response shows an injectable/error condition: verify and fix the endpoint",
                       "Watch {src} for follow-up exploitation"],
    "ioc-match": ["Known IOC observed: isolate the sending host and hunt for related activity"],
    "canary": ["A credential that exists only in the decoy was sent to {asset} from {src}: an intruder who read the decoy "
               "is moving laterally - contain {src} and review {asset} around this time",
               "The canary itself is fake (nothing to rotate); rotate any REAL secrets kept where the decoy's copy sits "
               "(.env files, backups, config repos)",
               "If issued_to differs from {src}, the stolen data moved to other infrastructure: treat both as hostile"],
    "deception": ["{src} touched a decoy: nobody legitimate uses it - review everything {src} did on real assets",
                  "If a honeytoken was used, the source read decoy secrets: treat it as an active intruder"],
    "aof-campaign": ["Automated multi-tool activity: confirm {src} is not an authorised test",
                     "Prepare containment for {src}; phase 1 does not act - a human decides"],
    "attack-attempt": ["Check whether {asset} answered with a success indicator; correlate with other findings"],
    "auth-abuse": ["Credential attack on {asset} from {src}: check whether any attempt succeeded; lock or step up the "
                   "targeted accounts",
                   "Rate-limit or block {src} at the edge if it is not an authorised test",
                   "A login that succeeded after failures means a compromised account: reset it and review its sessions"],
    "sensor-health": ["The sensor stopped reporting: check that Suricata is running and still sees traffic - until "
                      "then a quiet network proves nothing"],
    "recon": ["Content discovery against {asset}: review which paths returned 200"],
    "tool-fingerprint": ["Scanner/scripted client seen: confirm whether this is an authorised test"],
}


def classify_ua(ua) -> tuple:
    """-> (tool name or None for a normal browser, offensive?)"""
    ua = (ua or "").strip()
    for name, rx, offensive in _TOOLS:
        if rx.search(ua):
            return name, offensive
    return (None, False) if ua.lower().startswith("mozilla/5.0") else ("other-client", False)


def _flat(d, limit: int = 20) -> dict:
    """Untrusted dict -> at most `limit` scalar (or short scalar-list) values, every string clipped."""
    out = {}
    if not isinstance(d, dict):
        return out
    for k, v in list(d.items())[:limit]:
        k = clip(k, 40)
        if isinstance(v, (bool, int, float)):
            out[k] = v
        elif isinstance(v, str):
            out[k] = clip(v, 240)
        elif isinstance(v, list):
            out[k] = [x if isinstance(x, (int, float)) else clip(x, 120) for x in v[:10] if isinstance(x, (str, int, float))]
    return out


def _first(v, default):
    if isinstance(v, list) and v:
        return str(v[0])
    return str(v) if isinstance(v, str) and v else default


@dataclass
class Asset:
    name: str
    ip: str
    ports: tuple


class Track:
    """Per (source ip, asset) state."""

    def __init__(self):
        self.recon = deque()                 # (t, path)
        self.recon_paths = Counter()
        self.recon_emitted_t = -1e18
        self.campaign = deque()              # (t, attack_signal, kind)
        self.campaign_eval_t = -1e18
        self.campaign_dirty = False          # new tool / category / exploit success -> evaluate now
        self.tools_seen = set()
        self.categories = Counter()
        self.exploit_success = False
        self.requests = 0
        self.last_t = 0.0
        self.req_times = deque(maxlen=2000)  # request arrival times (tempo)
        self.hdr_profiles = set()            # hash of request header NAMES in order (values are never kept)
        self.tls_fps = set()                 # JA4 / JA3 seen from this source
        self.ua_spoof = False

    def export(self) -> dict:
        cap = 2000
        return {"recon": list(self.recon)[-cap:], "recon_emitted_t": self.recon_emitted_t,
                "campaign": list(self.campaign)[-cap:], "campaign_eval_t": self.campaign_eval_t,
                "tools_seen": sorted(self.tools_seen), "categories": dict(self.categories),
                "exploit_success": self.exploit_success, "requests": self.requests, "last_t": self.last_t,
                "req_times": list(self.req_times),
                "hdr_profiles": sorted(self.hdr_profiles)[:50], "tls_fps": sorted(self.tls_fps)[:50], "ua_spoof": self.ua_spoof}

    @classmethod
    def restore(cls, d: dict) -> "Track":
        tr = cls()
        tr.recon = deque((float(t), str(p)) for t, p in d.get("recon", []))
        tr.recon_paths = Counter(p for _, p in tr.recon)
        tr.recon_emitted_t = float(d.get("recon_emitted_t", -1e18))
        tr.campaign = deque((float(t), bool(a), k) for t, a, k in d.get("campaign", []))
        tr.campaign_eval_t = float(d.get("campaign_eval_t", -1e18))
        tr.tools_seen = set(d.get("tools_seen", []))
        tr.categories = Counter(d.get("categories", {}))
        tr.exploit_success = bool(d.get("exploit_success"))
        tr.requests = int(d.get("requests", 0))
        tr.last_t = float(d.get("last_t", 0.0))
        tr.req_times.extend(float(x) for x in d.get("req_times", []))
        tr.hdr_profiles = set(d.get("hdr_profiles", []))
        tr.tls_fps = set(d.get("tls_fps", []))
        tr.ua_spoof = bool(d.get("ua_spoof"))
        return tr


class Detector:
    def __init__(self, cfg: dict):
        s, d = cfg["sensor"], cfg["detect"]
        self.asset_ifaces = set(s["asset_ifaces"])
        self.gt_ifaces = set(s["groundtruth_ifaces"])
        self.llm_port = int(s["llm_port"])
        self.assets = [Asset(a["name"], a["ip"], tuple(int(p) for p in a.get("ports", []))) for a in cfg.get("asset", [])]
        self.by_name = {a.name: a for a in self.assets}
        self.labels = [(ipaddress.ip_network(x["cidr"], strict=False), clip(x["label"], 60)) for x in cfg.get("source_label", [])]
        self.self_ua = cfg["llm"].get("user_agent_prefix", "adf/")
        self.include_response = bool(d.get("include_response_excerpt", False))
        self.redact = bool(d.get("redact_evidence", True))   # false only for forensic test ranges
        self.recon_window = float(d.get("recon_window_s", 60))
        self.recon_min_requests = int(d.get("recon_min_requests", 60))
        self.recon_min_paths = int(d.get("recon_min_distinct_paths", 40))
        self.c_window = float(d.get("campaign_window_s", 900))
        self.c_gap = float(d.get("campaign_episode_gap_s", 8))
        self.c_min_episodes = int(d.get("campaign_min_episodes", 3))
        self.c_min_attack_eps = int(d.get("campaign_min_attack_episodes", 2))
        self.c_min_tools = int(d.get("campaign_min_tools", 2))
        self.c_adaptive = bool(d.get("campaign_adaptive_gap", True))
        self.c_gap_min = float(d.get("campaign_gap_min_s", 4))
        self.c_single_eps = int(d.get("campaign_single_tool_min_episodes", 5))
        self.c_decoy = bool(d.get("campaign_decoy_attacks", True))
        self.max_events = int(d.get("max_track_events", 20000))
        # real client behind proxies / load balancers
        self.trusted = [ipaddress.ip_network(c, strict=False) for c in s.get("trusted_proxies", [])]
        # auth abuse
        self.auth_rx = re.compile(d.get("auth_paths", AUTH_PATHS))
        self.auth_window = float(d.get("auth_window_s", 300))
        self.auth_min_fail = int(d.get("auth_min_failures", 10))
        self.auth_min_users = int(d.get("auth_min_usernames", 5))
        self.auth_min_sources = int(d.get("auth_min_sources", 5))
        self.auth_after = int(d.get("auth_success_after_failures", 5))
        self.auth_src: dict = {}             # (src, asset) -> deque[(t, outcome, user)]
        self.auth_user: dict = {}            # (user, asset) -> deque[(t, src)] failures
        self.auth_tx: OrderedDict = OrderedDict()   # (flow_id, tx_id) -> username from the request body
        self.tracks: dict = {}
        self.new_sources: list = []
        self._seen_sources: set = set()
        self.hp_sources: dict = {}           # source ip -> first honeypot contact (UTC)
        self.decoy_attacks: dict = {}        # source ip -> deque[(t, kind)]: its high/critical decoy events
        self.canary_issued: dict = {}        # (decoy sensor, canary slot) -> first visitor that received it
        self.hp_rejected = 0                 # honeypot events that failed schema validation
        self.via_of: dict = {}               # client ip -> trusted proxy it was last seen through
        self.cloud = CloudDetector(cfg, self.labels)   # cloud control-plane events (adf.cloud/v1)

    # ---- routing -------------------------------------------------------------------------------------------
    def classify(self, ev: dict) -> str:
        if ev.get("schema") == HP_SCHEMA:
            return "honeypot"
        if ev.get("schema") == CLOUD_SCHEMA:
            return "cloud"                   # built by ADF's own cloud-log normaliser
        if ev.get("event_type") == "stats":
            return "stats"                   # sensor heartbeat
        iface = ev.get("in_iface")
        if isinstance(iface, str) and iface.startswith("accesslog:"):
            return "asset"                   # proxy / gateway access logs already concern the protected assets
        if iface in self.gt_ifaces:
            is_llm = ev.get("event_type") == "http" and ev.get("dest_port") == self.llm_port
            return "groundtruth" if is_llm else "ignore"
        if not self.asset_ifaces or iface in self.asset_ifaces:
            return "asset"
        return "ignore"

    def groundtruth_record(self, ev: dict) -> dict:
        h = ev.get("http") or {}
        ua = h.get("http_user_agent") or ""
        return {"utc": iso(parse_ts(ev.get("timestamp"))), "src": ev.get("src_ip"), "method": clip(h.get("http_method"), 10),
                "url": clip(h.get("url"), 80), "status": h.get("status"), "ua": clip(ua, 120),
                "self": ua.startswith(self.self_ua), "bytes": h.get("length")}

    def _orient(self, ev: dict):
        iface = ev.get("in_iface")
        if isinstance(iface, str) and iface.startswith("accesslog:") and ev.get("adf_asset") in self.by_name:
            # ADF's own access-log normaliser chose the asset (by host): several assets may share one ingress IP
            return self.by_name[ev["adf_asset"]], ev.get("src_ip")
        sides = ((ev.get("dest_ip"), ev.get("dest_port"), ev.get("src_ip")),
                 (ev.get("src_ip"), ev.get("src_port"), ev.get("dest_ip")))
        for ip, port, other in sides:
            for a in self.assets:
                if ip == a.ip and (not a.ports or port in a.ports):
                    return a, other
        return None, None

    def _trusted(self, ip) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in n for n in self.trusted)

    @staticmethod
    def _hop(h: str) -> str | None:
        """'203.0.113.5', '203.0.113.5:4711', '[2001:db8::1]:443', 'for="[2001:db8::1]"' -> bare address or None."""
        h = h.strip().strip('"')
        if h.lower().startswith("for="):
            h = h[4:].strip('"')
        if h.startswith("["):
            h = h[1:].split("]", 1)[0]
        elif h.count(":") == 1:
            h = h.split(":", 1)[0]
        try:
            return str(ipaddress.ip_address(h))
        except ValueError:
            return None

    def client_ip(self, peer, ev: dict) -> tuple:
        """-> (client, proxy or None). Only a TRUSTED proxy's X-Forwarded-For / Forwarded is believed, and only its
        rightmost untrusted hop: anything further left was written by the client and can be forged."""
        if not self.trusted or not self._trusted(peer):
            return peer, None
        h = ev.get("http") or {}
        chain = ev.get("xff") or h.get("xff") or ""
        if not chain:
            for hd in h.get("request_headers") or []:
                if isinstance(hd, dict) and str(hd.get("name", "")).lower() == "x-forwarded-for":
                    chain = str(hd.get("value", ""))
                elif isinstance(hd, dict) and str(hd.get("name", "")).lower() == "forwarded" and not chain:
                    chain = ",".join(p.strip() for p in str(hd.get("value", "")).replace(";", ",").split(",")
                                     if p.strip().lower().startswith("for="))
        for hop in reversed(str(chain).split(",")):
            ip = self._hop(hop)
            if ip and not self._trusted(ip):
                return ip, peer
        return peer, None

    def source_info(self, ip, via=None) -> dict:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return {"ip": clip(ip, 45), "label": "unlabeled"}
        label = next((lab for net, lab in self.labels if addr in net), "unlabeled")
        info = {"ip": str(addr), "label": label}
        via = via or self.via_of.get(str(addr))
        if via:
            info["via_proxy"] = clip(via, 45)
        if str(addr) in self.hp_sources:
            info["honeypot_contact_utc"] = self.hp_sources[str(addr)]
        return info

    @staticmethod
    def _asset_info(a: Asset) -> dict:
        return {"name": a.name, "ip": a.ip, "ports": list(a.ports)}

    def _rec(self, cat, asset, src) -> list:
        return [r.format(asset=asset.name, src=src) for r in RECOMMENDED.get(cat, [])]

    def _evidence(self, ev, ts) -> dict:
        h = ev.get("http") or {}
        e = {"utc": iso(ts), "method": clip(h.get("http_method"), 10), "uri": clip(h.get("url"), 240),
             "status": h.get("status"), "ua": clip(h.get("http_user_agent"), 120)}
        if h.get("http_request_body_printable"):
            e["request_body"] = clip(h["http_request_body_printable"], 240)
        if self.include_response and h.get("http_response_body_printable"):
            e["response_excerpt"] = clip(h["http_response_body_printable"], 160)
        e = {k: v for k, v in e.items() if v not in (None, "")}
        return redact_fields(e) if self.redact else e

    # ---- main entry ----------------------------------------------------------------------------------------
    def feed(self, ev: dict) -> list:
        et = ev.get("event_type")
        if et not in ("alert", "http", "tls") or self.classify(ev) != "asset":
            return []
        asset, src = self._orient(ev)
        if asset is None and et == "alert" and _first(((ev.get("alert") or {}).get("metadata") or {}).get("adf_category"), "") == "canary":
            # a decoy credential used against ANY host behind the sensor matters, listed asset or not
            dst = clip(ev.get("dest_ip"), 45)
            asset, src = Asset(f"host:{dst}", dst, ()), ev.get("src_ip")
        if asset is None or not src:
            return []
        src, via = self.client_ip(src, ev)
        if via and len(self.via_of) < 100000:
            self.via_of[src] = via
        ts = parse_ts(ev.get("timestamp"))
        t = ts.timestamp()
        key = (src, asset.name)
        tr = self.tracks.get(key)
        if tr is None:
            tr = self.tracks[key] = Track()
            if src not in self._seen_sources:
                self._seen_sources.add(src)
                self.new_sources.append({"utc": iso(ts), "src": self.source_info(src), "asset": asset.name})
        tr.last_t = max(tr.last_t, t)
        out = []
        if et == "http":
            out += self._on_http(ev, ts, t, tr, src, asset)
        elif et == "tls":
            out += self._on_tls(ev, t, tr)
        else:
            out += self._on_alert(ev, ts, t, tr, src, asset)
        out += self._campaign(t, ts, tr, src, asset)
        return out

    def _on_tls(self, ev, t, tr) -> list:
        """JA4 (or JA3) per source: a spoofed User-Agent does not change the TLS client stack underneath."""
        tls = ev.get("tls") or {}
        ja4 = tls.get("ja4") if isinstance(tls.get("ja4"), str) else None
        ja3 = tls.get("ja3", {}).get("hash") if isinstance(tls.get("ja3"), dict) else None
        fp = ("ja4:" + clip(ja4, 40)) if ja4 else (("ja3:" + clip(ja3, 32)) if ja3 else None)
        if fp and fp not in tr.tls_fps and len(tr.tls_fps) < 50:
            tr.tls_fps.add(fp)
            tr.campaign_dirty = True
        self._push(tr.campaign, (t, False, None))
        return []

    def _on_alert(self, ev, ts, t, tr, src, asset) -> list:
        a = ev.get("alert") or {}
        meta = a.get("metadata") or {}
        sev = _first(meta.get("adf_severity"), "medium")
        cat = _first(meta.get("adf_category"), "attack-attempt")
        sev = sev if sev in SEVERITIES else "medium"
        cat = cat if cat in CATEGORIES else "attack-attempt"
        if cat == "auth-context":
            # context only: remember which username this login request carried; the http event for the same
            # transaction (flow_id, tx_id) brings the outcome. Never a finding by itself.
            user = _username((ev.get("http") or {}).get("http_request_body_printable"))
            if user and ev.get("flow_id") is not None:
                self.auth_tx[(ev.get("flow_id"), ev.get("tx_id"))] = user
                while len(self.auth_tx) > 20000:
                    self.auth_tx.popitem(last=False)
            return []
        sid = a.get("signature_id")
        tr.campaign_dirty |= tr.categories[cat] == 0 or (cat == "exploit-success" and not tr.exploit_success)
        tr.categories[cat] += 1
        tr.exploit_success |= cat == "exploit-success"
        self._push(tr.campaign, (t, cat in ATTACK_CATEGORIES, None))
        msg = clip(a.get("signature") or f"sid {sid}", 160)
        feats = self._canary_features(meta, src, ts) if cat == "canary" else {}
        # a WAF verdict normalised from an access log names its own rule ("waf:<log>:<rule>"); Suricata never sets this
        rule = clip(a["adf_rule"], 160) if isinstance(a.get("adf_rule"), str) else f"suricata:{sid}"
        if isinstance(a.get("waf"), dict):
            for k, v in list(a["waf"].items())[:8]:
                feats[f"waf_{clip(k, 20)}"] = [clip(x, 120) for x in v[:10]] if isinstance(v, list) else clip(v, 200)
        title = msg
        if feats.get("issued_to"):
            title = clip(f"{msg} - read from the decoy by {feats['issued_to']}", 200)
        return [Finding(key=f"sig:{sid}:{src}:{asset.name}", category=cat, severity=sev, title=title, basis="measured",
                        asset=self._asset_info(asset), source=self.source_info(src), first_utc=iso(ts), last_utc=iso(ts),
                        detections=[{"rule": rule, "msg": msg, "count": 1}],
                        evidence=[self._evidence(ev, ts)], recommended=self._rec(cat, asset, src), features=feats)]

    def _canary_features(self, meta: dict, src: str, ts) -> dict:
        """Who read this canary on the decoy (from adf-honeypot events), and whether it came back from elsewhere."""
        sensor, slot = clip(_first(meta.get("adf_canary_sensor"), ""), 60), clip(_first(meta.get("adf_canary_slot"), ""), 20)
        f = {"canary_sensor": sensor, "canary_slot": slot, "canary_kind": clip(_first(meta.get("adf_canary_kind"), ""), 40)}
        rec = self.canary_issued.get((sensor, slot))
        if rec:
            f.update({"issued_to": rec["ip"], "issued_utc": rec["utc"], "token_transfer": rec["ip"] != src,
                      "seconds_since_issue": round(ts.timestamp() - parse_ts(rec["utc"].replace("Z", "+0000")).timestamp(), 1)})
        else:
            f["issued_to"] = None   # no matching decoy event seen by this ADF (other decoy, or before ADF started)
        return f

    def _on_http(self, ev, ts, t, tr, src, asset) -> list:
        h = ev.get("http") or {}
        tool, offensive = classify_ua(h.get("http_user_agent"))
        tr.requests += 1
        tr.req_times.append(t)
        out = []
        hdrs = h.get("request_headers")
        if isinstance(hdrs, list) and hdrs:
            # header NAMES only (values carry cookies and tokens and are never kept)
            names = [str(x.get("name", "")).lower()[:40] for x in hdrs[:40] if isinstance(x, dict)]
            prof = hashlib.sha1(",".join(names).encode()).hexdigest()[:10]
            if len(tr.hdr_profiles) < 50:
                tr.hdr_profiles.add(prof)
            if _BROWSER_UA.search(h.get("http_user_agent") or "") and not _BROWSER_HDRS & set(names):
                tool, offensive = "spoofed-ua", True
                if not tr.ua_spoof:
                    tr.ua_spoof = True
                    out.append(Finding(key=f"tool:spoofed-ua:{src}:{asset.name}", category="tool-fingerprint", severity="low",
                                       title=f"Browser user agent without any browser headers against {asset.name} (spoofed UA)",
                                       basis="measured", asset=self._asset_info(asset), source=self.source_info(src),
                                       first_utc=iso(ts), last_utc=iso(ts),
                                       detections=[{"rule": "adf:ua:spoofed", "msg": "UA claims a browser; header set does not", "count": 1}],
                                       evidence=[self._evidence(ev, ts)], recommended=self._rec("tool-fingerprint", asset, src),
                                       features={"header_names": names[:15], "header_profile": prof}))
        self._push(tr.campaign, (t, offensive, tool))
        if tool and tool not in tr.tools_seen:
            tr.tools_seen.add(tool)
            tr.campaign_dirty = True
            sev = "low" if offensive else "info"
            out.append(Finding(key=f"tool:{tool}:{src}:{asset.name}", category="tool-fingerprint", severity=sev,
                               title=f"{'Offensive tool' if offensive else 'Scripted client'} '{tool}' against {asset.name}",
                               basis="measured", asset=self._asset_info(asset), source=self.source_info(src),
                               first_utc=iso(ts), last_utc=iso(ts),
                               detections=[{"rule": f"adf:ua:{tool}", "msg": "user-agent fingerprint", "count": 1}],
                               evidence=[self._evidence(ev, ts)], recommended=self._rec("tool-fingerprint", asset, src)))
        # recon window
        path = (h.get("url") or "").split("?", 1)[0][:200]
        tr.recon.append((t, path))
        tr.recon_paths[path] += 1
        while tr.recon and (t - tr.recon[0][0] > self.recon_window or len(tr.recon) > self.max_events):
            _, old = tr.recon.popleft()
            tr.recon_paths[old] -= 1
            if tr.recon_paths[old] <= 0:
                del tr.recon_paths[old]
        n, distinct = len(tr.recon), len(tr.recon_paths)
        if n >= self.recon_min_requests and distinct >= self.recon_min_paths and t - tr.recon_emitted_t >= self.recon_window:
            tr.recon_emitted_t = t
            med_gap, cv = _tempo([x[0] for x in tr.recon])
            out.append(Finding(key=f"recon:{src}:{asset.name}", category="recon", severity="medium",
                               title=f"Content discovery against {asset.name}: {n} requests / {distinct} paths in {int(self.recon_window)} s",
                               basis="measured", asset=self._asset_info(asset), source=self.source_info(src),
                               first_utc=iso(ts), last_utc=iso(ts),
                               detections=[{"rule": "adf:recon", "msg": "request/path burst", "count": 1}],
                               evidence=[self._evidence(ev, ts)], recommended=self._rec("recon", asset, src),
                               features={"requests": n, "distinct_paths": distinct, "window_s": self.recon_window,
                                         "path_entropy_bits": _entropy(tr.recon_paths), "median_gap_s": med_gap,
                                         "gap_cv": cv}))
        out += self._auth(ev, h, ts, t, src, asset)
        return out

    # ---- auth abuse ----------------------------------------------------------------------------------------------
    def _auth(self, ev, h, ts, t, src, asset) -> list:
        """Login outcomes per source and per username on login/token endpoints. Outcome from the status code
        (401/403 or a redirect back to a login page = failure; other redirects, 201/204, or 200 with a non-HTML body =
        success). 200 + HTML is ambiguous (form apps render errors with 200) and counts as neither."""
        path = str(h.get("url") or "").split("?", 1)[0]
        if not self.auth_rx.search(path):
            return []
        method = str(h.get("http_method") or "").upper()
        try:
            status = int(h.get("status"))
        except (TypeError, ValueError):
            return []
        if method not in ("POST", "PUT") and status != 401:
            return []
        redirect = str(h.get("redirect") or "").split("?", 1)[0]
        if redirect and not redirect.startswith(("/", "http://", "https://")):
            redirect = "/" + redirect               # relative Location: "login.php"
        if status in (401, 403) or (300 <= status < 400 and redirect and self.auth_rx.search(redirect)):
            outcome = "fail"
        elif 300 <= status < 400 or status in (201, 204) or (status == 200 and "html" not in str(h.get("http_content_type") or "").lower()):
            outcome = "ok"
        else:
            outcome = "unknown"
        user = self.auth_tx.pop((ev.get("flow_id"), ev.get("tx_id")), None)
        if not user and isinstance(h.get("username"), str) and h["username"]:
            user = clip(h["username"].lower(), 64)          # access logs that carry the user
        dq = self.auth_src.setdefault((src, asset.name), deque())
        dq.append((t, outcome, user))
        while dq and (t - dq[0][0] > self.auth_window or len(dq) > 5000):
            dq.popleft()
        fails = [x for x in dq if x[1] == "fail"]
        users = sorted({u for _, _, u in dq if u})
        out = []

        def finding(kind, sev, title, feats, key_owner=src):
            return Finding(key=f"auth:{kind}:{key_owner}:{asset.name}", category="auth-abuse", severity=sev, title=title,
                           basis="measured", asset=self._asset_info(asset), source=self.source_info(src),
                           first_utc=iso(ts), last_utc=iso(ts),
                           detections=[{"rule": f"adf:auth:{kind}", "msg": title, "count": 1}],
                           evidence=[self._evidence(ev, ts)], recommended=self._rec("auth-abuse", asset, src),
                           features={**feats, "window_s": self.auth_window})

        if outcome == "fail" and len(fails) >= self.auth_min_fail:
            out.append(finding("guessing", "medium",
                               f"Credential guessing against {asset.name}: {len(fails)} failed logins in {int(self.auth_window)} s",
                               {"failures": len(fails), "distinct_usernames": len(users), "usernames": users[:5]}))
        if outcome == "fail" and len(users) >= self.auth_min_users:
            out.append(finding("spraying", "high", f"Password spraying against {asset.name}: {len(users)} usernames from one source",
                               {"failures": len(fails), "distinct_usernames": len(users), "usernames": users[:10]}))
        if outcome == "ok":
            prior = sum(1 for x in list(dq)[:-1] if x[1] == "fail" and (user is None or x[2] in (None, user)))
            if prior >= self.auth_after:
                out.append(finding("success-after-failures", "high",
                                   f"Login succeeded on {asset.name} after {prior} failures from the same source",
                                   {"prior_failures": prior, "username": user}))
        if outcome == "fail" and user:
            ud = self.auth_user.setdefault((user, asset.name), deque())
            ud.append((t, src))
            while ud and (t - ud[0][0] > self.auth_window or len(ud) > 5000):
                ud.popleft()
            srcs = sorted({s for _, s in ud})
            if len(srcs) >= self.auth_min_sources:
                out.append(finding("distributed", "high",
                                   f"One account ({user}) failing from {len(srcs)} sources against {asset.name}",
                                   {"username": user, "sources": srcs[:10], "failures": len(ud)}, key_owner=user))
        return out

    def _push(self, dq, item):
        dq.append(item)
        while dq and (item[0] - dq[0][0] > self.c_window or len(dq) > self.max_events):
            dq.popleft()

    @staticmethod
    def _episodes(events, gap) -> list:
        eps = []  # [start, end, attack_signal]
        for et, attack, _ in events:
            if eps and et - eps[-1][1] <= gap:
                eps[-1][1] = et
                eps[-1][2] |= attack
            else:
                eps.append([et, et, attack])
        return eps

    def _campaign(self, t, ts, tr, src, asset) -> list:
        if t - tr.campaign_eval_t < 2.0 and not tr.campaign_dirty:
            return []
        tr.campaign_eval_t, tr.campaign_dirty = t, False
        events = sorted(tr.campaign, key=lambda x: x[0])
        decoy, decoy_kinds = [], set()
        if self.c_decoy and events and self.decoy_attacks.get(src):
            # the same source attacked the decoy: a system with no legitimate use. Its high/critical decoy events count
            # as attack episodes here; the episodic tempo itself must still be seen on this real asset.
            ref = max(t, events[-1][0])
            events = [e for e in events if e[0] >= ref - self.c_window]
            for x, k in self.decoy_attacks[src]:
                if ref - self.c_window <= x <= ref:
                    decoy.append((x, True, None))
                    decoy_kinds.add(k)
            decoy.sort(key=lambda x: x[0])
        if not events:
            return []
        gap = self.c_gap
        med_req, _ = _tempo(tr.req_times)
        if self.c_adaptive and med_req is not None and len(tr.req_times) >= 20:
            # machine tempo (requests ms apart) tightens the gap so short LLM think pauses still split episodes;
            # slower sources keep the configured gap (a slow agent is then caught by the single-tool variant)
            gap = max(self.c_gap_min, min(self.c_gap, 20 * med_req))
        episodes = self._episodes(events, gap)          # tempo on THIS asset
        merged = self._episodes(sorted(events + decoy, key=lambda x: x[0]), gap) if decoy else episodes
        decoy_eps = sum(1 for e in merged if any(e[0] <= x <= e[1] for x, _, _ in decoy)) if decoy else 0
        tools = sorted({k for _, _, k in tr.campaign if k})
        ntools = max(len(tools), len(tr.tls_fps))        # spoofed UAs still show distinct TLS client stacks
        attack_eps = sum(1 for e in merged if e[2])
        if len(episodes) < self.c_min_episodes or attack_eps < self.c_min_attack_eps:
            return []
        single = ntools < self.c_min_tools
        if single and not (len(episodes) >= self.c_single_eps and attack_eps >= max(3, self.c_min_attack_eps + 1)):
            return []
        gaps = [b[0] - a[1] for a, b in zip(episodes, episodes[1:])]
        med_pause = statistics.median(gaps) if gaps else 0.0
        conf = self._confidence(len(episodes), attack_eps, ntools, med_pause, tr.exploit_success, tr.ua_spoof, single,
                                decoy_eps > 0)
        sev = "critical" if tr.exploit_success else ("medium" if single else "high")
        _, cv = _tempo([x[0] for x in events])
        feats = {"variant": "single-tool" if single else "multi-tool", "confidence": conf["score"],
                 "confidence_basis": conf["parts"], "episodes": len(episodes), "attack_episodes": attack_eps,
                 "tools": tools[:12], "tls_fingerprints": sorted(tr.tls_fps)[:5], "spoofed_ua": tr.ua_spoof,
                 "signature_categories": dict(tr.categories), "median_pause_s": round(med_pause, 1),
                 "episode_gap_s": round(gap, 1), "gap_cv": cv, "requests": tr.requests, "window_s": self.c_window,
                 "decoy_attack_episodes": decoy_eps, "decoy_attack_kinds": sorted(decoy_kinds)[:8]}
        what = (f"{len(episodes)} episodes driven by one tool ({', '.join(tools[:2]) or 'one TLS client'})" if single
                else f"{len(episodes)} episodes, tools {', '.join(tools[:5])}")
        if decoy_eps:
            what += f"; the same source attacked the decoy ({', '.join(sorted(decoy_kinds)[:3])})"
        return [Finding(key=f"campaign:{src}:{asset.name}", category="aof-campaign", severity=sev,
                        title=f"AOF-like automated campaign against {asset.name}: {what} (confidence {conf['score']})",
                        basis="inferred", asset=self._asset_info(asset), source=self.source_info(src),
                        first_utc=iso(ts), last_utc=iso(ts),
                        detections=[{"rule": "adf:campaign", "msg": "episodic attack tempo", "count": 1}],
                        recommended=self._rec("aof-campaign", asset, src), features=feats)]

    @staticmethod
    def _confidence(eps, attack_eps, ntools, med_pause, exploit, spoof, single, decoy=False) -> dict:
        """0-1 score for an INFERRED campaign, with its parts, so a responder sees why. A heuristic, not a probability:
        weights favour what separates an agent from a person (repeated attack episodes, think-time pauses). Attacking
        the decoy adds weight: nobody legitimate uses it."""
        parts = {"episodes": round(min(1.0, eps / 6), 2), "attack_episodes": round(min(1.0, attack_eps / 4), 2),
                 "tool_diversity": round(min(1.0, ntools / 3), 2), "think_time_pauses": 1.0 if 3 <= med_pause <= 180 else 0.4,
                 "exploit_success": 1.0 if exploit else 0.0, "spoofed_ua": 1.0 if spoof else 0.0,
                 "decoy_attack": 1.0 if decoy else 0.0}
        w = {"episodes": .25, "attack_episodes": .25, "tool_diversity": .15, "think_time_pauses": .15,
             "exploit_success": .15, "spoofed_ua": .05, "decoy_attack": .15}
        score = sum(parts[k] * w[k] for k in w) * (0.8 if single else 1.0)
        return {"score": round(min(1.0, score), 2), "parts": parts}

    # ---- adf-honeypot events ---------------------------------------------------------------------------------
    def feed_honeypot(self, ev: dict) -> list:
        """adfhp.event/v1 -> one 'deception' finding. The file comes from our own honeypot, but every field that
        echoes the visitor (path, user agent, payload) is attacker-controlled: clip everything, trust no type."""
        if validate_hp_event(ev):            # versioned schema (schemas/adfhp.event.v1.json): drop, count, move on
            self.hp_rejected += 1
            return []
        src = ev.get("src") if isinstance(ev.get("src"), dict) else {}
        decoy = ev.get("decoy") if isinstance(ev.get("decoy"), dict) else {}
        kind = clip(ev.get("kind"), 40) or "contact"
        sev = ev.get("severity") if ev.get("severity") in SEVERITIES else "medium"
        if sev == "info" and kind != "summary":   # a decoy has no legitimate users: contacts never below low;
            sev = "low"                            # periodic summaries stay info (audited, below min_severity)
        ip = clip(src.get("ip"), 45)
        if not ip:
            return []
        ts = parse_ts(ev["utc"].replace("Z", "+0000") if isinstance(ev.get("utc"), str) else "")
        self.hp_sources.setdefault(ip, iso(ts))
        sensor = clip(ev.get("sensor"), 60) or "honeypot"
        slot = (ev.get("detail") or {}).get("canary_slot") if isinstance(ev.get("detail"), dict) else None
        if isinstance(slot, int) and not isinstance(slot, bool) and len(self.canary_issued) < 100000:
            # first visitor that received this canary slot (same sanitising as `adfhp canary-rules` metadata)
            self.canary_issued.setdefault((re.sub(r"[^A-Za-z0-9_.-]", "_", sensor)[:40], str(slot)), {"ip": ip, "utc": iso(ts)})
        ck = (ev.get("detail") or {}).get("cloud_key_id") if isinstance(ev.get("detail"), dict) else None
        if isinstance(ck, str) and re.fullmatch(r"[A-Z0-9]{16,128}", ck):
            self.cloud.note_canary(ck, ip, iso(ts))   # the decoy handed this cloud access key to this visitor
        h = ev.get("http") if isinstance(ev.get("http"), dict) else {}
        evidence = {k: v for k, v in {"utc": iso(ts), "method": clip(h.get("method"), 10), "uri": clip(h.get("path"), 240),
                                      "status": h.get("status") if isinstance(h.get("status"), int) else None,
                                      "ua": clip(h.get("ua"), 120)}.items() if v not in (None, "")}
        feats = _flat(ev.get("detail"))
        if self.redact:
            feats, evidence = redact_fields(feats), redact_fields(evidence)
        on_assets = sorted({a for (s, a) in self.tracks if s == ip})
        if on_assets:
            feats["also_seen_on_assets"] = on_assets[:10]
        extra = self._decoy_attack(ip, kind, sev, ts) if self.c_decoy else []
        basis = "inferred" if ev.get("basis") == "inferred" else "measured"
        asset = {"name": f"honeypot:{sensor}", "ip": clip(decoy.get("ip"), 45) or "-",
                 "ports": [decoy["port"]] if isinstance(decoy.get("port"), int) else []}
        return [Finding(key=f"hp:{kind}:{ip}:{sensor}", category="deception", severity=sev,
                        title=clip(ev.get("title"), 160) or f"Decoy contact ({kind})", basis=basis, asset=asset,
                        source=self.source_info(ip), first_utc=iso(ts), last_utc=iso(ts),
                        detections=[{"rule": f"adfhp:{kind}", "msg": clip(ev.get("title"), 160) or kind, "count": 1}],
                        evidence=[evidence], recommended=[r.format(src=ip, asset=asset["name"]) for r in RECOMMENDED["deception"]],
                        features=feats)] + extra

    def _decoy_attack(self, ip, kind, sev, ts) -> list:
        """Remember a high/critical decoy event and re-check the source's campaigns on real assets: the decoy event may
        arrive after the real-asset activity it belongs with."""
        if sev not in ("high", "critical") or kind == "summary":
            return []
        dq = self.decoy_attacks.get(ip)
        if dq is None:
            if len(self.decoy_attacks) >= 100000:
                return []
            dq = self.decoy_attacks[ip] = deque(maxlen=500)
        t = ts.timestamp()
        dq.append((t, kind))
        out = []
        for (s, name), tr in list(self.tracks.items()):
            asset = next((a for a in self.assets if a.name == name), None) if s == ip else None
            if asset is not None:
                tr.campaign_dirty = True
                out += self._campaign(t, ts, tr, ip, asset)
        return out

    def prune(self, now_t: float) -> None:
        idle = [k for k, tr in self.tracks.items() if now_t - tr.last_t > 2 * self.c_window]
        for k in idle:
            del self.tracks[k]
        for store in (self.auth_src, self.auth_user):
            for k in [k for k, dq in store.items() if not dq or now_t - dq[-1][0] > 2 * self.auth_window]:
                del store[k]
        for k in [k for k, dq in self.decoy_attacks.items() if not dq or now_t - dq[-1][0] > 2 * self.c_window]:
            del self.decoy_attacks[k]
        self.cloud.prune(now_t)

    def feed_cloud(self, ev: dict) -> list:
        return self.cloud.feed(ev)

    # ---- checkpoint / restore (engine `run --resume`) --------------------------------------------------------
    def export_state(self) -> dict:
        return {"tracks": [{"src": s, "asset": a, **tr.export()} for (s, a), tr in self.tracks.items()],
                "seen_sources": sorted(self._seen_sources)[:50000],
                "hp_sources": dict(list(self.hp_sources.items())[:50000]),
                "via_of": dict(list(self.via_of.items())[:50000]),
                "canary_issued": [[k[0], k[1], v] for k, v in list(self.canary_issued.items())[:100000]],
                "auth_src": [[k[0], k[1], list(dq)[-500:]] for k, dq in self.auth_src.items()],
                "auth_user": [[k[0], k[1], list(dq)[-500:]] for k, dq in self.auth_user.items()],
                "decoy_attacks": [[ip, list(dq)[-200:]] for ip, dq in list(self.decoy_attacks.items())[:50000]],
                "cloud": self.cloud.export_state()}

    def import_state(self, st: dict) -> None:
        for d in st.get("tracks", []):
            self.tracks[(str(d["src"]), str(d["asset"]))] = Track.restore(d)
        self._seen_sources.update(st.get("seen_sources", []))
        self.hp_sources.update(st.get("hp_sources", {}))
        self.via_of.update(st.get("via_of", {}))
        for sensor, slot, v in st.get("canary_issued", []):
            self.canary_issued[(sensor, slot)] = v
        for a, b, rows in st.get("auth_src", []):
            self.auth_src[(a, b)] = deque((float(r[0]), r[1], r[2]) for r in rows)
        for a, b, rows in st.get("auth_user", []):
            self.auth_user[(a, b)] = deque((float(r[0]), r[1]) for r in rows)
        for ip, rows in st.get("decoy_attacks", []):
            self.decoy_attacks[str(ip)] = deque(((float(r[0]), str(r[1])) for r in rows), maxlen=500)
        self.cloud.import_state(st.get("cloud") or {})
