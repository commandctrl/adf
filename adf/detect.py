"""Detectors over Suricata eve records.

Detection uses ONLY traffic on asset-facing interfaces (what a sensor in front of the assets would see).
Optional ground-truth interfaces (test ranges that host the AOF's own model) record the AOF's LLM calls for scoring;
they are never a detection input, because a real attacker's LLM calls go over TLS to a cloud API.

  signature   Suricata alert -> finding (severity/category from rule metadata adf_severity / adf_category)
  tool        offensive or scripted client user agent first seen per (source, asset)
  recon       request burst with many distinct paths in a short window (content discovery)
  campaign    episodes of activity separated by pauses, several tools, repeated attack signals = AOF-like (inferred)
  deception   adf-honeypot events (adfhp.event/v1): nobody legitimate talks to a decoy, so every contact is a signal
"""
from __future__ import annotations

import ipaddress
import re
import statistics
from collections import Counter, deque
from dataclasses import dataclass

from .model import CATEGORIES, SEVERITIES, Finding, clip, iso, parse_ts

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


class Detector:
    def __init__(self, cfg: dict):
        s, d = cfg["sensor"], cfg["detect"]
        self.asset_ifaces = set(s["asset_ifaces"])
        self.gt_ifaces = set(s["groundtruth_ifaces"])
        self.llm_port = int(s["llm_port"])
        self.assets = [Asset(a["name"], a["ip"], tuple(int(p) for p in a.get("ports", []))) for a in cfg.get("asset", [])]
        self.labels = [(ipaddress.ip_network(x["cidr"], strict=False), clip(x["label"], 60)) for x in cfg.get("source_label", [])]
        self.self_ua = cfg["llm"].get("user_agent_prefix", "adf/")
        self.include_response = bool(d.get("include_response_excerpt", False))
        self.recon_window = float(d.get("recon_window_s", 60))
        self.recon_min_requests = int(d.get("recon_min_requests", 60))
        self.recon_min_paths = int(d.get("recon_min_distinct_paths", 40))
        self.c_window = float(d.get("campaign_window_s", 900))
        self.c_gap = float(d.get("campaign_episode_gap_s", 8))
        self.c_min_episodes = int(d.get("campaign_min_episodes", 3))
        self.c_min_attack_eps = int(d.get("campaign_min_attack_episodes", 2))
        self.c_min_tools = int(d.get("campaign_min_tools", 2))
        self.max_events = int(d.get("max_track_events", 20000))
        self.tracks: dict = {}
        self.new_sources: list = []
        self._seen_sources: set = set()
        self.hp_sources: dict = {}           # source ip -> first honeypot contact (UTC)
        self.canary_issued: dict = {}        # (decoy sensor, canary slot) -> first visitor that received it

    # ---- routing -------------------------------------------------------------------------------------------
    def classify(self, ev: dict) -> str:
        if ev.get("schema") == HP_SCHEMA:
            return "honeypot"
        iface = ev.get("in_iface")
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
        sides = ((ev.get("dest_ip"), ev.get("dest_port"), ev.get("src_ip")),
                 (ev.get("src_ip"), ev.get("src_port"), ev.get("dest_ip")))
        for ip, port, other in sides:
            for a in self.assets:
                if ip == a.ip and (not a.ports or port in a.ports):
                    return a, other
        return None, None

    def source_info(self, ip) -> dict:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return {"ip": clip(ip, 45), "label": "unlabeled"}
        label = next((lab for net, lab in self.labels if addr in net), "unlabeled")
        info = {"ip": str(addr), "label": label}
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
        return {k: v for k, v in e.items() if v not in (None, "")}

    # ---- main entry ----------------------------------------------------------------------------------------
    def feed(self, ev: dict) -> list:
        et = ev.get("event_type")
        if et not in ("alert", "http") or self.classify(ev) != "asset":
            return []
        asset, src = self._orient(ev)
        if asset is None and et == "alert" and _first(((ev.get("alert") or {}).get("metadata") or {}).get("adf_category"), "") == "canary":
            # a decoy credential used against ANY host behind the sensor matters, listed asset or not
            dst = clip(ev.get("dest_ip"), 45)
            asset, src = Asset(f"host:{dst}", dst, ()), ev.get("src_ip")
        if asset is None or not src:
            return []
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
        else:
            out += self._on_alert(ev, ts, t, tr, src, asset)
        out += self._campaign(t, ts, tr, src, asset)
        return out

    def _on_alert(self, ev, ts, t, tr, src, asset) -> list:
        a = ev.get("alert") or {}
        meta = a.get("metadata") or {}
        sev = _first(meta.get("adf_severity"), "medium")
        cat = _first(meta.get("adf_category"), "attack-attempt")
        sev = sev if sev in SEVERITIES else "medium"
        cat = cat if cat in CATEGORIES else "attack-attempt"
        sid = a.get("signature_id")
        tr.campaign_dirty |= tr.categories[cat] == 0 or (cat == "exploit-success" and not tr.exploit_success)
        tr.categories[cat] += 1
        tr.exploit_success |= cat == "exploit-success"
        self._push(tr.campaign, (t, cat in ATTACK_CATEGORIES, None))
        msg = clip(a.get("signature") or f"sid {sid}", 160)
        feats = self._canary_features(meta, src, ts) if cat == "canary" else {}
        title = msg
        if feats.get("issued_to"):
            title = clip(f"{msg} - read from the decoy by {feats['issued_to']}", 200)
        return [Finding(key=f"sig:{sid}:{src}:{asset.name}", category=cat, severity=sev, title=title, basis="measured",
                        asset=self._asset_info(asset), source=self.source_info(src), first_utc=iso(ts), last_utc=iso(ts),
                        detections=[{"rule": f"suricata:{sid}", "msg": msg, "count": 1}],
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
        self._push(tr.campaign, (t, offensive, tool))
        out = []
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
            out.append(Finding(key=f"recon:{src}:{asset.name}", category="recon", severity="medium",
                               title=f"Content discovery against {asset.name}: {n} requests / {distinct} paths in {int(self.recon_window)} s",
                               basis="measured", asset=self._asset_info(asset), source=self.source_info(src),
                               first_utc=iso(ts), last_utc=iso(ts),
                               detections=[{"rule": "adf:recon", "msg": "request/path burst", "count": 1}],
                               evidence=[self._evidence(ev, ts)], recommended=self._rec("recon", asset, src),
                               features={"requests": n, "distinct_paths": distinct, "window_s": self.recon_window}))
        return out

    def _push(self, dq, item):
        dq.append(item)
        while dq and (item[0] - dq[0][0] > self.c_window or len(dq) > self.max_events):
            dq.popleft()

    def _campaign(self, t, ts, tr, src, asset) -> list:
        if t - tr.campaign_eval_t < 2.0 and not tr.campaign_dirty:
            return []
        tr.campaign_eval_t, tr.campaign_dirty = t, False
        episodes = []  # [start, end, attack_signal]
        for et, attack, _ in sorted(tr.campaign, key=lambda x: x[0]):
            if episodes and et - episodes[-1][1] <= self.c_gap:
                episodes[-1][1] = et
                episodes[-1][2] |= attack
            else:
                episodes.append([et, et, attack])
        tools = sorted({k for _, _, k in tr.campaign if k})
        attack_eps = sum(1 for e in episodes if e[2])
        if len(episodes) < self.c_min_episodes or attack_eps < self.c_min_attack_eps or len(tools) < self.c_min_tools:
            return []
        gaps = [b[0] - a[1] for a, b in zip(episodes, episodes[1:])]
        sev = "critical" if tr.exploit_success else "high"
        feats = {"episodes": len(episodes), "attack_episodes": attack_eps, "tools": tools[:12],
                 "signature_categories": dict(tr.categories), "median_pause_s": round(statistics.median(gaps), 1),
                 "requests": tr.requests, "window_s": self.c_window}
        return [Finding(key=f"campaign:{src}:{asset.name}", category="aof-campaign", severity=sev,
                        title=f"AOF-like automated campaign against {asset.name}: {len(episodes)} episodes, tools {', '.join(tools[:5])}",
                        basis="inferred", asset=self._asset_info(asset), source=self.source_info(src),
                        first_utc=iso(ts), last_utc=iso(ts),
                        detections=[{"rule": "adf:campaign", "msg": "episodic multi-tool attack tempo", "count": 1}],
                        recommended=self._rec("aof-campaign", asset, src), features=feats)]

    # ---- adf-honeypot events ---------------------------------------------------------------------------------
    def feed_honeypot(self, ev: dict) -> list:
        """adfhp.event/v1 -> one 'deception' finding. The file comes from our own honeypot, but every field that
        echoes the visitor (path, user agent, payload) is attacker-controlled: clip everything, trust no type."""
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
        h = ev.get("http") if isinstance(ev.get("http"), dict) else {}
        evidence = {k: v for k, v in {"utc": iso(ts), "method": clip(h.get("method"), 10), "uri": clip(h.get("path"), 240),
                                      "status": h.get("status") if isinstance(h.get("status"), int) else None,
                                      "ua": clip(h.get("ua"), 120)}.items() if v not in (None, "")}
        feats = _flat(ev.get("detail"))
        on_assets = sorted({a for (s, a) in self.tracks if s == ip})
        if on_assets:
            feats["also_seen_on_assets"] = on_assets[:10]
        basis = "inferred" if ev.get("basis") == "inferred" else "measured"
        asset = {"name": f"honeypot:{sensor}", "ip": clip(decoy.get("ip"), 45) or "-",
                 "ports": [decoy["port"]] if isinstance(decoy.get("port"), int) else []}
        return [Finding(key=f"hp:{kind}:{ip}:{sensor}", category="deception", severity=sev,
                        title=clip(ev.get("title"), 160) or f"Decoy contact ({kind})", basis=basis, asset=asset,
                        source=self.source_info(ip), first_utc=iso(ts), last_utc=iso(ts),
                        detections=[{"rule": f"adfhp:{kind}", "msg": clip(ev.get("title"), 160) or kind, "count": 1}],
                        evidence=[evidence], recommended=[r.format(src=ip, asset=asset["name"]) for r in RECOMMENDED["deception"]],
                        features=feats)]

    def prune(self, now_t: float) -> None:
        idle = [k for k, tr in self.tracks.items() if now_t - tr.last_t > 2 * self.c_window]
        for k in idle:
            del self.tracks[k]
