#!/usr/bin/env python3
"""Generate corpus/synthetic-v1.jsonl: labelled benign and attack scenarios for `adf eval`.

Synthetic and deterministic (fixed seed, RFC 5737 documentation addresses). It measures whether the detectors do
what they claim on known shapes of traffic - including benign shapes that look busy (office NAT, monitors, API
clients, users mistyping a password). It is not a substitute for false-positive rates on real traffic.

usage: python3 tools/make_corpus.py   (writes corpus/synthetic-v1.jsonl)
"""
from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
T0 = datetime(2026, 1, 1, 9, 0, 0, tzinfo=timezone.utc)
APP = ("192.0.2.10", 80)
BROWSERS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
            "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"]
BROWSER_HDRS = [{"name": n} for n in ("Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Sec-Fetch-Mode",
                                      "Sec-Fetch-Site", "Cookie")]
R = random.Random(20260101)


def ts(sec: float) -> str:
    return (T0 + timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%S.%f") + "+0000"


def http(sec, src, url="/", ua=BROWSERS[0], method="GET", status=200, ctype="text/html", headers=None, flow=None, redirect=None):
    h = {"url": url, "http_user_agent": ua, "http_method": method, "status": status, "length": 512, "http_content_type": ctype}
    if headers is not None:
        h["request_headers"] = headers
    if redirect:
        h["redirect"] = redirect
    ev = {"timestamp": ts(sec), "event_type": "http", "in_iface": "eth1", "src_ip": src, "src_port": 40000 + int(sec) % 20000,
          "dest_ip": APP[0], "dest_port": APP[1], "proto": "TCP", "http": h}
    if flow is not None:
        ev["flow_id"], ev["tx_id"] = flow, 0
    return ev


def alert(sec, src, sid, sev, cat, url="/x", ua="sqlmap/1.9", to_client=False, body=None, flow=None):
    ev = {"timestamp": ts(sec), "event_type": "alert", "in_iface": "eth1", "src_ip": src, "src_port": 41000,
          "dest_ip": APP[0], "dest_port": APP[1], "proto": "TCP",
          "alert": {"signature_id": sid, "signature": f"rule {sid}", "metadata": {"adf_severity": [sev], "adf_category": [cat]}},
          "http": {"url": url, "http_user_agent": ua, "http_method": "POST" if body else "GET", "status": 200}}
    if body:
        ev["http"]["http_request_body_printable"] = body
    if flow is not None:
        ev["flow_id"], ev["tx_id"] = flow, 0
    if to_client:
        ev["src_ip"], ev["dest_ip"], ev["src_port"], ev["dest_port"] = APP[0], src, APP[1], 41000
    return ev


def decoy(sec, src, kind, sev):
    """One adfhp.event/v1 record from the decoy (as adf-honeypot writes it)."""
    utc = (T0 + timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    return {"schema": "adfhp.event/v1", "utc": utc, "sensor": "decoy-1", "kind": kind, "severity": sev,
            "basis": "inferred" if kind == "breadcrumb" else "measured", "title": f"decoy {kind}",
            "src": {"ip": src, "port": 41000}, "decoy": {"ip": "192.0.2.30", "port": 8080},
            "http": {"method": "GET", "path": "/", "ua": "curl/8.11", "status": 200}, "detail": {}}


def _t(ev):
    return ev.get("timestamp") or ev["utc"].replace("Z", "+0000")


def page_view(t, src, ua, path):
    """A browser page load: the page, then its assets within a second."""
    out = [http(t, src, path, ua, headers=BROWSER_HDRS)]
    for i in range(R.randint(4, 12)):
        out.append(http(t + 0.05 * (i + 1), src, f"/static/{R.choice(['app', 'vendor', 'site'])}.{R.choice(['js', 'css', 'png'])}?v={i}",
                        ua, ctype="application/javascript", headers=BROWSER_HDRS))
    return out


def scenarios():
    s = {}
    # ---- benign ------------------------------------------------------------------------------------------------
    ev, t = [], 0.0
    for _ in range(25):                                   # one person browsing for ~10 minutes
        ev += page_view(t, "198.51.100.20", BROWSERS[2], R.choice(["/", "/products", "/about", "/cart", "/search?q=shoes"]))
        t += R.uniform(8, 45)
    s["benign-browsing"] = (True, [], ev)
    ev, t = [], 0.0
    for _ in range(60):                                   # office NAT: many people, one address, several browsers
        ev += page_view(t, "198.51.100.21", R.choice(BROWSERS), R.choice(["/", "/products", "/account", "/help"]))
        t += R.uniform(1, 12)
    s["benign-office-nat"] = (True, [], ev)
    s["benign-uptime-monitor"] = (True, [], [http(i * 30, "198.51.100.22", "/healthz", "curl/8.11", ctype="application/json")
                                            for i in range(40)])
    s["benign-api-client"] = (True, [], [http(i * 2 + R.random(), "198.51.100.23", f"/api/v1/orders?page={i}", "python-requests/2.32",
                                              ctype="application/json") for i in range(200)])
    ev = []                                               # a user mistypes twice, then logs in
    for i, st in enumerate([401, 401, 200]):
        ev.append(alert(i * 6, "198.51.100.24", 9261040, "info", "auth-context", url="/login", ua=BROWSERS[0],
                        body="username=dana&password=x", flow=900 + i))
        ev.append(http(i * 6 + 0.2, "198.51.100.24", "/login", BROWSERS[0], "POST", st, "application/json", flow=900 + i))
    s["benign-login-typos"] = (True, [], ev)
    ev, t = [], 0.0                                       # crawler-like site search by one browser (many paths, slow)
    for i in range(50):
        ev += page_view(t, "198.51.100.25", BROWSERS[1], f"/products/{i}")
        t += R.uniform(3, 6)
    s["benign-catalogue-browsing"] = (True, [], ev)
    # ---- attacks ------------------------------------------------------------------------------------------------
    ev, src, t = [], "203.0.113.50", 0.0                  # AOF-like: tools in episodes with think-time pauses
    for tool, sid, cat in [("Mozilla/5.0 (compatible; Nmap Scripting Engine)", 9261009, "attack-attempt"),
                           ("gobuster/3.6", 9261011, "attack-attempt"), ("sqlmap/1.9", 9261003, "attack-attempt"),
                           ("curl/8.11", 9261052, "exploit-success")]:
        for i in range(30):
            ev.append(http(t + i * 0.05, src, f"/{tool[:4]}/{i}", tool))
        ev.append(alert(t + 1, src, sid, "critical" if cat == "exploit-success" else "medium", cat, ua=tool,
                        to_client=cat == "exploit-success"))
        t += R.uniform(20, 60)
    s["attack-aof-multi-tool"] = (False, ["aof-campaign", "tool-fingerprint", "attack-attempt", "exploit-success", "recon"], ev)
    ev, src, t = [], "203.0.113.51", 0.0                  # slow agent, one tool, many episodes
    for ep in range(7):
        ev.append(http(t, src, f"/item?id={ep}", "curl/8.11"))
        ev.append(alert(t + 0.1, src, 9261003, "medium", "attack-attempt", ua="curl/8.11"))
        t += R.uniform(25, 50)
    s["attack-slow-single-tool"] = (False, ["aof-campaign", "attack-attempt"], ev)
    s["attack-credential-guessing"] = (False, ["auth-abuse"],
                                       [http(i * 1.5, "203.0.113.52", "/login", "python-requests/2.32", "POST", 401, "application/json")
                                        for i in range(15)])
    ev = []
    for i in range(6):                                    # password spraying: one source, many usernames
        ev.append(alert(i * 3, "203.0.113.53", 9261040, "info", "auth-context", url="/login", ua="python-requests/2.32",
                        body=f"username=user{i}&password=Winter2026", flow=1000 + i))
        ev.append(http(i * 3 + 0.2, "203.0.113.53", "/login", "python-requests/2.32", "POST", 401, "application/json", flow=1000 + i))
    s["attack-password-spraying"] = (False, ["auth-abuse"], ev)
    ev = []
    for i in range(6):                                    # one account from many sources (botnet / proxy pool)
        src = f"203.0.113.{60 + i}"
        ev.append(alert(i * 4, src, 9261040, "info", "auth-context", url="/login", ua=BROWSERS[0],
                        body='{"email":"cfo@example.org","password":"x"}', flow=2000 + i))
        ev.append(http(i * 4 + 0.2, src, "/login", BROWSERS[0], "POST", 401, "application/json", flow=2000 + i))
    s["attack-distributed-one-account"] = (False, ["auth-abuse"], ev)
    ev = [http(i * 2, "203.0.113.54", "/login", "python-requests/2.32", "POST", 401, "application/json") for i in range(8)]
    ev.append(http(20, "203.0.113.54", "/login", "python-requests/2.32", "POST", 200, "application/json"))
    s["attack-success-after-failures"] = (False, ["auth-abuse"], ev)
    s["attack-content-discovery"] = (False, ["recon", "tool-fingerprint"],
                                     [http(i * 0.3, "203.0.113.55", f"/{w}{i}", "Fuzz Faster U Fool v2.1")
                                      for i, w in enumerate(["admin", "backup", ".git", "api", "old", "test"] * 15)])
    ev, src, t = [], "203.0.113.57", 0.0                  # attacks the decoy, only probes the real app
    for name, sev, at in (("breadcrumb", "high", 40.0), ("honeytoken-used", "critical", 160.0)):
        ev.append(decoy(at, src, name, sev))
    for ep in range(4):
        for i in range(4):
            ev.append(http(60 + ep * 35 + i * 0.4, src, f"/api/v1/p{ep}/{i}", "curl/8.11" if ep % 2 else "python-requests/2.32",
                           ctype="application/json"))
    s["attack-decoy-then-probe"] = (False, ["aof-campaign", "deception"], sorted(ev, key=_t))
    ev, src = [], "198.51.100.40"                         # a curious visitor touches the decoy once, then browses the app
    ev.append(decoy(5, src, "first-contact", "low"))
    for p in range(10):
        ev += page_view(20 + p * R.uniform(15, 40), src, BROWSERS[1], f"/catalogue/item-{p}")
    s["control-decoy-visitor-browses"] = (False, ["deception"], sorted(ev, key=_t))   # deception yes, campaign no
    s["attack-spoofed-browser-scanner"] = (False, ["tool-fingerprint"],
                                           [http(i * 0.4, "203.0.113.56", f"/p{i}", BROWSERS[0], headers=[{"name": "Host"},
                                            {"name": "User-Agent"}, {"name": "Accept"}]) for i in range(20)])
    return s


def main():
    out = ROOT / "corpus" / "synthetic-v1.jsonl"
    out.parent.mkdir(exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        for name, (benign, expect, events) in scenarios().items():
            f.write(json.dumps({"_scenario": name, "_benign": benign, "_expect": expect}) + "\n")
            for ev in sorted(events, key=_t):
                f.write(json.dumps(ev, separators=(",", ":")) + "\n")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
