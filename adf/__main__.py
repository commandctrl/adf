"""ADF command line.

  adf run          -c CONFIG [--from-start]          follow Suricata eve.json (+ honeypot events) and notify
  adf check-config -c CONFIG                          validate; list channels and placeholder status (never values)
  adf test-notify  -c CONFIG [--channel NAME]         send a synthetic test alert through ready channels
  adf replay       -c CONFIG FILE [--no-notify]       process a saved eve.json / honeypot JSONL with event-time clock
  adf score        -c CONFIG --since UTC [--until UTC] time-to-detect + alert mix for one test run
  adf sink         --out PATH [--port 9099]           loopback webhook receiver for tests
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading

from . import __version__
from .config import ConfigError, load
from .engine import Engine, build_alert, describe_error
from .model import iso, parse_ts, utcnow
from .notify import build_channels
from .policy import Decision
from .score import score
from .sources import EveFollower, Merged, replay


class EventClock:
    def __init__(self):
        self.now = utcnow()

    def __call__(self):
        return self.now


def _advisor(cfg):
    if not cfg["llm"].get("enabled"):
        return None
    from .llm import OllamaAdvisor
    return OllamaAdvisor(cfg)


def cmd_check(cfg, args):
    channels, report = build_channels(cfg)
    print(json.dumps({"version": __version__, "assets": cfg.get("asset", []), "source_labels": len(cfg.get("source_label", [])),
                      "sensor": cfg["sensor"], "eve_path": cfg["engine"]["eve_path"], "honeypot": cfg["honeypot"],
                      "llm": {k: cfg["llm"].get(k) for k in ("enabled", "model", "url", "min_severity")},
                      "policy": cfg["policy"], "channels": report}, indent=1))
    return 0 if all(not r["status"].startswith("error") for r in report) else 2


def cmd_test_notify(cfg, args):
    channels, report = build_channels(cfg)
    now = utcnow()
    d = Decision("notify", "operator test", "new", "adf-test-" + now.strftime("%Y%m%dT%H%M%SZ"))
    f = {"severity": "info", "category": "test", "title": "ADF test notification - no action needed", "basis": "measured",
         "asset": {"name": "test"}, "source": {"ip": "-", "label": "operator"}, "first_utc": iso(now), "last_utc": iso(now),
         "count": 1, "detections": [], "evidence": [], "features": {}, "recommended": []}
    alert = build_alert(f, d, now)
    rc = 0
    for ch in channels:
        if args.channel and ch.name != args.channel:
            continue
        try:
            ch.send(alert)
            print(f"{ch.name}: ok")
        except Exception as e:  # noqa: BLE001
            rc = 1
            print(f"{ch.name}: FAILED {describe_error(e)}")
    for r in report:
        if r["status"] != "ready" and (not args.channel or r["name"] == args.channel):
            print(f"{r['name']}: {r['status']}")
    return rc


def cmd_replay(cfg, args):
    channels, report = ([], []) if args.no_notify else build_channels(cfg)
    clock = EventClock()
    eng = Engine(cfg, channels, advisor=None if args.no_notify else _advisor(cfg), clock=clock, sync=True)
    n = 0
    for ev in replay(args.eve):
        ts = ev.get("timestamp") or (ev["utc"].replace("Z", "+0000") if isinstance(ev.get("utc"), str) else None)
        clock.now = parse_ts(ts)
        eng.stats["events"] += 1
        n += len(eng.process(ev))
    eng.close(report)
    print(json.dumps({"events": eng.stats["events"], "alerts": n, "stats": dict(eng.stats)}, indent=1))
    return 0


def cmd_run(cfg, args):
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(levelname)s %(name)s: %(message)s")
    channels, report = build_channels(cfg)
    for r in report:
        logging.getLogger("adf").info("channel %s (%s): %s", r["name"], r["type"], r["status"])
    follower = EveFollower(cfg["engine"]["eve_path"], from_start=args.from_start or cfg["engine"]["start_at"] == "begin")
    hp = cfg["honeypot"]
    if hp.get("events_path"):
        follower = Merged(follower, EveFollower(hp["events_path"], from_start=args.from_start or hp.get("start_at") == "begin"))
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: follower.stop())
    eng = Engine(cfg, channels, advisor=_advisor(cfg))
    eng.run(follower, report)
    return 0


def cmd_score(cfg, args):
    res = score(cfg["engine"]["state_dir"], args.since, args.until)
    print(json.dumps(res, indent=1))
    return 0


def cmd_sink(args):
    from .sink import make_server
    secret = os.environ.get(args.secret_env, "") if args.secret_env else ""
    srv = make_server(args.bind, args.port, args.out, secret)
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=srv.shutdown, daemon=True).start())
    print(f"adf sink listening {args.bind}:{args.port} -> {args.out} (signature check: {'on' if secret else 'off'})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="adf", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("run", "check-config", "test-notify", "replay", "score"):
        p = sub.add_parser(name)
        p.add_argument("-c", "--config", required=True)
        if name == "run":
            p.add_argument("--from-start", action="store_true")
        if name == "test-notify":
            p.add_argument("--channel")
        if name == "replay":
            p.add_argument("eve")
            p.add_argument("--no-notify", action="store_true")
        if name == "score":
            p.add_argument("--since", required=True)
            p.add_argument("--until")
    s = sub.add_parser("sink")
    s.add_argument("--bind", default="127.0.0.1")
    s.add_argument("--port", type=int, default=9099)
    s.add_argument("--out", required=True)
    s.add_argument("--secret-env", default="ADF_SINK_SECRET")
    args = ap.parse_args(argv)
    if args.cmd == "sink":
        return cmd_sink(args)
    try:
        cfg = load(args.config)
    except (OSError, ConfigError, ValueError) as e:
        print(f"config error: {e}", file=sys.stderr)
        return 2
    return {"run": cmd_run, "check-config": cmd_check, "test-notify": cmd_test_notify, "replay": cmd_replay,
            "score": cmd_score}[args.cmd](cfg, args)


if __name__ == "__main__":
    sys.exit(main())
