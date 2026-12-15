"""ADF command line.

  adf run          -c CONFIG [--from-start] [--resume]  follow eve.json, honeypot events, access and cloud logs; notify
                                                      (--resume: restore checkpoint.json: state + read positions)
  adf check-config -c CONFIG                          validate; list channels and placeholder status (never values)
  adf test-notify  -c CONFIG [--channel NAME]         send a synthetic test alert through ready channels
  adf replay       -c CONFIG FILE [--no-notify] [--access-log NAME | --cloud-log NAME]
                                                      process a saved eve.json / honeypot JSONL / access or cloud
                                                      log (event-time clock)
  adf score        -c CONFIG --since UTC [--until UTC] time-to-detect + alert mix for one test run
  adf sink         --out PATH [--port 9099]           loopback webhook receiver for tests
  adf eval         [-c CONFIG] [CORPUS.jsonl ...]       precision / recall on labelled replay corpora
                                                      (default: corpus/*.jsonl with corpus/corpus.toml)
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading
from pathlib import Path

from . import __version__
from .config import ConfigError, load
from .engine import Engine, build_alert, describe_error
from .model import iso, parse_ts, utcnow
from .notify import build_channels
from .policy import Decision
from .score import score
from .accesslog import Normalizer
from .cloudlog import CloudNormalizer
from .sources import STREAMS, EveFollower, GlobFollower, Merged, Unwrap, is_glob, replay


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
                      "access_logs": [{k: al.get(k) for k in ("name", "format", "asset", "path", "wrap", "hosts", "alerts_only")
                                       if k in al} for al in cfg.get("access_log", [])],
                      "cloud_logs": [{k: cl.get(k) for k in ("name", "format", "account", "path", "read", "expected_sources")
                                      if k in cl} for cl in cfg.get("cloud_log", [])],
                      "heartbeat_s": cfg["engine"]["heartbeat_s"], "resume": cfg["engine"]["resume"],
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


def _normalizer(cfg, name):
    spec = next((a for a in cfg.get("access_log", []) if a["name"] == name), None)
    if spec is None:
        raise ConfigError(f"no [[access_log]] named {name!r}")
    assets = {a["name"]: a for a in cfg.get("asset", [])}
    return spec, Normalizer(spec, assets[spec["asset"]], assets)


def _wrap(spec):
    """-> (wrap kind or None, streams) of an [[access_log]] entry."""
    w = spec.get("wrap", "none")
    return (None if w == "none" else w), tuple(spec.get("streams", STREAMS))


def _access_follower(spec, norm, from_start, resume):
    wrap, streams = _wrap(spec)
    if is_glob(spec["path"]) or spec["path"].endswith(".gz"):
        return GlobFollower(spec["path"], parse="text", transform=norm, from_start=from_start, resume=resume,
                            wrap=wrap, streams=streams, rescan_s=float(spec.get("rescan_s", 5)),
                            max_gz_bytes=int(spec.get("max_gz_mb", 1024) * 1024 * 1024),
                            max_open=int(spec.get("max_open", 256)))
    return EveFollower(spec["path"], parse="text", transform=norm, from_start=from_start, resume=resume,
                       unwrap=Unwrap(wrap, streams) if wrap else None)


def _cloud_spec(cfg, name):
    spec = next((c for c in cfg.get("cloud_log", []) if c["name"] == name), None)
    if spec is None:
        raise ConfigError(f"no [[cloud_log]] named {name!r}")
    return spec


def _cloud_documents(spec) -> bool:
    """CloudTrail's S3 delivery is one JSON document per file; everything else is one record per line."""
    return spec.get("read", "documents" if spec.get("format", "cloudtrail") == "cloudtrail" else "lines") == "documents"


def _cloud_follower(spec, from_start, resume):
    norm, docs = CloudNormalizer(spec), _cloud_documents(spec)
    if docs or is_glob(spec["path"]) or spec["path"].endswith(".gz"):
        return GlobFollower(spec["path"], parse="text", transform=norm, from_start=from_start, resume=resume,
                            documents=docs, rescan_s=float(spec.get("rescan_s", 5)),
                            max_gz_bytes=int(spec.get("max_gz_mb", 1024) * 1024 * 1024),
                            max_open=int(spec.get("max_open", 256)))
    return EveFollower(spec["path"], parse="text", transform=norm, from_start=from_start, resume=resume)


def cmd_replay(cfg, args):
    channels, report = ([], []) if args.no_notify else build_channels(cfg)
    clock = EventClock()
    eng = Engine(cfg, channels, advisor=None if args.no_notify else _advisor(cfg), clock=clock, sync=True)
    n = 0
    parse, transform, wrap, streams, docs = "json", None, None, STREAMS, False
    if args.access_log:
        spec, transform = _normalizer(cfg, args.access_log)
        parse = "text"
        wrap, streams = _wrap(spec)
    elif args.cloud_log:
        spec = _cloud_spec(cfg, args.cloud_log)
        parse, transform, docs = "text", CloudNormalizer(spec), _cloud_documents(spec)
    for ev in replay(args.eve, parse, transform, wrap, streams, documents=docs):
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
    eng = Engine(cfg, channels, advisor=_advisor(cfg))
    cp = eng.load_checkpoint() if (args.resume or cfg["engine"].get("resume")) else None
    pos = (cp or {}).get("positions", {})
    followers = {}
    if cfg["engine"].get("eve_path"):
        followers["eve"] = EveFollower(cfg["engine"]["eve_path"], from_start=args.from_start or cfg["engine"]["start_at"] == "begin",
                                       resume=pos.get("eve"))
    hp = cfg["honeypot"]
    if hp.get("events_path"):
        followers["honeypot"] = EveFollower(hp["events_path"], from_start=args.from_start or hp.get("start_at") == "begin",
                                            resume=pos.get("honeypot"))
    for al in cfg.get("access_log", []):
        _, norm = _normalizer(cfg, al["name"])
        followers[f"access:{al['name']}"] = _access_follower(al, norm, args.from_start or al.get("start_at") == "begin",
                                                             pos.get(f"access:{al['name']}"))
    for cl in cfg.get("cloud_log", []):
        followers[f"cloud:{cl['name']}"] = _cloud_follower(cl, args.from_start or cl.get("start_at") == "begin",
                                                           pos.get(f"cloud:{cl['name']}"))
    if not followers:
        print("nothing to read: set [engine] eve_path, [honeypot] events_path, an [[access_log]] or a [[cloud_log]]",
              file=sys.stderr)
        return 2
    eng.followers = followers
    merged = Merged(*followers.values())
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: merged.stop())
    eng.run(merged, report)
    return 0


def cmd_score(cfg, args):
    res = score(cfg["engine"]["state_dir"], args.since, args.until)
    print(json.dumps(res, indent=1))
    return 0


def cmd_eval(args):
    from .evaluate import default_corpus, evaluate
    root = Path(__file__).resolve().parents[1]
    cfg = load(args.config or str(root / "corpus" / "corpus.toml"))
    res = evaluate(cfg, args.files or default_corpus())
    print(json.dumps(res if args.json else {k: v for k, v in res.items() if k != "results"}, indent=1))
    bad = [r["scenario"] for r in res["results"] if not r["ok"]]
    if bad:
        print("scenarios not as labelled: " + ", ".join(bad), file=sys.stderr)
    return 1 if bad else 0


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
            p.add_argument("--resume", action="store_true")
        if name == "test-notify":
            p.add_argument("--channel")
        if name == "replay":
            p.add_argument("eve")
            p.add_argument("--no-notify", action="store_true")
            g = p.add_mutually_exclusive_group()
            g.add_argument("--access-log", metavar="NAME", help="read FILE as the [[access_log]] NAME's format")
            g.add_argument("--cloud-log", metavar="NAME", help="read FILE as the [[cloud_log]] NAME's format")
        if name == "score":
            p.add_argument("--since", required=True)
            p.add_argument("--until")
    e = sub.add_parser("eval")
    e.add_argument("-c", "--config")
    e.add_argument("files", nargs="*")
    e.add_argument("--json", action="store_true", help="include per-scenario results")
    s = sub.add_parser("sink")
    s.add_argument("--bind", default="127.0.0.1")
    s.add_argument("--port", type=int, default=9099)
    s.add_argument("--out", required=True)
    s.add_argument("--secret-env", default="ADF_SINK_SECRET")
    args = ap.parse_args(argv)
    if args.cmd == "sink":
        return cmd_sink(args)
    if args.cmd == "eval":
        return cmd_eval(args)
    try:
        cfg = load(args.config)
    except (OSError, ConfigError, ValueError) as e:
        print(f"config error: {e}", file=sys.stderr)
        return 2
    return {"run": cmd_run, "check-config": cmd_check, "test-notify": cmd_test_notify, "replay": cmd_replay,
            "score": cmd_score}[args.cmd](cfg, args)


if __name__ == "__main__":
    sys.exit(main())
