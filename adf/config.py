"""TOML config with ${ENV_VAR} placeholders.

Secrets (webhook URLs, tokens, SMTP passwords) never live in the TOML: write ${NAME} and supply NAME through the
environment (systemd EnvironmentFile). A disabled channel is never expanded, so unset placeholders there are fine.
"""
from __future__ import annotations

import ipaddress
import os
import re
import tomllib

from .accesslog import FORMATS

PLACEHOLDER = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


class ConfigError(Exception):
    pass


class Unresolved(ConfigError):
    def __init__(self, names):
        self.names = sorted(set(names))
        super().__init__("unset placeholder(s): " + ", ".join(self.names))


def placeholders(obj) -> set:
    if isinstance(obj, str):
        return set(PLACEHOLDER.findall(obj))
    if isinstance(obj, dict):
        return set().union(*(placeholders(v) for v in obj.values())) if obj else set()
    if isinstance(obj, list):
        return set().union(*(placeholders(v) for v in obj)) if obj else set()
    return set()


def expand(obj, env=None):
    """Return a copy with ${NAME} replaced from env; raise Unresolved listing every missing/empty name."""
    env = os.environ if env is None else env
    missing = [n for n in placeholders(obj) if not env.get(n)]
    if missing:
        raise Unresolved(missing)

    def sub(o):
        if isinstance(o, str):
            return PLACEHOLDER.sub(lambda m: env[m.group(1)], o)
        if isinstance(o, dict):
            return {k: sub(v) for k, v in o.items()}
        if isinstance(o, list):
            return [sub(v) for v in o]
        return o
    return sub(obj)


DEFAULTS = {
    # heartbeat_s: alert if the sensor sends nothing for this long (0 = off); resume: restore checkpoint.json on start
    "engine": {"state_dir": "/var/lib/adf", "eve_path": "/var/log/adf-suricata/eve.json", "start_at": "end",
               "tick_s": 1.0, "heartbeat_s": 600, "resume": False},
    # asset_ifaces empty = every sensor interface faces the assets (single-NIC sensor)
    "sensor": {"asset_ifaces": [], "groundtruth_ifaces": [], "llm_port": 11434, "trusted_proxies": []},
    "policy": {},
    "detect": {},
    "llm": {"enabled": False},
    # adf-honeypot event file (adfhp.event/v1 JSONL); empty = no honeypot input
    "honeypot": {"events_path": "", "start_at": "end"},
}


def load(path: str) -> dict:
    with open(path, "rb") as f:
        return normalize(tomllib.load(f))


def loads(text: str) -> dict:
    return normalize(tomllib.loads(text))


def normalize(cfg: dict) -> dict:
    """Fill defaults per section and validate the parts every command relies on."""
    for section, values in DEFAULTS.items():
        merged = dict(values)
        merged.update(cfg.get(section, {}))
        cfg[section] = merged
    names = [c.get("name") for c in cfg.get("notify", [])]
    if any(not n for n in names):
        raise ConfigError("every [[notify]] channel needs a name")
    if len(names) != len(set(names)):
        raise ConfigError("[[notify]] channel names must be unique")
    for a in cfg.get("asset", []):
        if not a.get("name") or not a.get("ip"):
            raise ConfigError("every [[asset]] needs name and ip")
    for c in cfg["sensor"]["trusted_proxies"]:
        try:
            ipaddress.ip_network(c, strict=False)
        except ValueError:
            raise ConfigError(f"[sensor] trusted_proxies: not a network: {c!r}") from None
    assets = {a["name"] for a in cfg.get("asset", [])}
    seen = set()
    for al in cfg.get("access_log", []):
        if not al.get("name") or not al.get("path"):
            raise ConfigError("every [[access_log]] needs name and path")
        if al["name"] in seen:
            raise ConfigError("[[access_log]] names must be unique")
        seen.add(al["name"])
        if al.get("format", "nginx-json") not in FORMATS:
            raise ConfigError(f"[[access_log]] {al['name']}: format must be one of {', '.join(FORMATS)}")
        if al.get("asset") not in assets:
            raise ConfigError(f"[[access_log]] {al['name']}: asset must name an [[asset]]")
    return cfg
