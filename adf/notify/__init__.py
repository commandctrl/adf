"""Pluggable IR notification.

Each [[notify]] entry in the config picks an adapter with type = "...":
  file, stdout                      local (keep working while the kill switch is active)
  webhook                           canonical alert JSON, optional HMAC signature (X-ADF-Signature)
  slack, teams                      chat incoming webhooks (escaped, defanged text)
  email                             SMTP with STARTTLS/SSL
  pagerduty                         Events API v2 (dedup_key = alert id, so updates join the incident)
  syslog                            RFC 5424 over UDP/TCP (forward with your own TLS relay)
  ticket                            system = "jira" | "servicenow" (creates on new alerts only)
  command                           runs a program (no shell) with the alert JSON on stdin
  custom                            class = "your.module:YourChannel" (subclass of Channel; trusted config only)
Every value may use ${ENV_VAR} placeholders; secrets belong in the environment file, not in the TOML.
"""
from __future__ import annotations

import importlib

from ..config import ConfigError, Unresolved, expand, placeholders
from ..model import SEVERITIES, sev_rank

REGISTRY: dict = {}


def adapter(name: str):
    def deco(cls):
        REGISTRY[name] = cls
        cls.type_name = name
        return cls
    return deco


class Channel:
    local = False
    type_name = "?"
    default_alert_types = ("new", "update", "reminder")

    def __init__(self, name: str, spec: dict):
        self.name = name
        self.min_severity = spec.get("min_severity", "low")
        if self.min_severity not in SEVERITIES:
            raise ConfigError(f"{name}: unknown min_severity")
        self.categories = set(spec.get("categories", []))
        self.alert_types = set(spec.get("alert_types", self.default_alert_types))
        self.timeout = float(spec.get("timeout_s", 10))
        self.retries = int(spec.get("retries", 2))
        # false = this channel gets the alert without its evidence (request lines/bodies), e.g. a wide chat channel
        self.include_evidence = bool(spec.get("include_evidence", True))

    def accepts(self, alert: dict) -> bool:
        if alert.get("category") == "test":
            return True
        if alert.get("type") not in self.alert_types:
            return False
        if sev_rank(alert.get("severity")) < sev_rank(self.min_severity):
            return False
        return not self.categories or alert.get("category") in self.categories

    def send(self, alert: dict) -> None:
        """Deliver or raise. Never put secrets (URLs, tokens) in exception messages."""
        raise NotImplementedError


def _load_custom(path: str):
    mod, _, cls = path.partition(":")
    if not mod or not cls:
        raise ConfigError("custom channel needs class = \"module:Class\"")
    obj = getattr(importlib.import_module(mod), cls)
    if not (isinstance(obj, type) and issubclass(obj, Channel)):
        raise ConfigError(f"{path} is not a Channel subclass")
    return obj


def build_channels(cfg: dict, env=None) -> tuple:
    """-> (ready channels, per-channel report). The report names placeholders, never their values."""
    from . import builtin  # noqa: F401  (registers the built-in adapters)
    channels, report = [], []
    for raw in cfg.get("notify", []):
        entry = {"name": raw["name"], "type": raw.get("type", "?"), "enabled": bool(raw.get("enabled", False)),
                 "placeholders": sorted(placeholders(raw))}
        if not entry["enabled"]:
            entry["status"] = "disabled"
            report.append(entry)
            continue
        try:
            spec = expand(raw, env)
            cls = _load_custom(spec.get("class", "")) if entry["type"] == "custom" else REGISTRY.get(entry["type"])
            if cls is None:
                raise ConfigError(f"unknown channel type {entry['type']!r}")
            channels.append(cls(raw["name"], spec))
            entry["status"] = "ready"
        except Unresolved as e:
            entry["status"] = "error: unset placeholder(s) " + ", ".join(e.names)
        except (ConfigError, ImportError, AttributeError, KeyError, ValueError, TypeError) as e:
            entry["status"] = f"error: {type(e).__name__}: {e}"
        report.append(entry)
    return channels, report
