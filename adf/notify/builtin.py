"""Built-in notification adapters. Vendor payload formats follow the vendors' public API docs; only file, stdout,
webhook, command and syslog are exercised end-to-end in the test range (it has no internet and no vendor accounts)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import smtplib
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from email.message import EmailMessage

from .. import USER_AGENT
from ..config import ConfigError
from ..model import clip, defang
from . import Channel, adapter

PD_SEVERITY = {"critical": "critical", "high": "error", "medium": "warning", "low": "info", "info": "info"}
SYSLOG_SEVERITY = {"critical": 2, "high": 3, "medium": 4, "low": 5, "info": 6}
SNOW_URGENCY = {"critical": "1", "high": "1", "medium": "2", "low": "3", "info": "3"}


# ---- helpers -------------------------------------------------------------------------------------------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # urllib raises HTTPError for the 3xx: auth headers never follow a redirect


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_url(name: str, url: str, allow_http: bool = False) -> str:
    u = urllib.parse.urlsplit(url or "")
    if u.scheme == "https" and u.hostname:
        return url
    if u.scheme == "http" and u.hostname and allow_http:
        return url
    raise ConfigError(f"{name}: url must be https:// (plain http only with allow_http = true)")


def post_json(url: str, payload, headers=None, timeout=10.0, ca_file=None, proxy=None) -> int:
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    handlers = [_NoRedirect(), urllib.request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {})]
    if url.startswith("https://"):
        handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca_file)))
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": USER_AGENT, **(headers or {})})
    with urllib.request.build_opener(*handlers).open(req, timeout=timeout) as r:
        r.read(65536)
        return r.status


def headline(a: dict) -> str:
    return defang(clip(f"[ADF][{a['severity'].upper()}][{a['type']}] {a['title']}", 300))


def human_lines(a: dict) -> list:
    lines = [f"id={a['id']} category={a['category']} basis={a['basis']} count={a['count']}",
             f"asset={a['asset'].get('name')} ({a['asset'].get('ip')})  source={a['source'].get('ip')} [{a['source'].get('label')}]",
             f"first={a['first_utc']} last={a['last_utc']} (UTC)"]
    lines += [f"rule {d['rule']} x{d['count']}: {d['msg']}" for d in a.get("detections", [])[:5]]
    lines += ["evidence: " + " ".join(f"{k}={v}" for k, v in e.items()) for e in a.get("evidence", [])[-3:]]
    if a.get("features"):
        lines.append("features: " + json.dumps(a["features"], sort_keys=True)[:400])
    lines += ["next: " + r for r in a.get("recommended", [])[:3]]
    adv = a.get("llm_advisory")
    if adv and adv.get("summary"):
        lines.append(f"LLM advisory (untrusted, {adv.get('model')}): {adv['summary']}")
    if a.get("suppressed_before"):
        lines.append(f"({a['suppressed_before']} alert(s) suppressed by the rate cap before this one)")
    return [defang(clip(x, 1000)) for x in lines]  # re-sanitise: never trust that evidence was clipped upstream


class _HttpChannel(Channel):
    def __init__(self, name, spec):
        super().__init__(name, spec)
        self.allow_http = bool(spec.get("allow_http", False))
        self.ca_file = spec.get("ca_file") or None
        self.proxy = spec.get("proxy") or None

    def _post(self, url, payload, headers=None):
        post_json(url, payload, headers, self.timeout, self.ca_file, self.proxy)


# ---- local -----------------------------------------------------------------------------------------------------
@adapter("file")
class FileChannel(Channel):
    local = True
    _lock = threading.Lock()

    def __init__(self, name, spec):
        super().__init__(name, spec)
        self.path = spec.get("path") or ""
        if not self.path:
            raise ConfigError(f"{name}: path required")

    def send(self, alert):
        line = (json.dumps(alert, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
        with self._lock:
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
            try:
                os.write(fd, line)
            finally:
                os.close(fd)


@adapter("stdout")
class StdoutChannel(Channel):
    local = True

    def send(self, alert):
        print(headline(alert), "|", " | ".join(human_lines(alert)[:2]), flush=True, file=sys.stdout)


# ---- generic machine-readable ------------------------------------------------------------------------------------
@adapter("webhook")
class Webhook(_HttpChannel):
    def __init__(self, name, spec):
        super().__init__(name, spec)
        self.url = check_url(name, spec.get("url"), self.allow_http)
        self.headers = {str(k): str(v) for k, v in (spec.get("headers") or {}).items()}
        self.secret = spec.get("secret") or ""

    def send(self, alert):
        body = json.dumps(alert, ensure_ascii=False, separators=(",", ":")).encode()
        headers = dict(self.headers)
        if self.secret:
            ts = str(int(time.time()))
            sig = hmac.new(self.secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
            headers.update({"X-ADF-Timestamp": ts, "X-ADF-Signature": "sha256=" + sig})
        self._post(self.url, body, headers)


@adapter("command")
class Command(Channel):
    def __init__(self, name, spec):
        super().__init__(name, spec)
        self.argv = spec.get("argv")
        if not (isinstance(self.argv, list) and self.argv and all(isinstance(x, str) for x in self.argv)):
            raise ConfigError(f"{name}: argv must be a non-empty list of strings (no shell)")
        self.env = {str(k): str(v) for k, v in (spec.get("env") or {}).items()}  # secrets here, not in argv

    def send(self, alert):
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "ADF_ALERT_ID": alert["id"], "ADF_SEVERITY": alert["severity"],
               "ADF_CATEGORY": alert["category"], **self.env}
        if os.name == "nt":  # without these, Windows processes misbehave (e.g. create a literal "%SystemDrive%" dir in cwd)
            env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", r"C:\Windows")
            env["SystemDrive"] = os.environ.get("SystemDrive", "C:")
        r = subprocess.run(self.argv, input=json.dumps(alert).encode(), capture_output=True, timeout=self.timeout,
                           env=env, check=False)
        if r.returncode != 0:
            raise RuntimeError(f"command exited {r.returncode}")


@adapter("syslog")
class Syslog(Channel):
    def __init__(self, name, spec):
        super().__init__(name, spec)
        self.host = spec.get("host") or ""
        self.port = int(spec.get("port", 514))
        self.protocol = spec.get("protocol", "udp")
        self.facility = int(spec.get("facility", 20))  # local4
        if not self.host or self.protocol not in ("udp", "tcp"):
            raise ConfigError(f"{name}: host and protocol udp|tcp required")

    def send(self, alert):
        pri = self.facility * 8 + SYSLOG_SEVERITY.get(alert["severity"], 6)
        msgid = re.sub(r"[^A-Za-z0-9._-]", "_", alert["category"])[:32]
        data = (f"<{pri}>1 {alert['created_utc']} {socket.gethostname()} adf - {msgid} - "
                + json.dumps(alert, separators=(",", ":"))).encode()
        if self.protocol == "udp":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.sendto(data[:65000], (self.host, self.port))
        else:
            with socket.create_connection((self.host, self.port), timeout=self.timeout) as s:
                s.sendall(str(len(data)).encode() + b" " + data)  # RFC 6587 octet counting


# ---- chat / paging / ticketing -------------------------------------------------------------------------------------
def _slack_escape(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("`", "'")


@adapter("slack")
class Slack(_HttpChannel):
    def __init__(self, name, spec):
        super().__init__(name, spec)
        self.url = check_url(name, spec.get("url"), self.allow_http)

    def send(self, alert):
        text = f"*{_slack_escape(headline(alert))}*\n```" + _slack_escape("\n".join(human_lines(alert))) + "```"
        self._post(self.url, {"text": text, "unfurl_links": False, "unfurl_media": False})


def _teams_text(s: str) -> str:
    return s.replace("](", "] (").replace("<", "&lt;").replace(">", "&gt;")


@adapter("teams")
class Teams(_HttpChannel):
    """Teams Workflows 'post to a channel when a webhook request is received' (Adaptive Card 1.4)."""

    def __init__(self, name, spec):
        super().__init__(name, spec)
        self.url = check_url(name, spec.get("url"), self.allow_http)

    def send(self, alert):
        body = [{"type": "TextBlock", "text": _teams_text(headline(alert)), "weight": "Bolder", "wrap": True}]
        body += [{"type": "TextBlock", "text": _teams_text(x), "wrap": True, "fontType": "Monospace", "spacing": "None"}
                 for x in human_lines(alert)]
        card = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                "version": "1.4", "body": body}
        self._post(self.url, {"type": "message", "attachments": [
            {"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}]})


@adapter("pagerduty")
class PagerDuty(_HttpChannel):
    def __init__(self, name, spec):
        super().__init__(name, spec)
        self.url = check_url(name, spec.get("url", "https://events.pagerduty.com/v2/enqueue"), self.allow_http)
        self.routing_key = spec.get("routing_key") or ""
        if not self.routing_key:
            raise ConfigError(f"{name}: routing_key required")

    def send(self, alert):
        details = {k: alert[k] for k in ("id", "category", "basis", "asset", "source", "count", "first_utc", "last_utc")}
        details["lines"] = human_lines(alert)
        self._post(self.url, {"routing_key": self.routing_key, "event_action": "trigger", "dedup_key": alert["id"],
                              "payload": {"summary": headline(alert)[:1000], "source": f"adf:{alert['asset'].get('name')}",
                                          "severity": PD_SEVERITY.get(alert["severity"], "info"),
                                          "timestamp": alert["created_utc"], "component": alert["asset"].get("name"),
                                          "group": "adf", "class": alert["category"], "custom_details": details}})


@adapter("email")
class Email(Channel):
    def __init__(self, name, spec):
        super().__init__(name, spec)
        self.host = spec.get("smtp_host") or ""
        self.port = int(spec.get("smtp_port", 587))
        self.tls = spec.get("tls", "starttls")
        self.user, self.password = spec.get("username") or "", spec.get("password") or ""
        self.sender = spec.get("from") or ""
        self.to = spec.get("to") or []
        self.ca_file = spec.get("ca_file") or None
        if not (self.host and self.sender and isinstance(self.to, list) and self.to):
            raise ConfigError(f"{name}: smtp_host, from and to[] required")
        if self.tls not in ("starttls", "ssl") and not (self.tls == "none" and _is_loopback(self.host)):
            raise ConfigError(f"{name}: tls must be starttls or ssl (none only for a loopback relay)")

    def send(self, alert):
        msg = EmailMessage()
        msg["Subject"] = headline(alert)[:200]
        msg["From"], msg["To"] = self.sender, ", ".join(self.to)
        msg.set_content("\n".join(human_lines(alert)) + "\n\nCanonical alert JSON (untrusted evidence fields):\n"
                        + json.dumps(alert, indent=2, ensure_ascii=False))
        ctx = ssl.create_default_context(cafile=self.ca_file)
        if self.tls == "ssl":
            smtp = smtplib.SMTP_SSL(self.host, self.port, timeout=self.timeout, context=ctx)
        else:
            smtp = smtplib.SMTP(self.host, self.port, timeout=self.timeout)
        with smtp:
            if self.tls == "starttls":
                smtp.starttls(context=ctx)
            if self.user:
                smtp.login(self.user, self.password)
            smtp.send_message(msg)


@adapter("ticket")
class Ticket(_HttpChannel):
    default_alert_types = ("new",)  # one ticket per incident; updates go to chat/paging channels

    def __init__(self, name, spec):
        super().__init__(name, spec)
        self.system = spec.get("system", "")
        self.base = check_url(name, spec.get("base_url"), self.allow_http).rstrip("/")
        user, token = spec.get("username") or "", spec.get("token") or ""
        if self.system not in ("jira", "servicenow") or not (user and token):
            raise ConfigError(f"{name}: system jira|servicenow, username and token required")
        self.auth = "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode()
        self.project = spec.get("project_key", "")
        self.issue_type = spec.get("issue_type", "Task")
        self.table = spec.get("table", "incident")
        if self.system == "jira" and not self.project:
            raise ConfigError(f"{name}: project_key required for jira")

    def send(self, alert):
        text = "\n".join(human_lines(alert))
        hdrs = {"Authorization": self.auth, "Accept": "application/json"}
        if self.system == "jira":
            self._post(self.base + "/rest/api/2/issue", {"fields": {
                "project": {"key": self.project}, "summary": headline(alert)[:250], "description": text,
                "issuetype": {"name": self.issue_type}, "labels": ["adf", alert["category"]]}}, hdrs)
        else:
            u = SNOW_URGENCY.get(alert["severity"], "3")
            self._post(f"{self.base}/api/now/table/{self.table}", {
                "short_description": headline(alert)[:160], "description": text, "urgency": u, "impact": u}, hdrs)
