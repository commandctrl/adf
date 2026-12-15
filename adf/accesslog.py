"""Reverse-proxy, load balancer and WAF logs as a second input.

Suricata cannot read TLS traffic; the proxy, load balancer or WAF that terminates TLS can. Each [[access_log]] entry
follows one log file, or every file matching a glob (adf.sources.GlobFollower), and normalises every line into the
record shape the detectors already read from Suricata's eve.json (event_type "http"), so tool fingerprints, recon,
campaigns and auth abuse work on decrypted traffic. Suricata's signature rules do not run on these records. Instead,
a WAF verdict that blocked, challenged or counted a request becomes an eve-like "alert" record (category
attack-attempt, severity `waf_severity`), so WAF hits count as attack signals in campaigns the way rule hits do.

Formats (field names checked against each vendor's documentation on 2026-12-14):
  nginx-json, envoy-json  JSON access logs; the presets below map their usual field names.
  alb                     AWS Application Load Balancer access log: space-separated, quoted fields in a documented
                          order. The host is the one in the request line (field 13), else the TLS SNI (field 19).
                          A final "waf" in actions_executed (field 23) means AWS WAF rejected the request: an alert
                          (the ALB log does not name the rule).
  aws-waf                 AWS WAF log (JSON). A BLOCK, CAPTCHA or CHALLENGE by a rule (the rule inside a rule group
                          when one matched) is an alert; so is a COUNT match. ALLOW without a match is a request only;
                          Default_Action is not a rule match.
  cloudflare-firewall     Cloudflare Logpush firewall_events dataset (JSON), one line per security rule that acted.
                          Actions that let the visitor through (allow, bypass, ...solved, ...bypassed) are requests
                          only; every other action is an alert.
  modsecurity             ModSecurity v3 JSON audit log (SecAuditLogFormat JSON; checked on ModSecurity 3.0.14 +
                          OWASP CRS 3.3.8). An alert when CRS's blocking evaluation fired (949110 / 959100) or a
                          rule of severity CRITICAL or worse matched; a WARNING / NOTICE alone
                          (protocol checks such as 920350 "Host header is a numeric IP address") is not one. The rule
                          named is the most severe match, never a CRS scoring or correlation rule. BLOCK / MATCH with
                          the engine on, DETECT in DetectionOnly. time_stamp has no zone and is read as UTC: run the
                          WAF host in UTC.
  json                    any JSON log, mapped with `fields`.

`fields` maps our names (see NAMES) to the log's keys. Dotted keys reach into nested JSON; a number indexes a list;
any other name looks up a list of {"name": .., "value": ..} pairs, e.g. "httpRequest.headers.User-Agent". A record
with `waf_rule` set is a WAF alert unless `waf_action` is one that lets the request through.

`hosts` sends requests to assets by host ("api.example.org" = "api", "*.shop.example.org" = "shop"); any other host
goes to `asset`. `alerts_only = true` keeps only the WAF alerts: use it for a WAF log next to the access log of the
same front door, or every request is counted twice.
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
    "aws-waf": {},
    "cloudflare-firewall": {},
    "modsecurity": {},
}
CRS_BLOCKING = frozenset({"949110", "959100"})                      # CRS 3.3 inbound / outbound blocking evaluation
CRS_SCORE_RULES = CRS_BLOCKING | {"980130", "980140"}               # ... and correlation: not the detection itself
FORMATS = tuple(PRESETS)
NAMES = ("ts", "src", "method", "uri", "query", "status", "ua", "xff", "host", "bytes", "user", "ctype", "redirect",
         "waf_action", "waf_rule", "waf_msg")
PASS_ACTIONS = frozenset({"allow", "bypass", "skip", "unknown", "none"})


def passes(action) -> bool:
    """True if a WAF action let the request through untouched (no alert)."""
    a = str(action or "").strip().lower()
    return a in PASS_ACTIONS or a.endswith(("solved", "bypassed", "withheld"))


def _header(items: list, name: str):
    """[{"name": "User-Agent", "value": ".."}, ...] -> the first value for `name` (case-insensitive)."""
    n = name.lower()
    for it in items[:200]:
        if isinstance(it, dict) and str(it.get("name", "")).lower() == n:
            return it.get("value")
    return None


def _ci(d: dict, name: str):
    """d[name], else the first key equal to name ignoring case (header names are logged as each client sent them)."""
    if name in d:
        return d[name]
    n = name.lower()
    for k, v in list(d.items())[:200]:
        if str(k).lower() == n:
            return v
    return None


def _get(rec: dict, key: str):
    if key in rec:                                   # literal keys first (":path", "x-envoy-original-path")
        return rec[key]
    cur = rec
    for part in key.split("."):
        if isinstance(cur, dict):
            cur = _ci(cur, part)
        elif isinstance(cur, list):
            if part.isdigit():
                cur = cur[int(part)] if int(part) < len(cur) else None
            else:
                cur = _header(cur, part)
        else:
            return None
        if cur is None:
            return None
    return cur


def _pick(rec: dict, names) -> object:
    for n in names:
        v = _get(rec, n)
        if v not in (None, "", "-"):
            return v
    return None


def _ts(v) -> datetime | None:
    if isinstance(v, str) and v.strip().isdigit():
        v = int(v.strip())
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        x = float(v)                                 # epoch in ns, us, ms or s
        x = x / 1e9 if x > 1e17 else x / 1e6 if x > 1e14 else x / 1e3 if x > 1e11 else x
        try:
            return datetime.fromtimestamp(x, timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(v, str):
        return None
    s = v.strip()
    for fmt in ("%d/%b/%Y:%H:%M:%S %z",             # nginx $time_local
                "%a %b %d %H:%M:%S %Y"):            # ctime, no zone (ModSecurity time_stamp): read as UTC
        try:
            dt = datetime.strptime(s, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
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


def norm_host(v) -> str:
    """'App.Example.org:443' -> 'app.example.org' (no port, no trailing dot, lower case)."""
    if not isinstance(v, str):
        return ""
    s = v.strip().lower()
    if s.startswith("["):
        s = s[1:].split("]", 1)[0]
    elif s.count(":") == 1:
        s = s.split(":", 1)[0]
    return s.rstrip(".")[:255]


def _alb(line: str) -> dict | None:
    """AWS ALB access log line -> our field names. AWS numbers the fields from 1; f[] counts from 0. The client writes
    the request line and user agent (fields 13-14), so the later fields are used only for the host and the WAF flag,
    which concern that client's own requests."""
    try:
        f = shlex.split(line, posix=True)
    except ValueError:
        return None
    if len(f) < 14:
        return None
    req = f[12].split(" ")
    target, host = (req[1] if len(req) >= 2 else ""), ""
    if "://" in target:                              # "GET https://host:443/path?q HTTP/1.1"
        authority, _, path = target.split("://", 1)[1].partition("/")
        host, target = norm_host(authority), "/" + path
    if not host and len(f) > 18 and f[18] != "-":
        host = norm_host(f[18])                      # TLS SNI
    out = {"ts": f[1], "src": f[3], "status": f[8], "method": req[0] if req else "", "uri": target,
           "ua": "" if f[13] == "-" else f[13], "bytes": f[11], "host": host}     # "-" = no user agent
    actions = f[22].split(",") if len(f) > 22 and f[22] != "-" else []
    if actions and actions[-1] == "waf":             # waf as the final action: AWS WAF rejected the request
        out["waf"] = {"action": "BLOCK", "rule": "waf-reject",
                      "msg": "AWS WAF rejected the request (the ALB log does not name the rule)"}
    return out


def _aws_waf(rec: dict) -> dict:
    h = rec.get("httpRequest") if isinstance(rec.get("httpRequest"), dict) else {}
    hdrs = h.get("headers") if isinstance(h.get("headers"), list) else []
    out = {"ts": rec.get("timestamp"), "src": h.get("clientIp"), "method": h.get("httpMethod"), "uri": h.get("uri"),
           "query": h.get("args"), "ua": _header(hdrs, "user-agent"), "host": _header(hdrs, "host"),
           "xff": _header(hdrs, "x-forwarded-for"), "status": rec.get("responseCodeSent")}
    action, rule, group = str(rec.get("action") or ""), str(rec.get("terminatingRuleId") or ""), ""
    groups = [g for g in (rec.get("ruleGroupList") or [])[:50] if isinstance(g, dict)]
    for g in groups:
        t = g.get("terminatingRule")
        if isinstance(t, dict) and t.get("ruleId"):
            group, rule = rule, str(t["ruleId"])     # the rule group's reference -> the rule inside it
            break
    counted = []
    for lst in [rec.get("nonTerminatingMatchingRules")] + [g.get("nonTerminatingMatchingRules") for g in groups]:
        for m in (lst if isinstance(lst, list) else [])[:50]:
            if isinstance(m, dict) and m.get("ruleId") and str(m.get("action") or "COUNT").upper() == "COUNT":
                counted.append(str(m["ruleId"]))   # CAPTCHA / CHALLENGE are non-terminating only with a valid token
    hit = rule if rule and rule != "Default_Action" else ""
    matched = ([hit] if hit else []) + counted
    if hit and not passes(action):
        out["waf"] = {"action": action.upper(), "rule": hit, "group": group, "matched": matched}
    elif counted:
        out["waf"] = {"action": "COUNT", "rule": counted[0], "matched": matched}
    return out


def _cloudflare(rec: dict) -> dict:
    out = {"ts": rec.get("Datetime"), "src": rec.get("ClientIP"), "method": rec.get("ClientRequestMethod"),
           "uri": rec.get("ClientRequestPath"), "query": rec.get("ClientRequestQuery"),
           "ua": rec.get("ClientRequestUserAgent"), "host": rec.get("ClientRequestHost"),
           "status": rec.get("EdgeResponseStatus")}
    action = str(rec.get("Action") or "unknown")
    if not passes(action):
        out["waf"] = {"action": action, "rule": str(rec.get("RuleID") or rec.get("Source") or "rule"),
                      "group": str(rec.get("Source") or ""), "msg": rec.get("Description")}
    return out


def _modsecurity(rec: dict) -> dict:
    """ModSecurity v3 JSON audit record ({"transaction": {...}}). messages[].details.match / data hold request
    content and are not used."""
    def obj(d, k):
        return d.get(k) if isinstance(d.get(k), dict) else {}
    t = obj(rec, "transaction")
    req, resp, prod = obj(t, "request"), obj(t, "response"), obj(t, "producer")
    hdrs = obj(req, "headers")
    out = {"ts": t.get("time_stamp"), "src": t.get("client_ip"), "method": req.get("method"), "uri": req.get("uri"),
           "status": resp.get("http_code"), "ua": _ci(hdrs, "user-agent"), "host": _ci(hdrs, "host"),
           "xff": _ci(hdrs, "x-forwarded-for")}
    msgs = [m for m in (t.get("messages") or [])[:100] if isinstance(m, dict) and isinstance(m.get("details"), dict)]
    ids = [(str(m["details"].get("ruleId") or ""), m, _modsec_severity(m["details"].get("severity"))) for m in msgs]
    hits = [h for h in ids if h[0] and h[0] not in CRS_SCORE_RULES]
    fired = {h[0] for h in ids}
    engine = str(prod.get("secrules_engine") or "")
    blocked = bool(CRS_BLOCKING & fired)  # not "a 403": the application behind the WAF answers 403 too (measured)
    serious = [h for h in hits if h[2] <= MODSEC_ALERT_SEVERITY]
    if blocked or serious:                # a WARNING / NOTICE alone (e.g. CRS 920350, numeric Host) is no attack
        pool = serious or hits or [h for h in ids if h[0]]
        rule, m, _ = min(pool, key=lambda h: h[2])     # most severe; the first of equals
        action = ("BLOCK" if blocked else "MATCH") if engine == "Enabled" else "DETECT"
        out["waf"] = {"action": action, "rule": rule, "msg": m.get("message"), "matched": [h[0] for h in hits][:10]}
    return out


MODSEC_ALERT_SEVERITY = 2                  # CRITICAL or worse (ModSecurity / syslog levels: 0 EMERGENCY .. 7 DEBUG)
_MODSEC_LEVELS = {"EMERGENCY": 0, "ALERT": 1, "CRITICAL": 2, "ERROR": 3, "WARNING": 4, "NOTICE": 5, "INFO": 6, "DEBUG": 7}


def _modsec_severity(v) -> int:
    """'2' or 'CRITICAL' -> 2; unknown -> 9 (least severe)."""
    s = str(v or "").strip().upper()
    return int(s) if s.isdigit() else _MODSEC_LEVELS.get(s, 9)


class Normalizer:
    """One [[access_log]] entry -> callable(raw line or dict) -> an eve-like http record; a list (the request and its
    WAF alert); [] (nothing to report, alerts_only); or None (unusable line)."""

    def __init__(self, spec: dict, asset: dict, assets: dict | None = None):
        self.name = str(spec["name"])
        self.format = spec.get("format", "nginx-json")
        fmap = {k: [v] if isinstance(v, str) else list(v) for k, v in (spec.get("fields") or {}).items()}
        self.fields = {**PRESETS.get(self.format, {}), **fmap}
        self.default = asset
        assets = assets or {}
        self.exact, self.wild = {}, []
        for pattern, name in (spec.get("hosts") or {}).items():
            a = assets.get(name)
            if a is None:
                continue                             # adf.config rejects this
            p = str(pattern).strip().lower().rstrip(".")
            if p.startswith("*."):
                self.wild.append((p[1:], a))         # "*.example.org" -> ".example.org": subdomains only
            else:
                self.exact[norm_host(p)] = a
        self.wild.sort(key=lambda x: -len(x[0]))     # most specific suffix first
        self.alerts_only = bool(spec.get("alerts_only", False))
        self.waf_severity = str(spec.get("waf_severity", "medium"))
        self.bad = 0

    def asset_for(self, host) -> dict:
        h = norm_host(host)
        if h:
            if h in self.exact:
                return self.exact[h]
            for suffix, a in self.wild:
                if h.endswith(suffix):
                    return a
        return self.default

    def _parse(self, raw) -> dict | None:
        if self.format == "alb":
            return _alb(raw) if isinstance(raw, str) else None
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except ValueError:
                return None
        if not isinstance(raw, dict):
            return None
        if self.format == "aws-waf":
            return _aws_waf(raw)
        if self.format == "cloudflare-firewall":
            return _cloudflare(raw)
        if self.format == "modsecurity":
            return _modsecurity(raw)
        out = {k: _pick(raw, self.fields.get(k, [])) for k in NAMES}
        if out.get("waf_rule") not in (None, ""):
            action = str(out.get("waf_action") or "match")
            if not passes(action):
                out["waf"] = {"action": action, "rule": str(out["waf_rule"]), "msg": out.get("waf_msg")}
        return out

    def __call__(self, raw):
        rec = self._parse(raw)
        if not rec:
            self.bad += 1
            return None
        dt, src = _ts(rec.get("ts")), _addr(rec.get("src"))
        uri, method = rec.get("uri"), rec.get("method")
        if uri is None:
            uri = ""                       # a request the server rejected before parsing it (nginx 400) still counts
        if isinstance(uri, str) and " " in uri and not method:        # nginx $request = "GET /x HTTP/1.1"
            parts = uri.split(" ")
            method, uri = parts[0], parts[1] if len(parts) > 1 else "/"
        if not dt or not src or not isinstance(uri, str):
            self.bad += 1
            return None
        q = rec.get("query")
        if isinstance(q, str) and q.lstrip("?") and "?" not in uri:     # WAF logs keep the query string apart
            uri = f"{uri}?{q.lstrip('?')}"
        try:
            status = int(rec.get("status"))
        except (TypeError, ValueError):
            status = None
        http = {"http_method": str(method or "")[:10], "url": uri[:4000], "status": status,
                "http_user_agent": str(rec.get("ua") or "")[:1000], "hostname": str(rec.get("host") or "")[:255],
                "length": rec.get("bytes"), "http_content_type": str(rec.get("ctype") or "")[:100],
                "redirect": str(rec.get("redirect") or "")[:1000]}
        user = rec.get("user")
        if isinstance(user, str) and user:
            http["username"] = user[:64]
        http = {k: v for k, v in http.items() if v not in (None, "")}
        a = self.asset_for(rec.get("host"))
        ports = a.get("ports") or [443]
        base = {"timestamp": dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000"),
                "in_iface": f"accesslog:{self.name}", "adf_asset": str(a.get("name") or ""), "src_ip": src,
                "src_port": 0, "dest_ip": a["ip"], "dest_port": int(ports[0]), "proto": "TCP"}
        xff = rec.get("xff")
        if isinstance(xff, str) and xff:
            base["xff"] = xff[:500]
        out = [] if self.alerts_only else [{**base, "event_type": "http", "http": http}]
        if isinstance(rec.get("waf"), dict):
            out.append(self._alert(base, http, rec["waf"]))
        return out[0] if len(out) == 1 else out

    def _alert(self, base: dict, http: dict, waf: dict) -> dict:
        action, rule = str(waf.get("action") or "match")[:24], str(waf.get("rule") or "rule")[:120]
        msg = str(waf.get("msg") or "")[:160]
        sid = f"waf:{self.name}:{rule}"
        w = {"action": action, "rule": rule, "log": self.name, "format": self.format}
        if waf.get("group"):
            w["group"] = str(waf["group"])[:200]
        if waf.get("matched"):
            w["matched"] = [str(m)[:120] for m in waf["matched"][:10]]
        return {**base, "event_type": "alert", "http": http,
                "alert": {"signature_id": sid, "signature": f"WAF {action}: {rule}" + (f" - {msg}" if msg else ""),
                          "adf_rule": sid, "waf": w,
                          "metadata": {"adf_category": ["attack-attempt"], "adf_severity": [self.waf_severity]}}}
