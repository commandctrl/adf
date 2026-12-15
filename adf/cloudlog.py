"""Cloud control-plane logs as a third input: who called which management API, from where, and whether it worked.

An AI offensive framework that gets cloud credentials works the provider's API, not the web application: it checks
the identity it holds, maps what it may do (often by trying and failing), then creates keys, changes roles, or turns
logging off. None of that crosses an HTTP sensor. Each [[cloud_log]] entry follows a provider's audit log, exported
to local files, and turns every record into one adf.cloud/v1 event for adf.cloud.CloudDetector.

Formats (field names checked against each provider's documentation on 2026-12-15):
  cloudtrail      AWS CloudTrail. S3 delivery: one gzip JSON document per file, {"Records": [...]} (read = "documents");
                  one event per line also works. eventTime (UTC), eventSource, eventName, sourceIPAddress (an AWS
                  service name or "AWS Internal/..." when AWS itself called), userAgent, errorCode, readOnly,
                  recipientAccountId, userIdentity (type, arn, principalId, accountId, accessKeyId, invokedBy).
  k8s-audit       Kubernetes API server audit log, log backend (JSON lines, audit.k8s.io Event). A request can be
                  logged at several stages; only ResponseComplete and Panic are used, so one request is one event.
                  Request bodies (privileged pods, initContainers, role bindings) exist only at level Request or
                  RequestResponse.
  gcp-audit       Google Cloud Audit Logs exported by a sink (JSON lines of LogEntry): protoPayload is an AuditLog
                  (serviceName, methodName, authenticationInfo.principalEmail, requestMetadata, status); logName
                  says which log: activity (writes), data_access (reads), system_event (Google's own actions), policy.
  azure-activity  Azure Activity log sent to a storage account or event hub ({"records": [...]}, or one record per
                  line): time, resourceId, operationName, resultType, resultSignature, callerIpAddress, identity
                  (authorization, claims). The REST API schema (`az monitor activity-log list`: eventTimestamp,
                  operationName.value, status.value, httpRequest.clientIpAddress, claims, caller) is mapped to the same
                  names. The Activity log has no read operations: enumeration is invisible here.

Events are data written by the provider; the client controls user agents, resource names and request parameters,
so every string is clipped and none is interpreted beyond the documented fields.
"""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone

CLOUD_SCHEMA = "adf.cloud/v1"
FORMATS = ("cloudtrail", "k8s-audit", "gcp-audit", "azure-activity")
GRPC_DENIED = {7, 16}                                # google.rpc.Code PERMISSION_DENIED, UNAUTHENTICATED
DENIED = re.compile(r"(?i)accessdenied|unauthorized|forbidden|notauthorized|permissiondenied")
K8S_READ_VERBS = frozenset({"get", "list", "watch"})
K8S_WORKLOADS = frozenset({"pods", "deployments", "daemonsets", "statefulsets", "replicasets", "jobs", "cronjobs"})


def clip(v, n: int = 200) -> str:
    s = "" if v is None else str(v)
    s = "".join(c if c.isprintable() else "?" for c in s)
    return s if len(s) <= n else s[: n - 1] + "…"


def _ts(v) -> str | None:
    if not isinstance(v, str) or not v:
        return None
    try:
        dt = datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    dt = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")


def _ip(v) -> str | None:
    try:
        return str(ipaddress.ip_address(str(v).strip()))
    except ValueError:
        return None


def _event(provider, ts, principal, principal_type, src, ua, action, read_only, outcome, error="", resource="",
           dry_run=False, service=False, key="", detail=None) -> dict:
    return {"schema": CLOUD_SCHEMA, "provider": provider, "timestamp": ts, "principal": clip(principal, 300),
            "principal_type": clip(principal_type, 40), "src": clip(src, 120), "src_ip": _ip(src),
            "ua": clip(ua, 300), "action": clip(action, 160), "read_only": read_only, "outcome": outcome,
            "error": clip(error, 120), "resource": clip(resource, 300), "dry_run": bool(dry_run),
            "service": bool(service), "key": clip(key, 40), "detail": detail or {}}


def _cloudtrail_one(r: dict):
    if not isinstance(r, dict) or "eventName" not in r:
        return None
    ts = _ts(r.get("eventTime"))
    if not ts:
        return None
    ui = r.get("userIdentity") if isinstance(r.get("userIdentity"), dict) else {}
    src = str(r.get("sourceIPAddress") or "")
    err = str(r.get("errorCode") or "")
    ro = r.get("readOnly")
    read_only = ro if isinstance(ro, bool) else ({"true": True, "false": False}.get(str(ro).lower()) if ro is not None else None)
    dry = "dryrunoperation" in err.lower()          # EC2 DryRun that would have been allowed
    outcome = "ok" if (not err or dry) else ("denied" if DENIED.search(err) else "error")
    # calls AWS made itself: a service principal, a service invoking on the caller's behalf, or no client IP at all
    service = ui.get("type") == "AWSService" or bool(ui.get("invokedBy")) or _ip(src) is None
    principal = ui.get("arn") or ui.get("principalId") or ui.get("type") or "unknown"
    detail = {}
    if str(r.get("sessionCredentialFromConsole", "")).lower() == "true":
        detail["console"] = True                    # a person in the AWS console, not an API client
    params = r.get("requestParameters") if isinstance(r.get("requestParameters"), dict) else {}
    if isinstance(params.get("policyArn"), str):
        detail["policy"] = clip(params["policyArn"], 200)
    for k in ("userName", "roleName", "trailName", "name", "bucketName"):
        if isinstance(params.get(k), str):
            detail[k] = clip(params[k], 120)
    trust = params.get("assumeRolePolicyDocument") or (params.get("policyDocument") if r.get("eventName") == "UpdateAssumeRolePolicy" else None)
    if isinstance(trust, str):                       # who may assume the role (CreateRole / UpdateAssumeRolePolicy)
        try:
            doc = json.loads(trust)
        except ValueError:
            doc = {}
        stmts = doc.get("Statement") if isinstance(doc, dict) else None
        principals = []
        for s in (stmts if isinstance(stmts, list) else [stmts] if isinstance(stmts, dict) else [])[:20]:
            p = s.get("Principal") if isinstance(s, dict) and s.get("Effect") == "Allow" else None
            aws = p.get("AWS") if isinstance(p, dict) else p
            principals += [clip(x, 120) for x in (aws if isinstance(aws, list) else [aws]) if isinstance(x, str)]
        detail["trust"] = principals[:10]
    resource = next((detail[k] for k in ("userName", "roleName", "trailName", "bucketName", "name") if k in detail), "")
    ev = _event("aws", ts, principal, ui.get("type") or "", src, r.get("userAgent"),
                f"{str(r.get('eventSource') or '').split('.')[0]}:{r.get('eventName')}", read_only, outcome, err,
                resource, dry, service, ui.get("accessKeyId") or "", detail)
    ev["account_id"] = clip(r.get("recipientAccountId") or ui.get("accountId") or "", 40)
    return ev


def _cloudtrail(doc):
    if isinstance(doc, dict) and isinstance(doc.get("Records"), list):
        return [e for e in (_cloudtrail_one(r) for r in doc["Records"][:100000]) if e]
    return _cloudtrail_one(doc)


def _k8s_spec(obj: dict) -> dict:
    """Pod spec of a pod or of a workload's pod template (or {})."""
    spec = obj.get("spec") if isinstance(obj.get("spec"), dict) else {}
    for path in (("jobTemplate", "spec", "template", "spec"), ("template", "spec")):
        cur = spec
        for p in path:
            cur = cur.get(p) if isinstance(cur, dict) else None
        if isinstance(cur, dict):
            return cur
    return spec


def _k8s(r: dict):
    if not isinstance(r, dict) or r.get("kind") != "Event" or not str(r.get("apiVersion", "")).startswith("audit.k8s.io/"):
        return None
    if r.get("stage") not in (None, "ResponseComplete", "Panic"):
        return []                                   # the same request at another stage: counted once
    ts = _ts(r.get("stageTimestamp") or r.get("requestReceivedTimestamp"))
    if not ts:
        return None
    user = r.get("user") if isinstance(r.get("user"), dict) else {}
    ref = r.get("objectRef") if isinstance(r.get("objectRef"), dict) else {}
    verb, res, sub = str(r.get("verb") or ""), str(ref.get("resource") or ""), ref.get("subresource")
    action = f"{verb} {res}/{sub}" if res and sub else (f"{verb} {res}" if res else f"{verb} {clip(r.get('requestURI'), 100)}")
    status = r.get("responseStatus") if isinstance(r.get("responseStatus"), dict) else {}
    code = status.get("code") if isinstance(status.get("code"), int) else 0
    decision = (r.get("annotations") or {}).get("authorization.k8s.io/decision") if isinstance(r.get("annotations"), dict) else None
    outcome = "denied" if code in (401, 403) or decision == "forbid" else ("error" if code >= 400 else "ok")
    name = str(user.get("username") or "unknown")
    # control-plane components and kube-system controllers act all the time; workload service accounts are not
    # exempt (a stolen pod token is exactly how an intruder moves on) and neither is system:anonymous
    service = (name.startswith("system:") and not name.startswith("system:serviceaccount:") and name != "system:anonymous") \
        or name.startswith("system:serviceaccount:kube-system:")
    ips = r.get("sourceIPs") if isinstance(r.get("sourceIPs"), list) else []
    detail = {}
    obj = r.get("requestObject") if isinstance(r.get("requestObject"), dict) else None
    if obj is not None and res in K8S_WORKLOADS and verb in ("create", "update", "patch"):
        spec = _k8s_spec(obj)
        containers = [c for c in (spec.get("containers") or []) + (spec.get("initContainers") or []) if isinstance(c, dict)]
        if any(isinstance(c.get("securityContext"), dict) and c["securityContext"].get("privileged") is True for c in containers):
            detail["privileged"] = True
        if any(isinstance(v, dict) and "hostPath" in v for v in (spec.get("volumes") or [])):
            detail["host_path"] = True
        for k in ("hostNetwork", "hostPID", "hostIPC"):
            if spec.get(k) is True:
                detail[k] = True
        if spec.get("initContainers"):
            detail["init_containers"] = len(spec["initContainers"])
    if obj is not None and res in ("rolebindings", "clusterrolebindings") and isinstance(obj.get("roleRef"), dict):
        detail["role"] = clip(obj["roleRef"].get("name"), 120)
    resource = "/".join(x for x in (ref.get("namespace"), ref.get("name")) if x)
    ev = _event("kubernetes", ts, name, "serviceaccount" if name.startswith("system:serviceaccount:") else
                ("anonymous" if name == "system:anonymous" else "user"), ips[0] if ips else "", r.get("userAgent"),
                action, verb in K8S_READ_VERBS, outcome, str(code or ""), resource, False, service, "", detail)
    ev["account_id"] = ""
    return ev


def _gcp(r: dict):
    if not isinstance(r, dict) or not isinstance(r.get("protoPayload"), dict):
        return None
    p = r["protoPayload"]
    ts = _ts(r.get("timestamp") or r.get("receiveTimestamp"))
    if not ts:
        return None
    auth = p.get("authenticationInfo") if isinstance(p.get("authenticationInfo"), dict) else {}
    meta = p.get("requestMetadata") if isinstance(p.get("requestMetadata"), dict) else {}
    status = p.get("status") if isinstance(p.get("status"), dict) else {}
    code = status.get("code") if isinstance(status.get("code"), int) else 0
    log = str(r.get("logName") or "")
    outcome = "denied" if code in GRPC_DENIED or log.endswith("%2Fpolicy") else ("error" if code else "ok")
    read_only = True if log.endswith("%2Fdata_access") else (False if log.endswith("%2Factivity") else None)
    method = str(p.get("methodName") or "")
    detail = {}
    sd = p.get("serviceData") if isinstance(p.get("serviceData"), dict) else {}
    deltas = (sd.get("policyDelta") or {}).get("bindingDeltas") if isinstance(sd.get("policyDelta"), dict) else None
    if isinstance(deltas, list):
        detail["roles_added"] = [clip(d.get("role"), 80) for d in deltas[:20] if isinstance(d, dict) and d.get("action") == "ADD"]
    principal = auth.get("principalEmail") or "unknown"
    labels = (r.get("resource") or {}).get("labels") if isinstance(r.get("resource"), dict) else {}
    ev = _event("gcp", ts, principal, "serviceaccount" if str(principal).endswith("gserviceaccount.com") else "user",
                meta.get("callerIp") or "", meta.get("callerSuppliedUserAgent"),
                f"{str(p.get('serviceName') or '').split('.')[0]}:{method.rsplit('.', 1)[-1]}", read_only, outcome,
                str(code or ""), p.get("resourceName") or "", False, log.endswith("%2Fsystem_event"), "", detail)
    ev["account_id"] = clip((labels or {}).get("project_id") or "", 80)
    return ev


def _azure_one(r: dict):
    if isinstance(r, dict) and "eventTimestamp" in r and isinstance(r.get("operationName"), dict):
        # REST API / `az monitor activity-log list` schema -> the storage names, per Microsoft's mapping table
        r = {"time": r.get("eventTimestamp"), "operationName": r["operationName"].get("value"),
             "resultType": (r.get("status") or {}).get("value") if isinstance(r.get("status"), dict) else r.get("status"),
             "resultSignature": (r.get("subStatus") or {}).get("value") if isinstance(r.get("subStatus"), dict) else "",
             "callerIpAddress": (r.get("httpRequest") or {}).get("clientIpAddress") if isinstance(r.get("httpRequest"), dict) else "",
             "resourceId": r.get("resourceId"), "properties": r.get("properties") or {}, "caller": r.get("caller"),
             "identity": {"claims": r.get("claims") or {}, "authorization": r.get("authorization") or {}}}
    if not isinstance(r, dict) or "operationName" not in r:
        return None
    ts = _ts(r.get("time"))
    if not ts:
        return None
    res = str(r.get("resultType") or "")
    if res.lower() in ("start", "started"):
        return []                                    # the same operation completes later: counted once
    ident = r.get("identity") if isinstance(r.get("identity"), dict) else {}
    claims = ident.get("claims") if isinstance(ident.get("claims"), dict) else {}
    authz = ident.get("authorization") if isinstance(ident.get("authorization"), dict) else {}
    evidence = authz.get("evidence") if isinstance(authz.get("evidence"), dict) else {}
    props = r.get("properties") if isinstance(r.get("properties"), dict) else {}
    sig = f"{r.get('resultSignature') or ''} {props.get('statusCode') or ''}"
    failed = res.lower() in ("failure", "failed")
    outcome = "denied" if failed and re.search(r"(?i)forbidden|unauthorized|authorizationfailed", sig + str(props.get("statusMessage") or "")) \
        else ("error" if failed else "ok")
    op = str(r.get("operationName") or "").lower()
    principal = (claims.get("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn") or claims.get("appid")
                 or claims.get("http://schemas.microsoft.com/identity/claims/objectidentifier") or r.get("caller") or "unknown")
    rid = str(r.get("resourceId") or "")
    sub = re.match(r"(?i)/subscriptions/([^/]+)", rid)
    ev = _event("azure", ts, principal, evidence.get("principalType") or "", r.get("callerIpAddress") or "", "",
                op, False, outcome, clip(r.get("resultSignature"), 80), rid,
                op == "microsoft.resources/deployments/validate/action", False, "", {})
    ev["account_id"] = sub.group(1) if sub else ""
    return ev


def _azure(doc):
    if isinstance(doc, dict) and isinstance(doc.get("records"), list):
        return [e for e in (_azure_one(r) for r in doc["records"][:100000]) if e]
    return _azure_one(doc)


PARSERS = {"cloudtrail": _cloudtrail, "k8s-audit": _k8s, "gcp-audit": _gcp, "azure-activity": _azure}


class CloudNormalizer:
    """One [[cloud_log]] entry -> callable(raw line or document) -> adf.cloud/v1 event(s), [] (skipped) or None."""

    def __init__(self, spec: dict):
        self.name, self.format = str(spec["name"]), spec.get("format", "cloudtrail")
        self.account = str(spec.get("account") or spec["name"])
        self.parse = PARSERS[self.format]
        self.bad = 0

    def __call__(self, raw):
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except ValueError:
                self.bad += 1
                return None
        out = self.parse(raw)
        if out is None:
            self.bad += 1
            return None
        for ev in (out if isinstance(out, list) else [out]):
            ev["log"], ev["account"] = self.name, self.account
        return out
