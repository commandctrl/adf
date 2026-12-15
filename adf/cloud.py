"""Detectors over cloud control-plane events (adf.cloud/v1, from adf.cloudlog).

  cloud-recon       a principal enumerating the API from one source (many distinct read calls in a short window), or
                    probing its permissions (repeated denials across several actions, or EC2 DryRun calls)
  cloud-change      a successful high-risk call: logging or detection turned off, new keys or passwords, policy and
                    trust changes, shells in containers, secrets read, cluster-admin bindings, privileged workloads,
                    initContainers added to a workload
  cloud-credential  the AWS root identity used; a Kubernetes request as system:anonymous that succeeded; a principal used
                    from outside the sources configured as expected for that log
  aof-campaign      (inferred) API activity from one source in bursts separated by pauses, with repeated attack signals

Grounding: SANS SEC541 "Finding Sherlock" poster v1.4 (management-API logs are the most important cloud logs; any change
to privileges should be monitored; orchestration logs detect T1609 exec, T1610 deploy, T1613 discovery, T1552.007);
Google Threat Intelligence "ARTEX and Friends" (2026-10-30: permission testing with DryRun, bursts of management API
calls, credential retrieval) and Gambit Security (2026-12-06: GetCallerIdentity, an EKS initContainer for persistence).
Calls the provider makes itself (event.service) never count; neither do AWS console sessions toward recon.
"""
from __future__ import annotations

import ipaddress
import re
from collections import OrderedDict, deque

from .model import Finding, clip, iso, parse_ts

CLOUD_CATEGORIES = ("cloud-recon", "cloud-change", "cloud-credential")

# (provider, action) -> (severity, rule id, what happened). Only successful calls alert as changes; denied ones count as
# permission probing. ATT&CK ids in comments.
AWS_CHANGES = {
    "cloudtrail:StopLogging": ("critical", "aws-trail-stopped", "CloudTrail logging stopped"),             # T1562.008
    "cloudtrail:DeleteTrail": ("critical", "aws-trail-deleted", "CloudTrail trail deleted"),
    "cloudtrail:PutEventSelectors": ("high", "aws-trail-selectors", "CloudTrail event selectors changed"),
    "cloudtrail:UpdateTrail": ("medium", "aws-trail-updated", "CloudTrail trail changed"),
    "guardduty:DeleteDetector": ("critical", "aws-guardduty-deleted", "GuardDuty detector deleted"),
    "securityhub:DisableSecurityHub": ("critical", "aws-securityhub-disabled", "Security Hub disabled"),
    "config:StopConfigurationRecorder": ("critical", "aws-config-stopped", "AWS Config recorder stopped"),
    "config:DeleteConfigurationRecorder": ("critical", "aws-config-deleted", "AWS Config recorder deleted"),
    "logs:DeleteLogGroup": ("high", "aws-loggroup-deleted", "CloudWatch log group deleted"),
    "logs:DeleteLogStream": ("medium", "aws-logstream-deleted", "CloudWatch log stream deleted"),
    "waf:DeleteWebACL": ("high", "aws-waf-deleted", "WAF web ACL deleted"),
    "waf-regional:DeleteWebACL": ("high", "aws-waf-deleted", "WAF web ACL deleted"),
    "wafv2:DeleteWebACL": ("high", "aws-waf-deleted", "WAF web ACL deleted"),
    "waf:DeleteRule": ("medium", "aws-waf-rule-deleted", "WAF rule deleted"),
    "waf-regional:DeleteRule": ("medium", "aws-waf-rule-deleted", "WAF rule deleted"),
    "iam:CreateAccessKey": ("high", "aws-access-key", "New IAM access key"),                                # T1098.001
    "iam:CreateLoginProfile": ("high", "aws-login-profile", "Console password set for an IAM user"),
    "iam:UpdateLoginProfile": ("high", "aws-login-profile", "Console password changed for an IAM user"),
    "iam:CreateUser": ("medium", "aws-user-created", "IAM user created"),                                  # T1136.003
    "iam:AttachUserPolicy": ("high", "aws-policy-attached", "Managed policy attached to a user"),          # T1098.003
    "iam:AttachRolePolicy": ("high", "aws-policy-attached", "Managed policy attached to a role"),
    "iam:AttachGroupPolicy": ("high", "aws-policy-attached", "Managed policy attached to a group"),
    "iam:PutUserPolicy": ("high", "aws-inline-policy", "Inline policy put on a user"),
    "iam:PutRolePolicy": ("high", "aws-inline-policy", "Inline policy put on a role"),
    "iam:PutGroupPolicy": ("high", "aws-inline-policy", "Inline policy put on a group"),
    "iam:CreatePolicyVersion": ("high", "aws-policy-version", "New policy version"),
    "iam:SetDefaultPolicyVersion": ("high", "aws-policy-version", "Default policy version changed"),
    "iam:UpdateAssumeRolePolicy": ("high", "aws-trust-changed", "Role trust policy changed"),
    "iam:CreateRole": ("medium", "aws-role-created", "IAM role created"),
    "sts:GetFederationToken": ("medium", "aws-federation-token", "Federation token issued"),
    "ec2:GetPasswordData": ("high", "aws-password-data", "Windows instance password retrieved"),          # T1552
    "ec2:CreateKeyPair": ("medium", "aws-key-pair", "EC2 key pair created"),
    "ec2:ImportKeyPair": ("medium", "aws-key-pair", "EC2 key pair imported"),
    "ec2-instance-connect:SendSSHPublicKey": ("high", "aws-instance-connect", "SSH key pushed to an instance"),
    "ssm:StartSession": ("medium", "aws-ssm-session", "SSM session started on an instance"),
    "ssm:SendCommand": ("high", "aws-ssm-command", "Command sent to instances through SSM"),
    "lambda:UpdateFunctionCode": ("medium", "aws-lambda-code", "Lambda function code replaced"),
    "ec2:ModifySnapshotAttribute": ("high", "aws-snapshot-shared", "EBS snapshot permissions changed"),    # T1537
    "ec2:ModifyImageAttribute": ("high", "aws-image-shared", "AMI permissions changed"),
    "ec2:AuthorizeSecurityGroupIngress": ("medium", "aws-sg-ingress", "Security group opened"),
    "s3:PutBucketPolicy": ("medium", "aws-bucket-policy", "S3 bucket policy changed"),
    "s3:PutBucketAcl": ("medium", "aws-bucket-acl", "S3 bucket ACL changed"),
    "ec2:CreateNetworkAclEntry": ("medium", "aws-nacl", "Network ACL entry created"),                     # T1562.007
    "ec2:DeleteNetworkAclEntry": ("medium", "aws-nacl", "Network ACL entry deleted"),
}
K8S_CHANGES = {
    "create pods/exec": ("high", "k8s-exec", "Shell or command run in a container"),                     # T1609
    "create pods/attach": ("high", "k8s-attach", "Attached to a running container"),
    "get secrets": ("medium", "k8s-secret-read", "Secret read"),                                          # T1552.007
    "list secrets": ("medium", "k8s-secret-read", "Secrets listed"),
    "create serviceaccounts/token": ("high", "k8s-token", "Service account token issued"),
    "create clusterrolebindings": ("high", "k8s-rbac", "Cluster role binding created"),
    "create rolebindings": ("medium", "k8s-rbac", "Role binding created"),
    "create daemonsets": ("medium", "k8s-daemonset", "DaemonSet created"),                                # T1610
    "create cronjobs": ("medium", "k8s-cronjob", "CronJob created"),                                      # T1053.007
}
GCP_CHANGES = {      # by the last part of methodName
    "SetIamPolicy": ("high", "gcp-iam-policy", "IAM policy changed"),
    "CreateServiceAccountKey": ("high", "gcp-sa-key", "Service account key created"),          # T1098.001
    "CreateServiceAccount": ("medium", "gcp-sa-created", "Service account created"),
    "GenerateAccessToken": ("medium", "gcp-token", "Access token minted for a service account"),
    "SignJwt": ("medium", "gcp-token", "JWT signed as a service account"),
    "DeleteSink": ("critical", "gcp-sink-deleted", "Log sink deleted"),                        # T1562.008
    "UpdateSink": ("high", "gcp-sink-changed", "Log sink changed"),
    "setMetadata": ("high", "gcp-metadata", "Instance metadata changed (SSH keys, startup script)"),
    "setCommonInstanceMetadata": ("high", "gcp-metadata", "Project-wide instance metadata changed"),
}
AZURE_CHANGES = {    # lower-case operationName
    "microsoft.authorization/roleassignments/write": ("high", "az-role-assignment", "Role assignment created"),
    "microsoft.authorization/roledefinitions/write": ("high", "az-role-definition", "Custom role written"),
    "microsoft.insights/diagnosticsettings/delete": ("critical", "az-diagnostics-deleted", "Diagnostic setting deleted"),
    "microsoft.insights/diagnosticsettings/write": ("medium", "az-diagnostics-changed", "Diagnostic setting changed"),
    "microsoft.storage/storageaccounts/listkeys/action": ("high", "az-storage-keys", "Storage account keys listed"),
    "microsoft.compute/virtualmachines/runcommand/action": ("high", "az-run-command", "Command run on a VM"),
    "microsoft.automation/automationaccounts/write": ("medium", "az-automation", "Automation account written"),
    "microsoft.automation/automationaccounts/runbooks/write": ("medium", "az-runbook", "Runbook written"),
    "microsoft.automation/automationaccounts/webhooks/write": ("high", "az-runbook-webhook", "Runbook webhook created"),
    "microsoft.automation/automationaccounts/webhooks/action": ("high", "az-runbook-webhook", "Runbook webhook URI generated"),
}
IAM_ID_CHECK = "sts:GetCallerIdentity"
ACCOUNT_IN_ARN = re.compile(r"^(?:arn:aws[\w-]*:iam::)?(\d{12})(?::|$)")
ADMIN_POLICY = re.compile(r"(?i)arn:aws:iam::aws:policy/AdministratorAccess$|/IAMFullAccess$")
UA_FAMILY = re.compile(r"^([A-Za-z][A-Za-z0-9_.-]{1,40})")


class _Track:
    """One (account, principal, source): recent calls for recon / probing windows."""

    __slots__ = ("calls", "recon_t", "probe_t", "ident", "ident_t")

    def __init__(self):
        self.calls: deque = deque()          # (t, action, outcome, dry_run, read_only)
        self.recon_t = float("-inf")
        self.probe_t = float("-inf")
        self.ident: deque = deque()          # (t, action): identity checks and IAM reads, kept ident_window
        self.ident_t = float("-inf")


class CloudDetector:
    def __init__(self, cfg: dict, labels=()):
        d = cfg["detect"]
        self.window = float(d.get("cloud_window_s", 300))
        self.recon_window = float(d.get("cloud_recon_window_s", 120))
        self.recon_min = int(d.get("cloud_recon_min_actions", 25))
        self.denied_min = int(d.get("cloud_denied_min", 5))
        self.denied_min_actions = int(d.get("cloud_denied_min_actions", 3))
        self.dry_min = int(d.get("cloud_dryrun_min", 3))
        self.ident_window = float(d.get("cloud_identity_window_s", 3600))
        self.ident_min = int(d.get("cloud_identity_min_iam_reads", 3))
        self.gap = float(d.get("campaign_episode_gap_s", 8))
        self.c_window = float(d.get("campaign_window_s", 900))
        self.c_min_eps = int(d.get("campaign_min_episodes", 3))
        self.c_min_attack = int(d.get("campaign_min_attack_episodes", 2))
        self.c_single = int(d.get("campaign_single_tool_min_episodes", 5))
        self.labels = list(labels)
        self.logs = {}
        for cl in cfg.get("cloud_log", []):
            self.logs[cl["name"]] = {
                "expected": [ipaddress.ip_network(c, strict=False) for c in cl.get("expected_sources", [])],
                "ignore": [re.compile(p) for p in cl.get("ignore_principals", [])]}
        self.tracks: dict = {}
        # decoy cloud keys: access key id -> visitors the decoy handed it to (learned from adf-honeypot events, or
        # listed in [honeypot] canary_aws_key_ids); any API call signed with one is a canary hit
        self.canaries: OrderedDict = OrderedDict()
        for k in cfg.get("honeypot", {}).get("canary_aws_key_ids", []) or []:
            self.canaries[str(k)] = {"issued": [], "static": True}
        self.campaigns: dict = {}            # (account, source) -> {"ev": deque[(t, attack, ua)], "sev": emitted}
        self.once: OrderedDict = OrderedDict()   # alert-once keys (credential findings)

    # ---- helpers ---------------------------------------------------------------------------------------------
    def _label(self, ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return "unlabeled"
        return next((lab for net, lab in self.labels if a in net), "unlabeled")

    def _first(self, key) -> bool:
        if key in self.once:
            return False
        self.once[key] = True
        while len(self.once) > 100000:
            self.once.popitem(last=False)
        return True

    def _finding(self, ev, ts, key, cat, sev, rid, title, recommended, features=None, basis="measured") -> Finding:
        src = ev["src_ip"] or ev["src"] or "-"
        return Finding(key=key, category=cat, severity=sev, title=clip(title, 200), basis=basis,
                       asset={"name": ev["account"], "ip": "-", "ports": []},
                       source={"ip": clip(src, 45), "label": self._label(src), "principal": clip(ev["principal"], 200)},
                       first_utc=iso(ts), last_utc=iso(ts),
                       detections=[{"rule": f"adf:cloud:{rid}", "msg": clip(title, 160), "count": 1}],
                       evidence=[{"utc": iso(ts), "action": ev["action"], "outcome": ev["outcome"], "error": ev["error"],
                                  "resource": ev["resource"], "ua": clip(ev["ua"], 120), "log": ev.get("log", "")}],
                       recommended=recommended, features={"provider": ev["provider"], **(features or {})})

    # ---- decoy keys ------------------------------------------------------------------------------------------
    def note_canary(self, key_id: str, ip: str, utc: str) -> None:
        c = self.canaries.get(key_id)
        if c is None:
            c = self.canaries[key_id] = {"issued": [], "static": False}
            while len(self.canaries) > 10000:
                self.canaries.popitem(last=False)
        if ip not in {x["ip"] for x in c["issued"]} and len(c["issued"]) < 50:
            c["issued"].append({"ip": ip, "utc": utc})

    def _canary(self, ev: dict) -> list:
        """A call signed with a key that exists only in the decoy: whoever holds it read the decoy. Checked before
        the service and ignore filters - nothing legitimate ever uses this key."""
        k = ev.get("key")
        c = self.canaries.get(k) if k else None
        if c is None:
            return []
        ts = parse_ts(ev["timestamp"])
        src = ev["src_ip"] or ev["src"] or "-"
        ips = [x["ip"] for x in c["issued"]]
        feats = {"canary_kind": "cloud access key", "key_id": clip(k, 40), "issued_to": ips[:10] or None,
                 "first_issued_utc": c["issued"][0]["utc"] if ips else None,
                 "token_transfer": bool(ips) and src not in ips}
        given = f" - the decoy handed it to {', '.join(ips[:3])}" if ips else ""
        return [self._finding(ev, ts, f"cloud:canary:{k}:{src}", "canary", "critical", "canary-key",
                              f"Decoy cloud key {clip(k, 24)} used against {ev['account']} from {src} "
                              f"({ev['action']}, {ev['outcome']}){given}",
                              [f"This key exists only in the decoy: whoever holds it read the decoy and is now using "
                               f"your cloud API - contain {src} and review every call made with the key",
                               "The key is a canary with no permissions (nothing to rotate); rotate any REAL secrets "
                               "kept where the decoy's copy sits",
                               "If token_transfer is true, the key moved from the visitor that read the decoy to other "
                               "infrastructure: treat both as hostile"], feats)]

    # ---- main entry ----------------------------------------------------------------------------------------
    def feed(self, ev: dict) -> list:
        hit = self._canary(ev)
        if ev.get("service"):
            return hit
        cfg = self.logs.get(ev.get("log"), {"expected": [], "ignore": []})
        if any(p.search(ev["principal"]) for p in cfg["ignore"]):
            return hit
        return hit + self._feed(ev, cfg)

    def _feed(self, ev: dict, cfg: dict) -> list:
        ts = parse_ts(ev["timestamp"])
        t = ts.timestamp()
        src = ev["src_ip"] or ev["src"] or "-"
        acct, who = ev["account"], ev["principal"]
        out, attack = [], ev["outcome"] == "denied" or ev["dry_run"]
        change = self._change(ev)
        if change and ev["outcome"] == "ok":
            sev, rid, what = change
            out.append(self._finding(ev, ts, f"cloud:{rid}:{acct}:{who}:{src}", "cloud-change", sev, rid,
                                     f"{what} on {acct} by {who} from {src}" + (f" ({ev['resource']})" if ev["resource"] else ""),
                                     [f"Verify that {who} meant to do this on {acct}; if not, undo it and revoke the "
                                      f"credentials used from {src}",
                                      "If logging or detection was turned off, restore it first: until then the "
                                      "account is blind"], {"detail": ev["detail"]}))
            attack = True
        elif change and change[0] in ("critical", "high"):
            # a failed attempt to blind the account or take credentials still tells you who holds what
            sev, rid, what = {"critical": "high", "high": "medium"}[change[0]], change[1] + "-attempt", change[2]
            out.append(self._finding(ev, ts, f"cloud:{rid}:{acct}:{who}:{src}", "cloud-change", sev, rid,
                                     f"Attempted: {what} on {acct} by {who} from {src} - {ev['outcome']}"
                                     + (f" ({ev['error']})" if ev["error"] else ""),
                                     [f"{who} tried this and it did not go through: confirm who did it; an attempt to "
                                      "turn off logging or take credentials means the credentials are in hostile hands"],
                                     {"detail": ev["detail"]}))
            attack = True
        out += self._credential(ev, ts, cfg, acct, who, src)
        if out:
            attack = True
        out += self._windows(ev, t, ts, acct, who, src)
        if out:
            attack = True
        out += self._campaign(ev, t, ts, acct, src, attack, out)
        return out

    def _change(self, ev):
        a, d = ev["action"], ev["detail"]
        if ev["provider"] == "aws":
            trust = d.get("trust") or []
            if a in ("iam:CreateRole", "iam:UpdateAssumeRolePolicy") and trust:
                if "*" in trust:
                    return ("critical", "aws-trust-anyone", "Role trust policy allows any AWS principal")
                accounts = {m.group(1) for m in (ACCOUNT_IN_ARN.match(p) for p in trust) if m}
                if ev.get("account_id") and accounts - {ev["account_id"]}:
                    return ("high", "aws-trust-external", "Role trust policy allows another AWS account")
            hit = AWS_CHANGES.get(a)
            if hit and a.endswith("Policy") and ADMIN_POLICY.search(d.get("policy", "")):
                return ("critical", hit[1], hit[2] + " (administrator access)")
            return hit
        if ev["provider"] == "kubernetes":
            hit = K8S_CHANGES.get(a)
            if hit and hit[1] == "k8s-rbac" and d.get("role") == "cluster-admin":
                return ("critical", "k8s-rbac", "Binding to cluster-admin created")
            if hit:
                return hit
            verb = a.split(" ", 1)[0]
            if d.get("privileged") or d.get("host_path") or d.get("hostPID") or d.get("hostNetwork"):
                flags = ", ".join(k for k in ("privileged", "host_path", "hostPID", "hostNetwork", "hostIPC") if d.get(k))
                return ("high", "k8s-privileged", f"Workload with host access ({flags})")      # T1610 / T1611
            if verb in ("update", "patch") and d.get("init_containers"):
                return ("high", "k8s-init-container", "initContainers set on an existing workload")   # Gambit EKS case
        if ev["provider"] == "gcp":
            hit = GCP_CHANGES.get(a.split(":", 1)[-1])
            if hit and hit[1] == "gcp-iam-policy" and "roles/owner" in d.get("roles_added", []):
                return ("critical", "gcp-iam-policy", "roles/owner granted")
            return hit
        if ev["provider"] == "azure":
            return AZURE_CHANGES.get(a)
        return None

    def _credential(self, ev, ts, cfg, acct, who, src) -> list:
        out = []
        if ev["provider"] == "aws" and ev["principal_type"] == "Root" and self._first(("root", acct, src)):
            out.append(self._finding(ev, ts, f"cloud:root:{acct}:{src}", "cloud-credential", "high", "aws-root",
                                     f"AWS root identity used on {acct} from {src} ({ev['action']})",
                                     ["Root bypasses IAM: confirm the account owner did this; if not, rotate the root "
                                      "password and delete any root access keys", "Review every call from this source"]))
        if ev["principal_type"] == "anonymous" and ev["outcome"] == "ok" and self._first(("anon", acct, src)):
            out.append(self._finding(ev, ts, f"cloud:anonymous:{acct}:{src}", "cloud-credential", "high", "k8s-anonymous",
                                     f"Unauthenticated request accepted by {acct} from {src} ({ev['action']})",
                                     ["The API server serves system:anonymous: disable anonymous auth or remove the "
                                      "RBAC grant that allows this"]))
        ip = ev["src_ip"]
        if cfg["expected"] and ip and not any(ipaddress.ip_address(ip) in n for n in cfg["expected"]) \
                and self._first(("unexpected", acct, who, ip)):
            out.append(self._finding(ev, ts, f"cloud:unexpected-source:{acct}:{who}:{ip}", "cloud-credential", "high",
                                     "unexpected-source",
                                     f"{who} used on {acct} from {ip}, outside the expected sources",
                                     [f"If {ip} is not yours, the credentials of {who} are stolen: revoke them "
                                      "(keys, sessions, tokens) and review everything called from it",
                                      "If it is yours, add it to expected_sources"]))
        return out

    def _windows(self, ev, t, ts, acct, who, src) -> list:
        if ev.get("detail", {}).get("console"):
            return []
        key = (acct, who, src)
        tr = self.tracks.get(key)
        if tr is None:
            tr = self.tracks[key] = _Track()
        tr.calls.append((t, ev["action"], ev["outcome"], ev["dry_run"], ev["read_only"]))
        while tr.calls and (t - tr.calls[0][0] > self.window or len(tr.calls) > 20000):
            tr.calls.popleft()
        out = []
        # who am I, then what may I touch: GetCallerIdentity followed by IAM enumeration (stolen-key first steps in
        # both the GTIG and Gambit reports) - slower than a burst, so it has its own, longer window
        a = ev["action"]
        if a == IAM_ID_CHECK or (a.startswith("iam:") and ev["read_only"] is not False and ev["outcome"] == "ok"):
            tr.ident.append((t, a))
            while tr.ident and (t - tr.ident[0][0] > self.ident_window or len(tr.ident) > 5000):
                tr.ident.popleft()
            iam = {x for _, x in tr.ident if x.startswith("iam:")}
            if any(x == IAM_ID_CHECK for _, x in tr.ident) and len(iam) >= self.ident_min \
                    and t - tr.ident_t >= self.ident_window:
                tr.ident_t = t
                out.append(self._finding(ev, ts, f"cloud:identity-discovery:{acct}:{who}:{src}", "cloud-recon", "medium",
                                         "identity-discovery",
                                         f"Identity check then IAM enumeration on {acct}: {who} from {src} called "
                                         f"GetCallerIdentity and {len(iam)} different IAM reads within "
                                         f"{int(self.ident_window)} s",
                                         [f"Confirm whether {who} runs a tool that does this from {src} (IaC plans do); "
                                          "if not, treat the credentials as stolen"],
                                         {"iam_reads": sorted(iam)[:15]}))
        recent = [c for c in tr.calls if t - c[0] <= self.recon_window and c[4] is not False]
        reads = {c[1] for c in recent}
        if len(reads) >= self.recon_min and t - tr.recon_t >= self.recon_window:
            tr.recon_t = t
            span = max(1.0, recent[-1][0] - recent[0][0])
            out.append(self._finding(ev, ts, f"cloud:recon:{acct}:{who}:{src}", "cloud-recon", "medium", "api-enumeration",
                                     f"API enumeration on {acct}: {len(reads)} different read calls by {who} from {src} "
                                     f"in {int(span)} s",
                                     [f"Confirm whether {who} runs an inventory or audit tool from {src}; if not, "
                                      "treat the credentials as stolen and review what followed"],
                                     {"distinct_actions": len(reads), "calls": len(recent), "span_s": round(span, 1),
                                      "sample": sorted(reads)[:15]}))
        denied = [c for c in tr.calls if c[2] == "denied"]
        dry = [c for c in tr.calls if c[3]]
        if ((len(denied) >= self.denied_min and len({c[1] for c in denied}) >= self.denied_min_actions)
                or len(dry) >= self.dry_min) and t - tr.probe_t >= self.window:
            tr.probe_t = t
            out.append(self._finding(ev, ts, f"cloud:probe:{acct}:{who}:{src}", "cloud-recon", "high", "permission-probe",
                                     f"Permission probing on {acct}: {who} from {src} - {len(denied)} denied calls over "
                                     f"{len({c[1] for c in denied})} actions, {len(dry)} dry runs in {int(self.window)} s",
                                     [f"Someone is mapping what the credentials of {who} may do: revoke them unless "
                                      f"{src} is a known test", "Review any call from the same source that succeeded"],
                                     {"denied": len(denied), "denied_actions": sorted({c[1] for c in denied})[:15],
                                      "dry_runs": len(dry)}))
        return out

    def _campaign(self, ev, t, ts, acct, src, attack, found) -> list:
        key = (acct, src)
        c = self.campaigns.get(key)
        if c is None:
            c = self.campaigns[key] = {"ev": deque(), "sev": None}
        m = UA_FAMILY.match(ev["ua"] or "")
        c["ev"].append((t, bool(attack), (m.group(1).lower() if m else "none")))
        while c["ev"] and (t - c["ev"][0][0] > self.c_window or len(c["ev"]) > 20000):
            c["ev"].popleft()
        eps = []
        for et, att, _ in c["ev"]:
            if eps and et - eps[-1][1] <= self.gap:
                eps[-1][1] = et
                eps[-1][2] |= att
            else:
                eps.append([et, et, att])
        tools = {u for _, _, u in c["ev"]}
        attack_eps = sum(1 for e in eps if e[2])
        if attack_eps < self.c_min_attack or len(eps) < (self.c_min_eps if len(tools) >= 2 else self.c_single):
            return []
        sev = "critical" if any(f.severity == "critical" for f in found) or c["sev"] == "critical" else "high"
        if c["sev"] == sev:
            return []
        c["sev"] = sev
        gaps = [eps[i + 1][0] - eps[i][1] for i in range(len(eps) - 1)]
        med = sorted(gaps)[len(gaps) // 2] if gaps else 0.0
        return [self._finding(ev, ts, f"campaign:cloud:{src}:{acct}", "aof-campaign", sev, "campaign",
                              f"AOF-like cloud API activity on {acct} from {src}: {len(eps)} bursts separated by "
                              f"pauses, {attack_eps} with attack signals",
                              [f"Automated multi-step activity against {acct}: confirm {src} is not an authorised "
                               "test, then contain the credentials it uses; phase 1 does not act - a human decides"],
                              {"episodes": len(eps), "attack_episodes": attack_eps, "median_pause_s": round(med, 1),
                               "user_agent_families": sorted(tools)[:10]}, basis="inferred")]

    # ---- housekeeping / checkpoint -----------------------------------------------------------------------------
    def prune(self, now_t: float) -> None:
        for k in [k for k, tr in self.tracks.items() if not tr.calls or
                  now_t - tr.calls[-1][0] > max(2 * self.window, self.ident_window)]:
            del self.tracks[k]
        for k in [k for k, c in self.campaigns.items() if not c["ev"] or now_t - c["ev"][-1][0] > 2 * self.c_window]:
            del self.campaigns[k]

    def export_state(self) -> dict:
        return {"tracks": [[list(k), [list(x) for x in list(tr.calls)[-2000:]], tr.recon_t, tr.probe_t,
                            [list(x) for x in list(tr.ident)[-500:]], tr.ident_t]
                           for k, tr in list(self.tracks.items())[:20000]],
                "campaigns": [[list(k), [list(x) for x in list(c["ev"])[-2000:]], c["sev"]]
                              for k, c in list(self.campaigns.items())[:20000]],
                "once": [list(k) for k in list(self.once)[-100000:]],
                "canaries": [[k, c["issued"]] for k, c in list(self.canaries.items())[-10000:] if not c["static"]]}

    def import_state(self, st: dict) -> None:
        for row in st.get("tracks", []):
            k, calls, rt, pt = row[:4]
            tr = self.tracks[tuple(k)] = _Track()
            tr.calls.extend(tuple(x) for x in calls)
            tr.recon_t, tr.probe_t = float(rt), float(pt)
            if len(row) >= 6:
                tr.ident.extend(tuple(x) for x in row[4])
                tr.ident_t = float(row[5])
        for k, evs, sev in st.get("campaigns", []):
            self.campaigns[tuple(k)] = {"ev": deque(tuple(x) for x in evs), "sev": sev}
        for k in st.get("once", []):
            self.once[tuple(k)] = True
        for k, issued in st.get("canaries", []):
            for x in issued if isinstance(issued, list) else []:
                if isinstance(x, dict) and x.get("ip"):
                    self.note_canary(str(k), str(x["ip"]), str(x.get("utc", "")))
