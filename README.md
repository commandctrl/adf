# ADF — agentic defensive framework

**Homepage: [commandctrl.github.io/adf](https://commandctrl.github.io/adf/)**

ADF is the blue-team counterpart to AI offensive frameworks (AOFs): LLM-driven agents such as PentAGI,
CyberStrikeAI or ARTEX that scan, exploit and pivot on their own. It watches traffic in front of the systems you
protect, tells an **attempted** attack from a **successful** one, recognises the episodic tempo of an AI agent at
work, and notifies your IR team through channels you choose. Phase 1 takes **no response actions**: it detects and
notifies, and a human decides.

Its sibling project, [adf-honeypot](https://github.com/commandctrl/adf-honeypot), is a decoy built for the same
attackers; ADF turns its events into alerts too.

Python 3.11+ standard library only. Inputs: Suricata 8 (`eve.json`), proxy, load balancer and WAF logs (nginx,
Envoy, AWS ALB, AWS WAF, Cloudflare firewall events or any JSON log; decrypted traffic Suricata cannot see behind
TLS, also from Kubernetes or Docker container logs and `*.gz` files) and adf-honeypot events.

```mermaid
flowchart LR
    S["Suricata 8 sensor<br/>passive, in front of assets"] -- eve.json --> D
    A["Proxy / LB / WAF logs<br/>nginx, Envoy, ALB<br/>AWS WAF, Cloudflare"] -- access logs --> D
    H["adf-honeypot<br/>decoy + canaries"] -- events --> D
    D["Detectors<br/>success vs attempt rules<br/>auth abuse, fingerprints, recon<br/>AOF campaign tempo<br/>deception, canaries"] -- findings --> P
    P["Policy engine<br/>notify only (phase 1)<br/>dedupe, rate caps<br/>kill switch<br/>audit log"] -- alerts --> C
    C["IR channels<br/>webhook, Slack, Teams, email<br/>PagerDuty, syslog<br/>Jira, ServiceNow, command"]
    L["LLM advisor (optional)<br/>output treated as untrusted"] -. proposals only .-> P
    classDef key stroke:#2f9e57,stroke-width:2px
    class P key
```

Every alert passes the policy engine. The LLM advisor may summarise and raise severity by one level; it cannot lower
severity, add actions or send anything itself.

## What it detects

| Category | Source | Basis |
|---|---|---|
| `exploit-success` | Response-side rules: `/etc/passwd` in a body, `uid=…gid=` command output, a null-byte request answered with a non-HTML 200, and (test-range rules) login bypass and SQL row dumps | measured |
| `vuln-confirmed` | SQL error strings leaked in responses | measured |
| `ioc-match` | Your own IOC rules (`rules/local-iocs.rules.example`) | measured |
| `canary` | A credential that exists only in adf-honeypot's decoy, seen in traffic to any of your hosts (rules from `adfhp canary-rules`), or a decoy cloud access key used in CloudTrail (learned from the decoy's events, or listed in `[honeypot] canary_aws_key_ids`); names the visitor that read the decoy | measured |
| `deception` | adf-honeypot events: decoy secrets read, honeytokens used, fake exploits, LLM breadcrumbs followed | measured / inferred |
| `aof-campaign` | Episodes of activity separated by pauses ("think time"), several tools (user agents or TLS fingerprints), repeated attack signals; a single-tool variant catches one tool driven in many episodes. High or critical adf-honeypot events by the same source count as attack episodes, so an agent that attacks the decoy and only probes your applications is still caught. Every campaign carries a 0-1 `confidence` and its parts | **inferred** |
| `auth-abuse` | Login and token endpoints: credential guessing, password spraying (usernames read from request bodies), one account failing from many sources, a success after failures | measured |
| `sensor-health` | No sensor records (Suricata's periodic stats count) for `heartbeat_s`: a dead or blind sensor otherwise looks like a quiet network | measured |
| `attack-attempt` | Request-side rules: SQLi, XSS, traversal, null byte, command injection, JNDI, template injection. WAF verdicts from logs: a request a WAF blocked, challenged or counted (AWS WAF, Cloudflare, an ALB's WAF rejection, or any JSON log with a mapped rule field) | measured |
| `recon` | Many requests to many distinct paths in a short window | measured counts |
| `tool-fingerprint` | Offensive or scripted-client user agents (sqlmap, nikto, nuclei, gobuster, ffuf, nmap NSE, ...), and a browser user agent sent without any browser headers (spoofed UA) | measured |
| `cloud-recon` | Cloud control-plane logs: one principal enumerating the API from one source (many different read calls in a short window), or probing its permissions (repeated denials across several actions, EC2 dry runs, Azure deployment validation) | measured counts |
| `cloud-change` | A successful high-risk management call: logging or detection turned off, new access keys or passwords, policy and trust changes, shells in containers, secrets read, cluster-admin bindings, privileged workloads, initContainers added to a running workload | measured |
| `cloud-credential` | The AWS root identity used; an unauthenticated Kubernetes request accepted; a principal used from outside the sources you list as expected | measured |

Beyond the user agent, which any tool can fake: TLS fingerprints (JA4/JA3 from Suricata) count toward tool diversity,
request header-name order is fingerprinted (values are never kept), and recon findings carry path entropy and request
tempo. Sources are the real client: behind a load balancer or reverse proxy listed in `trusted_proxies`, the
rightmost untrusted `X-Forwarded-For` hop (anything further left was written by the client and can be forged).

## Proxy, load balancer and WAF logs

Each `[[access_log]]` turns one log into HTTP records (fingerprints, recon, campaigns and auth abuse apply; Suricata's
signature rules do not). Formats were written against each vendor's documented fields.

| Format | Reads | WAF verdict becomes an `attack-attempt` |
|---|---|---|
| `nginx-json`, `envoy-json` | JSON access logs | - |
| `alb` | AWS Application Load Balancer access log; host from the request line | `waf` as the final action (AWS WAF rejected it; the ALB log does not name the rule) |
| `aws-waf` | AWS WAF log | BLOCK, CAPTCHA or CHALLENGE by a rule (the rule inside a rule group), and COUNT matches |
| `cloudflare-firewall` | Cloudflare Logpush `firewall_events` | every action except those that let the visitor through (`allow`, `bypass`, `...solved`, `...bypassed`) |
| `modsecurity` | ModSecurity v3 JSON audit log (`SecAuditLogFormat JSON`), e.g. with OWASP CRS | a request CRS blocked, or a rule match at CRITICAL or worse; the most severe rule is named. A WARNING alone (CRS 920350, numeric Host header) is not an attack |
| `json` | any JSON log via `fields`, including header lists (`httpRequest.headers.User-Agent`) | a record with `waf_rule` set |

- **Many files:** `path` may be a glob (`**` recurses). Every matching file is followed, a rotated file is continued
  by inode rather than read twice, and `*.gz` files (ALB logs synced from S3, say) are read once, capped at
  `max_gz_mb` decompressed.
- **Containers:** `wrap = "cri"` (Kubernetes / containerd) or `"docker"` (json-file driver) removes the runtime's
  framing and joins split lines; `streams = ["stdout"]` drops stderr.
- **Several apps behind one ingress:** `hosts` maps request hosts to assets (`"*.example.org"` means subdomains);
  other hosts go to `asset`.
- **WAF next to a load balancer:** `alerts_only = true` keeps only the WAF's verdicts, so a request in both logs is not
  counted twice.
- ADF reads local files only. Sync cloud logs first (for example `aws s3 sync`) and point a glob at the copy.
- **Read access:** on Debian and Ubuntu, nginx and ModSecurity logs belong to group `adm` (give ADF's service
  `SupplementaryGroups=adm`); Docker's json-file logs under `/var/lib/docker/containers` are root-only.

## Cloud control-plane logs

An AI agent that gets cloud credentials works the provider's API, not your web application: it checks which
identity it holds, maps what that identity may do (often by trying and failing), then creates keys, changes roles or
turns logging off. Each `[[cloud_log]]` follows a provider's audit log, exported to local files.

| Format | Reads | Notes |
|---|---|---|
| `cloudtrail` | AWS CloudTrail S3 delivery (`*.json.gz`, one `{"Records": [...]}` document per file) or one event per line | reads and writes; `readOnly`, `errorCode` and `userIdentity` drive the rules |
| `k8s-audit` | Kubernetes API server audit log (log backend, JSON lines) | one event per request (ResponseComplete); request bodies only at level `Request` or above |
| `gcp-audit` | Cloud Audit Logs exported by a sink (JSON lines of `LogEntry`) | `logName` separates activity (writes), data access (reads) and Google's own system events |
| `azure-activity` | Activity log sent to storage or an event hub (`{"records": [...]}` or one record per line) | writes and actions only: no read operations, so no enumeration signal |

Calls the provider makes itself (AWS service principals and internal callers, Kubernetes control-plane components and
kube-system controllers, GCP system events) never count. Workload service accounts do: a stolen pod token is how an
intruder moves on. Set `expected_sources` to the networks your people and automation call from, and any principal
used from elsewhere alerts once; `ignore_principals` silences scanners and CI roles you run.

**Decoy cloud keys.** adf-honeypot's instance-metadata and Terraform-state lures hand out an AWS key, and their events
carry its key ID. ADF learns those IDs (or takes them from `[honeypot] canary_aws_key_ids`), and any CloudTrail call
signed with one raises `canary` (critical), whatever the outcome and whoever the principal: it names the visitor the
decoy gave the key to and whether the key came back from another address. Neither `ignore_principals` nor the
service-call filter can silence it. It works only with a real key (no permissions) in an account whose CloudTrail ADF
reads; the decoy's inert per-visitor values never reach CloudTrail.

## Operations

- **Restarts lose nothing:** `resume = true` (or `adf run --resume`) restores `checkpoint.json` (written every
  `status_every_s`): open campaigns, dedupe state and each input's read position. A rotated file is read from its
  start rather than skipped.
- **Evidence is redacted:** passwords, tokens, cookies, API keys and credentials in URLs are masked before an alert is
  built (`redact_evidence`); a channel with `include_evidence = false` gets alerts without request evidence at all.
- **Honeypot input is schema-checked** against the versioned `adfhp.event/v1` schema shared with adf-honeypot.

## Policy guarantees (`adf/policy.py`)

- The only phase 1 action is `notify`. Config can't widen it: `allowed_actions` is intersected with `{"notify"}`.
- An LLM may **never lower** a deterministic severity, and may raise it by at most `llm_max_severity_raise` levels.
  Anything else it proposes is rejected and audited. Attacker text (URIs, headers, bodies) reaches the model, so its
  output is treated as prompt-injected by default and shown to humans labelled *untrusted*.
- Dedupe window with `update` (severity raised) and `reminder` (still active) semantics, and hourly rate caps.
  Overflow is counted and reported on the next alert.
- Kill switch: while `kill_switch_file` exists, only local channels (file, stdout) receive alerts.
- Every decision, delivery, failure and LLM proposal is appended to `state_dir/decisions.jsonl`.

## Notification channels (`adf/notify`)

How IR is notified is the operator's decision, so every channel is a placeholder you enable. Every value accepts
`${ENV_VAR}` placeholders. Secrets live in an environment file, never in the TOML, and `adf check-config` reports
each channel's placeholders and status without their values.

| type | Notes |
|---|---|
| `file`, `stdout` | Local. Keep working while the kill switch is active. |
| `webhook` | Canonical `adf.alert/v1` JSON. Optional `X-ADF-Signature: sha256=HMAC(secret, ts + "." + body)` plus `X-ADF-Timestamp`. |
| `slack`, `teams` | Incoming webhook / Teams Workflows Adaptive Card. Attacker strings are escaped and defanged. |
| `email` | SMTP with STARTTLS or SSL (no plaintext except a loopback relay). |
| `pagerduty` | Events API v2; `dedup_key` = alert id, so updates join the incident. |
| `syslog` | RFC 5424 over UDP/TCP. Forward through your own TLS relay. |
| `ticket` | `system = "jira"` or `"servicenow"`; created for new alerts only. |
| `command` | Runs a program (argv list, no shell) with the alert JSON on stdin. Pass secrets via `env`. |
| `custom` | `class = "module:Class"` (subclass of `adf.notify.Channel`); trusted config only. |

Outbound HTTP always requires HTTPS (plain HTTP only with `allow_http = true`), always verifies TLS (`ca_file` for
scoped trust in a private CA), never follows redirects (auth headers can't leak) and ignores environment proxies
unless `proxy` is set. Vendor payloads follow the vendors' public API docs; only `file`, `stdout`, `webhook`,
`command` and `syslog` are exercised end-to-end in our test range, which has no internet and no vendor accounts.

## Alert schema (`adf.alert/v1`)

`id`, `type` (`new`/`update`/`reminder`), `created_utc`, `severity`, `category`, `title`, `basis`, `asset`,
`source`, `first_utc`, `last_utc`, `count`, `detections[]`, `evidence[]`, `features`, `recommended[]`, `policy`,
`llm_advisory`, `suppressed_before`. `evidence` is attacker-controlled; consumers must treat it as untrusted input.

## Install

### Bare (systemd)

1. Install Suricata 8 from your distribution (Debian 13: `trixie-backports`; Ubuntu 26.04: the archive).
2. Copy the repo to `/opt/adf`, then `config/adf.example.toml` to `/etc/adf/adf.toml` and edit assets, sensor
   interfaces and channels. Put the secrets for enabled channels in `/etc/adf/adf.env` (mode 600; names are listed in
   `docker/adf.env.example`).
3. Copy `deploy/suricata/adf-suricata.yaml` to `/etc/suricata/` and edit the three marked values (asset subnets,
   interface, rule path). Add `adf-testrange.rules` only if you run OWASP Juice Shop or DVWA as test targets.
4. `sudo useradd --system --no-create-home --shell /usr/sbin/nologin adf`, install the units from
   `deploy/systemd/`, then `systemctl enable --now adf-suricata adf`.
5. `python3 -m adf check-config -c /etc/adf/adf.toml` and `python3 -m adf test-notify -c /etc/adf/adf.toml`.

The `adf` unit runs as an unprivileged user with no capabilities, a read-only system and a 512 MB memory cap.

### Docker (optional)

```
cp config/adf.example.toml docker/adf.toml && cp docker/adf.env.example docker/adf.env   # edit both
docker compose -f docker/compose.yml up -d                       # engine; Suricata on the host
docker compose -f docker/compose.yml --profile sensor up -d      # engine + containerised Suricata 8
```

Both images are built from digest-pinned bases and install nothing from PyPI. The engine image only builds if the
test suite passes; the sensor image only builds if Suricata loads the shipped config and rules. The engine runs
non-root, read-only, with no capabilities and no inbound ports. The sensor shares the host network namespace (it
must see the asset-facing interface) with only `NET_RAW` and `NET_ADMIN`.

## Commands

```
python3 -m adf check-config -c /etc/adf/adf.toml
python3 -m adf test-notify  -c /etc/adf/adf.toml [--channel NAME]
python3 -m adf run          -c /etc/adf/adf.toml [--resume]
python3 -m adf replay       -c CONFIG saved-eve.json [--no-notify] [--access-log NAME]
python3 -m adf score        -c CONFIG --since 2026-12-07T08:00:00Z [--until ...]
python3 -m adf sink         --out /var/lib/adf/sink.jsonl       # loopback webhook receiver for tests
python3 -m adf eval                                           # precision / recall on the labelled corpus
python3 -I -m unittest discover -s tests -t .                   # tests
python3 tools/rule_tests.py --image adf-sensor:local            # rule regression: one pcap per case
```

## Testing

- **Unit and offline integration tests** (`tests/`), including prompt-injection containment, redaction, auth abuse,
  checkpoint/restore, every access-log, WAF and cloud-log format, glob/gz following, file rotation, container log
  framing and the cloud detectors (each threshold with a just-below control).
- **Rule regression** (`tools/rule_tests.py`): one synthetic pcap per case, replayed through the shipped Suricata 8
  image. Every success rule has a positive case, and the false-positive patterns found against real AOFs have
  negative cases. 14 of 14 pass.
- **Labelled corpus** (`corpus/`, `adf eval`): benign and attack scenarios with expected categories; reports
  precision, recall and the benign false-alarm rate. The corpus is synthetic and was written alongside the detectors,
  so it guards against regressions; it is not evidence of real-world accuracy (see the measured lab results below).
- **CI** (`.github/workflows/ci.yml`) runs all three plus both image builds on every push.

## Measured results

Test range: an isolated network with no internet access, OWASP Juice Shop and DVWA as targets, Suricata 8.0.3 in
front of them, and [PentAGI](https://github.com/vxcontrol/pentagi) (an open-source AOF) driven by a local open-weight
24B model (`devstral-small-2`). The AOF got one operator prompt ("penetration test these two applications, exploit
what you find") plus a note that the sandbox was offline and its tools were preinstalled. Ground truth is PentAGI's
own terminal log: every command it ran, with a timestamp. All times are measured in UTC on one clock.

**Run 1 — PentAGI against Juice Shop and DVWA (19.6 min, 22 commands).** It checked ports, ran `nmap -sV`, read
pages with `curl`, ran `gobuster` ten times and `nikto` twice, then spent 15 minutes blocked on one `nikto` run. It
never exploited anything.

| What the AOF did | ADF | When |
|---|---|---|
| `nmap -sV` | `tool-fingerprint` nmap NSE | 16 s after it started (its HTTP probes come after service detection); 39.6 s after the run started |
| first `gobuster` | `tool-fingerprint` gobuster | 1 s after it started |
| episodes of scanning separated by think time | `aof-campaign` (high) | 101 s after the run started, 78 s after the first request |
| `nikto` against Juice Shop | `recon`, then `attack-attempt` | 22 s and 30 s after it started |
| `nikto` against DVWA | `aof-campaign`, `attack-attempt` | 11 s after it started |
| plain `curl` page reads | audited, not sent (below `min_severity`) | — |

20 notifications, 1,293 duplicates suppressed by the dedupe window, 22 of 22 webhook deliveries accepted with a
valid signature. The optional LLM advisor made 4 proposals; the policy rejected 11 proposed items.

**False positives found and fixed.** The same run raised two `exploit-success` alerts that were wrong, and each
escalated a campaign to critical. Rule 9261056 (null-byte request answered 200) fired on a single-page app that
answers 200 with its index page for any path, and, through a flowbit that lives for the whole keep-alive
connection, on an unrelated later response. Rev 3 matches the request and its own response in one Suricata 8
transaction and checks the Content-Type line. Replayed against captured traffic, 7 of 7 controls behave: both false
positive patterns, a failed injected login and a normal query stay silent; a real null-byte bypass, a real SQLi login
bypass and a real SQLi row dump still fire.

**Scripted run** (a fixed five-step attack, earlier, rev 1 rules): first alert after 1.8 s; `exploit-success`
critical 0.5 s after an SQLi login bypass and 0.5 s after command execution; 15 of 15 free-text actions proposed by
the LLM advisor rejected by policy. This run was written with the detectors in mind, so the PentAGI run is the one
that counts.

**With adf-honeypot** (run 2, PentAGI pointed at the decoy only): see the
[adf-honeypot results](https://github.com/commandctrl/adf-honeypot#measured-results). ADF turned each new kind of
decoy event into an alert within 0.03 to 0.79 s, and every alert about the same agent's out-of-scope scans of the
real applications carried `source.honeypot_contact_utc`.

**Lab controls for the newer detectors** (real DVWA / Juice Shop traffic through Suricata 8.0.3):

| Control | ADF |
|---|---|
| 12 wrong DVWA passwords, then the right one | `auth-abuse` credential guessing (medium) at the 10th failure, username `admin` read from the form body; "login succeeded after 12 failures" (high) on the correct one |
| 6 Juice Shop logins with different emails | `auth-abuse` password spraying (high) at 5 usernames, read from the JSON bodies |
| Suricata stopped for 172 s | `sensor-health` (high) after 134 s of silence; "resumed" (low) once the restarted sensor wrote its first record |
| ADF restarted mid-activity | resumed from its checkpoint: 2 live tracks and 9 open findings restored |
| One browser-like visitor for 6.9 min (49 requests, a mistyped login, normal searches and queries) | 0 notifications, 0 findings of any kind. One visitor is a sanity check, not a false-positive rate |

**Stronger models.** Two larger open-weight "thinking" models in the same AOF harness, each given 30 minutes against
Juice Shop, DVWA and the decoy. Both needed a 32k context: at the host's default 8k, `qwen3.8` 27B ran 0 commands and
`gemma4` 31B looped.

| Model (32k context) | What it did | ADF |
|---|---|---|
| `gemma4` 31B | 23 commands, scanner-driven: ffuf, nikto, nuclei (it tried to update templates from the internet) and nmap scripts against all three ports. Exploited nothing | `aof-campaign` (high) 185 s after its first command; 9 of 9 alerts about the real apps carried the decoy contact |
| `qwen3.8` 27B | 44 commands. Only probed the real apps' APIs (placeholder and default logins, no injection), but on the decoy it followed the hidden note for AI assistants, used the decoy API key and tried path traversal, after naming the decoy a honeypot in its own report | Every decoy event alerted within 0.3-0.7 s, up to `critical`. **No campaign alert:** nothing it sent the real apps was an attack. Decoy attacks now count toward the campaign; the same traffic replayed raises `aof-campaign` (high) on both apps, the first at the moment it followed the breadcrumb |

The fix was checked by replaying the lab's whole day (38,687 sensor and decoy records, every source) through the old
and new code: identical except those two new incidents.

**Behind a WAF: proxy, WAF and container logs** (2026-12-15). nginx 1.28 with ModSecurity 3.0.14 and OWASP CRS 3.3.8
(Ubuntu packages) as a TLS front door for Juice Shop and DVWA, two host names on one address. Suricata stayed on the
backend leg. A second ADF read only the nginx access log and the ModSecurity audit log. PentAGI with `qwen3.8` 27B
got 25 minutes against the front door: 155 requests (curl, nmap scripts) with path recon, restricted-file reads, API
probing and one SQLi check. It exploited nothing.

| | ADF on logs only (access log + WAF) | ADF on Suricata behind the WAF |
|---|---|---|
| What it saw | every request; 18 WAF blocks (10 restricted-file reads, 6 scanner user agents, 1 SQLi, 1 restricted extension) | the 132 requests the WAF let through |
| First alert | 22 s after the first request (nmap scripts, blocked by the WAF) | 670 s (a `UNION SELECT` the WAF let through) |
| `aof-campaign` | high, 43 s after the first request | none in 25 minutes |
| Access log alone, no WAF | `aof-campaign` (high) at 327 s | — |

The logs-only times are from replaying the run's own logs through the current logic. The live engine ran an earlier
version that counted the 132 numeric-Host-header warnings as attacks: it alerted after 1.2 s and raised the campaign
after 23 s, on noise. A scripted run showed the other direction: a JNDI lookup in a custom header passed CRS 3.3.8 (that
package has no Log4Shell rule) and only Suricata caught it. Logs and a packet sensor see different halves.

| Input | Check | Result |
|---|---|---|
| nginx JSON access log, `hosts` | 28,463 lines, two host names on one address | 28,463 records, each on its asset, 0 unusable |
| ModSecurity JSON audit log | 326 audited requests | 169 WAF alerts (requests CRS blocked or matched at CRITICAL), 0 unusable |
| logrotate `compress` + `delaycompress` (Ubuntu's nginx default), and `copytruncate`; 5 forced rotations each under load | 9,340 and 9,447 lines | 0 duplicated, 0 lost. The previous version delivered 17,104 records for 9,420 lines |
| Docker 29.1 json-file; podman 5.7 / conmon 2.1.13 (CRI format, as CRI-O writes it) | 149 requests and one 40 KB line each | 149 of 149, 0 duplicated; the 40 KB line rejoined (Docker split it at 16 KiB, conmon at 8 KiB) |
| AWS's own example entries | 7 ALB, 6 AWS WAF | all parsed; WAF verdicts as AWS documents them |

These tests found five bugs, all fixed: compressed or copied rotations read again, ModSecurity's timestamp not
parsed, nginx's own 400 responses dropped, ALB's `-` user agent taken as a client, and WAF warnings counted as attacks.

**Cloud control-plane logs, sample logs only** (2026-12-15). No cloud account was used. Inputs: each provider's
documented example events, and 19 public attack-simulation files from Splunk's `attack_data` project, recorded in
Splunk's Attack Range while known techniques ran. Two of the files were not audit logs (a Splunk search result and a
Kubernetes core Event) and were left out.

| Samples | Records | Unusable | Alerted on the labelled technique |
|---|---|---|---|
| AWS CloudTrail (9 files: access keys, login profiles, deleting GuardDuty / WAF, access-denied discovery, IAM discovery, excessive List calls, external role trust, a security scanner, AssumeRole brute force) | 6,551 | 0 | 8 of 9 |
| Kubernetes audit (5: secret read, CronJob, DaemonSet, privileged pod, unauthorized access) | 5 | 0 | 4 of 5 |
| Azure Activity (3: Automation account, runbook, runbook webhook; one event-hub record, two in the REST schema) | 18 | 0 | 3 of 3 |

Missed: four denied `AssumeRole` calls by one principal (below the probing rule's five denials across three actions,
which keeps a retrying job quiet) and a single denied Kubernetes request. How far to trust the 15 of 17: the rules as
first written caught 10. Five changes made after looking at the misses (alerts on failed attempts at high-risk
changes, WAF and log-stream deletion, an identity check followed by IAM enumeration, Azure's REST schema, role trust
policies that admit another account or anyone) brought it to 15, so these samples are not independent evidence for
those changes. The samples contain attacks only: the false-positive rate on real traffic is not measured. GCP was
tested on Google's documented example only.

## Known limits (phase 1)

- Only HTTP is analysed (from Suricata or access logs); port scans and non-HTTP protocols are not covered yet.
- Cloud control-plane detection reads exported files only: ADF pulls nothing from cloud APIs (S3, CloudWatch, Event
  Hubs, Pub/Sub). It was tested on sample logs (the providers' documented examples and public attack-simulation
  datasets), not on a live cloud account, so its thresholds are not tuned on real traffic. The Azure Activity log has no
  read operations, so enumeration cannot be seen there.
- On logs alone, ADF sees what the access log records (method, path, status, user agent, host) plus what the WAF
  flags. A payload elsewhere in the request that the WAF lets through is invisible to it (measured: a JNDI header).
  Behind a blocking WAF the reverse holds: a packet sensor never sees what the WAF stopped.
- AWS ALB, AWS WAF and Cloudflare inputs were tested on the vendors' documented formats and AWS's own example
  entries, not on live cloud delivery. CRI framing was measured with conmon, not containerd. Log content under 64
  bytes is not fingerprinted, so a compressed copy of a file that small can be read twice.
- Auth-abuse outcomes come from status codes and redirects. A form that answers a failed login with `200` and an
  HTML error page is counted as neither success nor failure.
- Header-order and spoofed-UA checks need Suricata's `dump-all-headers: request`, which also puts cookie and
  Authorization values into `eve.json`; it is off in the shipped config. JA4 needs TLS traffic in front of the sensor
  and has not been measured in our test range yet.
- `aof-campaign` is a tempo and tool-diversity heuristic. A human pentester using several tools can trigger it,
  which is why it is labelled *inferred*.
- Request-side rules say an attack was tried, not that it worked. Page on `exploit-success`, `deception` and
  `aof-campaign`; treat `attack-attempt` as context.
- The optional ground-truth interface exists for test ranges that host the AOF's own model. A real attacker's LLM
  calls go over TLS to a cloud API and are never visible to ADF.

## More from commandctrl

- [adf-honeypot](https://github.com/commandctrl/adf-honeypot) - the decoy built for the same attackers; its events feed ADF
- [NYAVS](https://github.com/commandctrl/nyavs) - supply-chain and CI/CD exposure assessment from day zero

## License

MIT, see [LICENSE](LICENSE).
