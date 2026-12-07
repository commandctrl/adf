"""Scrub credentials out of attacker-controlled evidence before it is stored in an alert.

Request bodies, query strings and headers captured by the sensor routinely carry passwords, tokens, session cookies
and API keys - the attacker's guesses, but also a victim's real credentials when a session is hijacked. Alerts travel
to chat, ticket and email systems, so evidence is redacted by default: the shape survives (which parameter was sent),
the secret does not. Redaction runs after clip(), so inputs are already bounded single-line strings.
"""
from __future__ import annotations

import re

MASK = "[redacted]"

# a secret word, matched only as a whole name part: "password", "user_password", "data[api-key]" - not "inside"
_WORD = (r"(?:pass(?:word|wd|phrase)?|pwd|secret|token|access_token|refresh_token|id_token|api[_-]?key|apikey|"
         r"access[_-]?key|secret[_-]?key|private[_-]?key|auth|authorization|session(?:id)?|sid|jwt|bearer|cookie|otp|"
         r"pin|code_verifier|credentials?)")
_NAME = r"(?:[\w.\[\]-]*[_.\[\]-])?" + _WORD + r"(?:[_.\[\]-][\w.\[\]-]*)?"
_KV = re.compile(r"(?i)(?<![\w.\[\]-])(?P<k>" + _NAME + r")(?P<sep>=|%3d)(?P<v>[^&\s;\"']+)")
_JSON = re.compile(r"(?i)(?P<k>\"" + _NAME + r"\"\s*:\s*)(?P<v>\"(?:[^\"\\]|\\.)*\"|[^,}\s]+)")
_AUTH_HDR = re.compile(r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)(\s*:\s*)([^\r\n'\"]+)")
_CLI_USER = re.compile(r"(?i)((?:^|\s)(?:-u|--user|--password|-p)\s+)([^\s:]+:)?(\S+)")
_SCHEME = re.compile(r"(?i)\b(bearer|basic|digest|negotiate)\s+[A-Za-z0-9._~+/=-]{6,}")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_URL_CRED = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@")
# dict keys whose whole value is a secret (labels such as "token": "admin password" are NOT in this list)
_SECRET_FIELD = re.compile(r"(?i)^(?:pass(?:word|wd)?|pwd|secret|client_secret|api[_-]?key|access[_-]?key|secret[_-]?key|"
                           r"private[_-]?key|authorization|cookie|session(?:id)?|jwt|otp|pin)$")
TEXT_FIELDS = ("uri", "request_body", "response_excerpt", "payload", "path")


def redact(text):
    """Return text with secret values masked. Never raises; non-strings come back unchanged."""
    if not isinstance(text, str) or not text:
        return text
    s = _URL_CRED.sub(lambda m: f"{m.group(1)}{m.group(2)}:{MASK}@", text)
    s = _AUTH_HDR.sub(lambda m: f"{m.group(1)}{m.group(2)}{MASK}", s)
    s = _CLI_USER.sub(lambda m: f"{m.group(1)}{m.group(2) or ''}{MASK}", s)
    s = _SCHEME.sub(lambda m: f"{m.group(1)} {MASK}", s)
    s = _JWT.sub(MASK, s)
    s = _JSON.sub(lambda m: m.group("k") + '"' + MASK + '"', s)
    s = _KV.sub(lambda m: m.group("k") + m.group("sep") + MASK, s)
    return s


def redact_fields(d: dict) -> dict:
    """Copy of an evidence/feature dict: secret-named fields masked, free-text fields scrubbed."""
    out = {}
    for k, v in d.items():
        if isinstance(v, str) and _SECRET_FIELD.match(str(k)):
            out[k] = MASK
        elif isinstance(v, str) and k in TEXT_FIELDS:
            out[k] = redact(v)
        elif isinstance(v, list):
            out[k] = [redact(x) if isinstance(x, str) else x for x in v]
        else:
            out[k] = v
    return out
