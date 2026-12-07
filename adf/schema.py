"""The adfhp.event/v1 contract between adf-honeypot and ADF, checked with a small stdlib validator.

The schema file (schemas/adfhp.event.v1.json) is versioned (x-version) and kept identical in both repositories; each
test suite checks its copy. Only the JSON-Schema keywords the file uses are implemented: type, const, enum, required,
properties, pattern, minLength, maxLength. ADF validates structure strictly and lengths leniently (it clips anyway),
so an over-long title is truncated rather than dropping the event.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

SCHEMA_FILE = Path(__file__).with_name("schemas") / "adfhp.event.v1.json"
_TYPES = {"string": str, "integer": int, "number": (int, float), "boolean": bool, "object": dict, "array": list,
          "null": type(None)}


def load_schema() -> dict:
    return json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))


def _type_ok(value, t) -> bool:
    for name in t if isinstance(t, list) else [t]:
        py = _TYPES[name]
        if name in ("integer", "number") and isinstance(value, bool):
            continue                        # bool is an int subclass in Python, not in JSON
        if isinstance(value, py):
            return True
    return False


def validate(value, schema: dict, path: str = "$", lengths: bool = True) -> list:
    """-> list of error strings (empty = valid)."""
    errs = []
    if "type" in schema and not _type_ok(value, schema["type"]):
        return [f"{path}: expected {schema['type']}"]
    if "const" in schema and value != schema["const"]:
        errs.append(f"{path}: must be {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        errs.append(f"{path}: not one of {schema['enum']}")
    if isinstance(value, str):
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errs.append(f"{path}: does not match {schema['pattern']}")
        if "minLength" in schema and len(value) < schema["minLength"]:
            errs.append(f"{path}: shorter than {schema['minLength']}")
        if lengths and "maxLength" in schema and len(value) > schema["maxLength"]:
            errs.append(f"{path}: longer than {schema['maxLength']}")
    if isinstance(value, dict):
        for k in schema.get("required", []):
            if k not in value:
                errs.append(f"{path}.{k}: required")
        for k, sub in schema.get("properties", {}).items():
            if k in value:
                errs += validate(value[k], sub, f"{path}.{k}", lengths)
    elif "required" in schema or "properties" in schema:
        errs.append(f"{path}: expected object")
    return errs


_SCHEMA = load_schema()


def validate_hp_event(ev) -> list:
    """Structure strict, lengths lenient (ADF clips every string it keeps)."""
    if not isinstance(ev, dict):
        return ["$: expected object"]
    return validate(ev, _SCHEMA, lengths=False)
