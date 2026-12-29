"""Fixed output format for Claude, and the code that turns it into Sigma YAML.

Claude used to be asked for free-form YAML at a low ``temperature``. Current SDK
and API versions no longer accept ``temperature``, and nothing replaces it, so
steadiness comes from leaving the model fewer choices instead:

* the API holds the answer to ``RULES_SCHEMA``, with a closed list of levels,
  field modifiers and log sources;
* everything that has one right answer (id, status, author, date, tags,
  reference, key order, quoting) is filled in here, not by the model.
"""
from __future__ import annotations

import datetime as _dt
import json
import re
import uuid
from importlib.resources import files

import yaml

from sigmagen.ingestion.attack import AttackTechnique

LEVELS = ["informational", "low", "medium", "high", "critical"]
MODIFIERS = [
    "contains", "startswith", "endswith", "all", "windash", "cased", "re", "cidr",
    "base64", "base64offset", "wide", "utf16le", "exists", "fieldref", "gt", "gte", "lt", "lte",
]
OTHER_LOGSOURCE = "other"
_LOGSOURCE_KEYS = ("category", "product", "service")


def logsource_label(logsource: dict) -> str:
    """Render a logsource as one string, e.g. ``category=dns_query product=windows``."""
    return " ".join(f"{k}={logsource[k]}" for k in _LOGSOURCE_KEYS if logsource.get(k))


def load_known_logsources() -> list[str]:
    """Return the logsources used by SigmaHQ rules (see ``evals/build_reference.py``)."""
    text = files("sigmagen.generation").joinpath("logsources.txt").read_text(encoding="utf-8")
    return [line for line in text.splitlines() if line and not line.startswith("#")]


KNOWN_LOGSOURCES = load_known_logsources()


def _obj(**properties: dict) -> dict:
    return {
        "type": "object",
        "properties": properties,
        "required": list(properties),
        "additionalProperties": False,
    }


_STR = {"type": "string"}
_STR_LIST = {"type": "array", "items": _STR}

# Kept identical between calls so the API can reuse its compiled copy.
RULES_SCHEMA: dict = _obj(
    rules={
        "type": "array",
        "minItems": 1,
        "items": _obj(
            technique_ids=_STR_LIST,
            logsource={"type": "string", "enum": [*KNOWN_LOGSOURCES, OTHER_LOGSOURCE]},
            other_logsource=_obj(category=_STR, product=_STR, service=_STR),
            selections={
                "type": "array",
                "minItems": 1,
                "items": _obj(
                    name=_STR,
                    conditions={
                        "type": "array",
                        "minItems": 1,
                        "items": _obj(
                            field=_STR,
                            modifiers={
                                "type": "array",
                                "items": {"type": "string", "enum": MODIFIERS},
                            },
                            values=_STR_LIST,
                        ),
                    },
                ),
            },
            condition=_STR,
            title=_STR,
            description=_STR,
            falsepositives=_STR_LIST,
            level={"type": "string", "enum": LEVELS},
        ),
    }
)


# ---------------------------------------------------------------------------
# JSON answer -> Sigma rule
# ---------------------------------------------------------------------------

_INT_RE = re.compile(r"^(0|[1-9]\d{0,17})$")
_TEXT_MODIFIERS = {"contains", "startswith", "endswith", "re", "cidr", "base64", "base64offset"}


def _logsource(raw: dict) -> dict:
    label = str(raw.get("logsource", "")).strip().lower()
    # Older models may change the capitals of a listed value, so compare in lower case.
    for known in KNOWN_LOGSOURCES:
        if known.lower() == label:
            return dict(part.split("=", 1) for part in known.split(" "))
    other = raw.get("other_logsource") or {}
    return {k: other[k].strip() for k in _LOGSOURCE_KEYS if other.get(k, "").strip()}


def _value(value: str, modifiers: list[str]):
    if "exists" in modifiers:
        return value.strip().lower() in ("true", "1", "yes")
    if not _TEXT_MODIFIERS.intersection(modifiers) and _INT_RE.match(value):
        return int(value)
    return value


def _selection(conditions: list[dict]) -> list:
    """Turn one selection into blocks that must all match. Nearly always there is one.

    YAML cannot hold a key twice, so a field that has to match in several ways either
    becomes ``|all`` or moves to a further block. Conditions with no field name are
    keyword searches.
    """
    if all(not c["field"].strip() for c in conditions):
        return [[v for c in conditions for v in c["values"]]]

    groups: dict[str, list[tuple[bool, list]]] = {}
    for cond in conditions:
        name = cond["field"].strip()
        if not name:
            raise ValueError("a selection mixes keywords and field conditions")
        modifiers = [m.lower() for m in cond["modifiers"]]
        values = [_value(v, modifiers) for v in cond["values"]]
        plain = "|".join([name, *(m for m in modifiers if m != "all")])
        groups.setdefault(plain, []).append(("all" in modifiers and len(values) > 1, values))

    blocks: list[dict] = [{}]

    def add(key: str, value) -> None:
        for block in blocks:
            if key not in block:
                block[key] = value
                return
            if block[key] == value:
                return
        blocks.append({key: value})

    for plain, found in groups.items():
        # Values that must all be present: from "|all", or a condition with one value.
        required = [v for must_all, vs in found if must_all or len(vs) == 1 for v in vs]
        required = list(dict.fromkeys(required))
        if len(required) > 1:
            if not _TEXT_MODIFIERS.intersection(plain.split("|")[1:]):
                raise ValueError(f"field '{plain}' cannot have several values at once")
            add(f"{plain}|all", required)
        elif required:
            add(plain, required[0])
        for must_all, values in found:
            if not must_all and len(values) != 1:
                # No values means "field is empty", which Sigma writes as null.
                add(plain, values or None)
    return blocks


_QUANTIFIER_RE = re.compile(r"\b(all|any|\d+)\s+of\s+([\w*]+)", re.IGNORECASE)


def _expand_condition(condition: str, names: list[str], split: dict[str, list[str]]) -> str:
    """Rewrite a condition so that a selection split into blocks still means all of them.

    *names* are the selections the model wrote; *split* maps some of them to their blocks.
    """

    def whole(name: str) -> str:
        return f"({' and '.join(split[name])})" if name in split else name

    def quantifier(match: re.Match) -> str:
        count, pattern = match[1].lower(), match[2]
        if pattern.lower() == "them":
            covered = [n for n in names if not n.startswith("_")]
        else:
            regex = re.compile(re.escape(pattern).replace(r"\*", ".*"))
            covered = [n for n in names if regex.fullmatch(n)]
        if not split.keys() & set(covered):
            return match[0]
        if count not in ("all", "any", "1"):
            raise ValueError(f"cannot combine '{match[0]}' with a field used twice")
        return f"({(' and ' if count == 'all' else ' or ').join(map(whole, covered))})"

    out, end = [], 0
    word = re.compile(r"\b\w+\b")
    for match in _QUANTIFIER_RE.finditer(condition):
        out += [word.sub(lambda m: whole(m[0]), condition[end:match.start()]), quantifier(match)]
        end = match.end()
    return "".join([*out, word.sub(lambda m: whole(m[0]), condition[end:])])


def build_rule(
    raw: dict,
    requested: AttackTechnique | None,
    candidates: dict[str, AttackTechnique],
    today: _dt.date | None = None,
) -> dict:
    """Turn one rule from the model's answer into a complete Sigma rule dict.

    *requested* is the technique the user asked for, if they gave an ID. The rule is
    then tagged with that technique only. For free text the model picks from
    *candidates*, and any ID outside that set is dropped.
    """
    if requested is not None:
        techniques = [requested]
    else:
        picked = dict.fromkeys(t.strip().upper() for t in raw["technique_ids"])
        techniques = [candidates[t] for t in picked if t in candidates]

    tactics = dict.fromkeys(tactic for t in techniques for tactic in t.tactics)
    names = [re.sub(r"\W+", "_", s["name"].strip()) or "selection" for s in raw["selections"]]
    if len(set(names)) < len(names) or "condition" in names:
        raise ValueError("a selection name is used twice or reserved")
    detection: dict = {}
    split: dict[str, list[str]] = {}
    for name, sel in zip(names, raw["selections"]):
        blocks = _selection(sel["conditions"])
        detection[name] = blocks[0]
        for block in blocks[1:]:
            n = 2
            while f"{name}_{n}" in detection or f"{name}_{n}" in names:
                n += 1
            detection[f"{name}_{n}"] = block
            split.setdefault(name, [name]).append(f"{name}_{n}")
    condition = " ".join(raw["condition"].split())
    detection["condition"] = _expand_condition(condition, names, split) if split else condition

    rule = {
        "title": " ".join(raw["title"].split()).rstrip("."),
        "id": str(uuid.uuid4()),
        "status": "experimental",
        "description": " ".join(raw["description"].split()),
        "references": [t.url for t in techniques if t.url],
        "author": "SigmaGen",
        "date": today or _dt.date.today(),
        "tags": [f"attack.{t}" for t in tactics]
        + [f"attack.{t.technique_id.lower()}" for t in techniques],
        "logsource": _logsource(raw),
        "detection": detection,
        "falsepositives": [f for f in raw["falsepositives"] if f.strip()] or ["Unknown"],
        "level": raw["level"].lower(),
    }
    if not rule["references"]:
        del rule["references"]
    return rule


class _Dumper(yaml.SafeDumper):
    """Indents list items under their key, as SigmaHQ rules do."""

    def increase_indent(self, flow=False, indentless=False):  # noqa: D102
        return super().increase_indent(flow, False)

    def ignore_aliases(self, data):  # noqa: D102
        return True


def dump_rule(rule: dict) -> str:
    """Write a rule as YAML with a fixed key order and layout."""
    return yaml.dump(
        rule, Dumper=_Dumper, sort_keys=False, allow_unicode=True, indent=4, width=100
    )


def parse_answer(text: str) -> list[dict]:
    """Read the model's JSON answer and return its rules."""
    try:
        rules = json.loads(text)["rules"]
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        raise ValueError(f"The model's answer was not in the expected format: {exc}") from exc
    if not isinstance(rules, list) or not rules:
        raise ValueError("The model's answer contained no rules.")
    return rules
