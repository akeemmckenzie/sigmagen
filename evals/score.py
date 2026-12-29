"""Score saved rules. Costs nothing: it only reads files written by generate.py.

    python evals/score.py evals/results/<label>.json [more.json ...]

Needs Python 3.11+ and: pip install -e ".[evals]"
"""
from __future__ import annotations

import argparse
import itertools
import json
import sys
from pathlib import Path

import sigmahq
import yaml

HERE = Path(__file__).parent
# At or above this share of identical field/value pairs, a rule counts as a copy.
COPY_THRESHOLD = 0.8
CHECKS = ("valid", "tags", "logsource", "original")


def atoms(rule: dict) -> frozenset[tuple[str, str]]:
    """Break the detection into (field, value) pairs, ignoring names, order and case."""
    found: set[tuple[str, str]] = set()

    def walk(node, field: str) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                walk(value, str(key).lower())
        elif isinstance(node, list):
            for item in node:
                walk(item, field)
        else:
            found.add((field, str(node).strip().lower()))

    detection = rule.get("detection")
    if isinstance(detection, dict):
        for name, block in detection.items():
            if name not in ("condition", "timeframe"):
                walk(block, "")
    return frozenset(found)


def overlap(a: frozenset, b: frozenset) -> float:
    """Share of pairs two detections have in common (0 = none, 1 = identical)."""
    return len(a & b) / len(a | b) if a or b else 0.0


def is_valid(text: str) -> str | None:
    """Return None if pySigma, the reference parser, accepts the rule, else the reason."""
    from sigma.collection import SigmaCollection

    try:
        rules = SigmaCollection.from_yaml(text).rules
        if len(rules) != 1:
            return f"expected 1 rule, found {len(rules)}"
        for condition in rules[0].detection.parsed_condition:
            condition.parsed  # raises if the condition names a missing selection
    except Exception as exc:  # pySigma and YAML raise many types; all mean "not valid"
        return f"{type(exc).__name__}: {exc}"
    return None


class Reference:
    """The fixed technique list and the SigmaHQ rules to compare against."""

    def __init__(self, techniques: dict, corpus: list[dict]) -> None:
        self.techniques = techniques
        self.corpus = [(str(r.get("title", "")), atoms(r)) for r in corpus]
        self.known = {sigmahq.label(r["logsource"]) for r in corpus}

    def score(self, technique: str, text: str) -> dict:
        """Run the four checks on one rule."""
        expected = self.techniques[technique]
        problem = is_valid(text)
        try:
            rule = yaml.safe_load(text)
        except yaml.YAMLError:
            rule = None
        if not isinstance(rule, dict):
            return dict.fromkeys(CHECKS, False) | {"problem": problem or "not a mapping"}

        tags = {str(t).lower() for t in rule.get("tags") or []}
        tactics = {f"attack.{t}" for t in expected["tactics"]}
        logsource = rule.get("logsource")
        label = sigmahq.label(logsource) if isinstance(logsource, dict) else ""
        pairs = atoms(rule)
        nearest, similarity = max(
            ((title, overlap(pairs, other)) for title, other in self.corpus),
            key=lambda item: item[1],
            default=("", 0.0),
        )
        same_title = str(rule.get("title", "")).strip().lower() in {
            title.strip().lower() for title, _ in self.corpus
        }
        return {
            "valid": problem is None,
            # The right technique, at least one of its tactics, and no other technique.
            "tags": sigmahq.technique_tags(rule) == {technique.lower()} and bool(tags & tactics),
            # One that SigmaHQ rules for this technique already use.
            "logsource": label in expected["logsources"],
            "original": similarity < COPY_THRESHOLD and not same_title,
            "logsource_known": label in self.known,
            "logsource_label": label,
            "level": str(rule.get("level")),
            "nearest_rule": nearest,
            "similarity": round(similarity, 3),
            "problem": problem,
        }


def steadiness(runs: list[list[str]]) -> dict | None:
    """Compare the first rule of repeated runs for one technique, pair by pair."""
    rules = []
    for texts in runs:
        try:
            rule = yaml.safe_load(texts[0]) if texts else None
        except yaml.YAMLError:
            rule = None
        rules.append(rule if isinstance(rule, dict) else {})
    pairs = list(itertools.combinations(rules, 2))
    if not pairs:
        return None

    def share(same) -> float:
        return sum(float(same(a, b)) for a, b in pairs) / len(pairs)

    def fields(rule: dict) -> frozenset:
        return frozenset(field for field, _ in atoms(rule))

    return {
        "same_logsource": share(lambda a, b: bool(a) and a.get("logsource") == b.get("logsource")),
        "same_level": share(lambda a, b: bool(a) and a.get("level") == b.get("level")),
        "field_overlap": share(lambda a, b: overlap(fields(a), fields(b))),
        "detection_overlap": share(lambda a, b: overlap(atoms(a), atoms(b))),
    }


def _mean(values: list[float]) -> float:
    return round(sum(values) / len(values), 3) if values else 0.0


def score_file(data: dict, reference: Reference) -> dict:
    """Add scores to one results file and return the summary."""
    by_technique: dict[str, list[list[str]]] = {}
    scores: list[dict] = []
    for run in data["runs"]:
        run["scores"] = [reference.score(run["technique"], text) for text in run["rules"]]
        # A request that produced nothing fails every check rather than vanishing.
        scores += run["scores"] or [dict.fromkeys(CHECKS, False)]
        by_technique.setdefault(run["technique"], []).append(run["rules"])
    steady = [s for s in map(steadiness, by_technique.values()) if s]
    summary = {
        "requests": len(data["runs"]),
        "rules": sum(len(r["rules"]) for r in data["runs"]),
        **{check: _mean([float(s[check]) for s in scores]) for check in CHECKS},
        "all_four": _mean([float(all(s[c] for c in CHECKS)) for s in scores]),
        "steadiness": {k: _mean([s[k] for s in steady]) for k in steady[0]} if steady else None,
    }
    data["summary"] = summary
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--techniques", type=Path, default=HERE / "techniques.json", help="technique list")
    args = parser.parse_args()
    spec = json.loads(args.techniques.read_text(encoding="utf-8"))
    if spec["sigmahq_commit"] != sigmahq.COMMIT:
        sys.exit(f"{args.techniques.name} is out of date: run evals/build_reference.py")
    reference = Reference(spec["techniques"], sigmahq.load())
    for path in args.files:
        data = json.loads(path.read_text(encoding="utf-8"))
        summary = score_file(data, reference)
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        print(f"\n{path.stem}: {summary['rules']} rules from {summary['requests']} requests")
        for key in (*CHECKS, "all_four"):
            print(f"  {key:18} {summary[key]:.0%}")
        for key, value in (summary["steadiness"] or {}).items():
            print(f"  {key:18} {value:.2f}")


if __name__ == "__main__":
    main()
