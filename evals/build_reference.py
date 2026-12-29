"""Rebuild the lists taken from SigmaHQ. Run after changing COMMIT in sigmahq.py.

Writes the logsources Claude may choose from (shipped in the package) and, for each
technique in techniques*.json, the logsources that existing rules for it use.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import sigmahq

HERE = Path(__file__).parent
SHIPPED = HERE.parent / "sigmagen" / "generation" / "logsources.txt"


def main() -> None:
    rules = sigmahq.load()
    known = sorted({sigmahq.label(r["logsource"]) for r in rules} - {""})
    SHIPPED.write_text(
        f"# Logsources used by SigmaHQ rules at commit {sigmahq.COMMIT[:12]}.\n"
        "# Made by evals/build_reference.py. Do not edit by hand.\n" + "\n".join(known) + "\n",
        encoding="utf-8",
    )

    for path in sorted(HERE.glob("techniques*.json")):
        fill(path, rules)
    print(f"{len(rules)} rules, {len(known)} known logsources")


def fill(path: Path, rules: list[dict]) -> None:
    """Count the logsources SigmaHQ uses for each technique in one list."""
    print(path.name)
    spec = json.loads(path.read_text(encoding="utf-8"))
    for tid, entry in spec["techniques"].items():
        wanted = tid.lower()
        counts = Counter(
            sigmahq.label(r["logsource"])
            for r in rules
            if any(t == wanted or t.startswith(wanted + ".") for t in sigmahq.technique_tags(r))
        )
        entry["logsources"] = dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))
        print(f"{tid:10} {sum(counts.values()):4} rules, {len(counts)} logsources  {entry['name']}")
    spec["sigmahq_commit"] = sigmahq.COMMIT
    path.write_text(json.dumps(spec, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
