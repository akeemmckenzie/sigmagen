"""Reads SigmaHQ rules at one fixed commit, so scores can be compared over time."""
from __future__ import annotations

import subprocess
from pathlib import Path

import yaml

COMMIT = "7e5653f48a85fd2e12f79f2ead7451776e49dce0"
URL = "https://github.com/SigmaHQ/sigma.git"
CACHE = Path(__file__).parent / ".cache" / f"sigma-{COMMIT[:12]}"
LOGSOURCE_KEYS = ("category", "product", "service")


def fetch() -> Path:
    """Download the pinned rules once and return the folder that holds them."""
    rules = CACHE / "rules"
    if not rules.exists():
        CACHE.mkdir(parents=True, exist_ok=True)

        def git(*args: str) -> None:
            subprocess.run(["git", "-C", str(CACHE), *args], check=True, timeout=300)

        git("init", "-q")
        git("sparse-checkout", "set", "rules")
        git("fetch", "-q", "--depth=1", "--filter=blob:none", URL, COMMIT)
        git("-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD")
    return rules


def load() -> list[dict]:
    """Return every rule at the pinned commit."""
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    rules = []
    for path in sorted(fetch().rglob("*.yml")):
        for doc in yaml.load_all(path.read_text(encoding="utf-8"), Loader=loader):
            if isinstance(doc, dict) and "detection" in doc and "logsource" in doc:
                rules.append(doc)
    return rules


def label(logsource: dict) -> str:
    """Render a logsource as one string, e.g. ``category=dns_query product=windows``."""
    return " ".join(f"{k}={logsource[k]}" for k in LOGSOURCE_KEYS if logsource.get(k))


def technique_tags(rule: dict) -> set[str]:
    """Return the technique tags of a rule in lower case, without ``attack.``."""
    tags = rule.get("tags")
    tags = tags if isinstance(tags, list) else []
    names = (str(t).lower().removeprefix("attack.") for t in tags if str(t).lower().startswith("attack."))
    return {n for n in names if n[:1] == "t" and n[1:5].isdigit()}
