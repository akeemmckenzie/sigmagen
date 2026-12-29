"""Tests for the scoring in evals/, so a change in scores means a change in rules."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml

pytest.importorskip("sigma.collection", reason="pySigma needs Python 3.11 or later")
EVALS = Path(__file__).resolve().parent.parent / "evals"
if not EVALS.exists():
    pytest.skip("evals/ is only in the repository", allow_module_level=True)
sys.path.insert(0, str(EVALS))

import score  # noqa: E402

EXISTING = {
    "title": "Existing Rule",
    "logsource": {"category": "process_creation", "product": "windows"},
    "detection": {"selection": {"Image|endswith": ["\\a.exe", "\\b.exe"]}, "condition": "selection"},
}
REFERENCE = score.Reference(
    {"T1059.001": {"tactics": ["execution"], "logsources": {"category=process_creation product=windows": 1}}},
    [EXISTING],
)


def _score(**changes) -> dict:
    rule = {
        "title": "New Rule",
        "status": "experimental",
        "logsource": EXISTING["logsource"],
        "tags": ["attack.execution", "attack.t1059.001"],
        "detection": {"selection": {"CommandLine|contains": "x"}, "condition": "selection"},
        "level": "low",
    } | changes
    return REFERENCE.score("T1059.001", yaml.safe_dump(rule))


def test_good_rule_passes_everything() -> None:
    result = _score()
    assert all(result[c] for c in score.CHECKS), result


@pytest.mark.parametrize(
    ("check", "changes"),
    [
        ("valid", {"detection": {"selection": {"a": "b"}, "condition": "selection and missing"}}),
        ("tags", {"tags": ["attack.execution", "attack.t1003"]}),
        ("tags", {"tags": ["attack.t1059.001"]}),
        ("logsource", {"logsource": {"category": "webserver"}}),
        ("original", {"detection": {"s": {"Image|endswith": ["\\B.exe", "\\a.exe"]}, "condition": "s"}}),
        ("original", {"title": "existing rule"}),
    ],
)
def test_each_check_fails_alone(check: str, changes: dict) -> None:
    result = _score(**changes)
    assert [c for c in score.CHECKS if not result[c]] == [check]


def test_steadiness() -> None:
    text = yaml.safe_dump(EXISTING)
    assert set(score.steadiness([[text], [text]]).values()) == {1.0}
    assert score.steadiness([[text], []])["same_logsource"] == 0.0
