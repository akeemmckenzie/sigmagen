"""Tests for rule generation: the request sent to Claude and the rule built from its answer."""
from __future__ import annotations

import copy
import datetime as dt
import json

import anthropic
import httpx2
import pytest
import yaml

import sigmagen.generation.generator as generator_module
from sigmagen.generation.generator import AnthropicProvider, SigmaGenGenerator
from sigmagen.generation.structured import RULES_SCHEMA, _selection as _blocks, build_rule, dump_rule
from sigmagen.ingestion.attack import AttackTechnique
from sigmagen.retrieval.retriever import RetrievalResult, RetrievedTechnique
from sigmagen.validation.validator import validate_sigma_rule

POWERSHELL = AttackTechnique(
    "T1059.001", "PowerShell", tactics=["execution"], url="https://attack.mitre.org/techniques/T1059/001"
)
ANSWER = {
    "technique_ids": ["T1059.001"],
    "logsource": "category=process_creation product=windows",
    "other_logsource": {"category": "", "product": "", "service": ""},
    "selections": [
        {
            "name": "selection",
            "conditions": [
                {"field": "Image", "modifiers": ["endswith"], "values": ["\\powershell.exe", "\\pwsh.exe"]},
                {"field": "CommandLine", "modifiers": ["contains"], "values": [" -enc "]},
            ],
        },
        {
            "name": "filter_empty_parent",
            "conditions": [{"field": "ParentImage", "modifiers": [], "values": []}],
        },
    ],
    "condition": "selection and not 1 of filter_*",
    "title": "Encoded PowerShell Command.",
    "description": "Detects encoded PowerShell.",
    "falsepositives": ["Software deployment tools"],
    "level": "medium",
}


def _answer(**changes) -> dict:
    return copy.deepcopy(ANSWER) | changes


def _selection(*conditions: tuple) -> list[dict]:
    return [
        {
            "name": "selection",
            "conditions": [{"field": f, "modifiers": m, "values": v} for f, m, v in conditions],
        }
    ]


def _detection(*conditions: tuple):
    rule = build_rule(_answer(selections=_selection(*conditions)), POWERSHELL, {})
    return rule["detection"]["selection"]


@pytest.fixture()
def claude(monkeypatch):
    """A generator whose Claude client talks to a fake server. Records requests."""
    state = {"stop_reason": "end_turn", "rules": [ANSWER], "requests": []}

    def handle(request: httpx2.Request) -> httpx2.Response:
        state["requests"].append(json.loads(request.content))
        return httpx2.Response(
            200,
            json={
                "id": "msg_test", "type": "message", "role": "assistant", "model": "test",
                "stop_reason": state["stop_reason"], "stop_sequence": None,
                "usage": {"input_tokens": 1, "output_tokens": 1},
                "content": [
                    {"type": "thinking", "thinking": "", "signature": "x"},
                    {"type": "text", "text": json.dumps({"rules": state["rules"]})},
                ],
            },
        )

    monkeypatch.setattr(generator_module, "ANTHROPIC_API_KEY", "test")

    class Retriever:
        def retrieve(self, text: str) -> RetrievalResult:
            return RetrievalResult(
                techniques=[RetrievedTechnique(POWERSHELL, 1.0)],
                logsources=[("category=process_creation product=windows", 9)],
                query=text,
                query_type="technique_id",
            )

    monkeypatch.setattr(generator_module, "SigmaGenRetriever", Retriever)
    generator = SigmaGenGenerator(provider_override="anthropic")
    generator._provider._client = anthropic.Anthropic(
        api_key="test",
        max_retries=0,
        http_client=httpx2.Client(transport=httpx2.MockTransport(handle)),
    )
    state["generator"] = generator
    return state


def test_request_has_a_schema_and_no_sampling_settings(claude) -> None:
    """The real SDK accepts the call, and nothing the current API rejects is sent."""
    claude["generator"].generate("T1059.001")
    (request,) = claude["requests"]
    assert not {"temperature", "top_p", "top_k"} & set(request)
    assert request["output_config"]["format"] == {"type": "json_schema", "schema": RULES_SCHEMA}
    assert "exactly 1 Sigma detection rule" in request["messages"][0]["content"]
    assert "category=process_creation product=windows (9 rules)" in request["messages"][0]["content"]


def test_answer_becomes_a_valid_rule(claude) -> None:
    (rule,) = claude["generator"].generate("T1059.001")
    assert rule.valid, rule.validation_errors
    assert rule.technique_ids == ["T1059.001"]


def test_same_answer_gives_the_same_yaml_apart_from_the_id(claude) -> None:
    first, second = (claude["generator"].generate("T1059.001")[0] for _ in range(2))
    strip = lambda text: [line for line in text.splitlines() if not line.startswith("id:")]  # noqa: E731
    assert first.raw_yaml != second.raw_yaml
    assert strip(first.raw_yaml) == strip(second.raw_yaml)


def test_number_of_rules_is_asked_for_and_enforced(claude) -> None:
    claude["rules"] = [ANSWER] * 4
    assert len(claude["generator"].generate("T1059.001", n_rules=3)) == 3
    assert "exactly 3 Sigma" in claude["requests"][0]["messages"][0]["content"]


@pytest.mark.parametrize("reason", ["refusal", "max_tokens", "schema_enforcement_failed"])
def test_unfinished_answers_are_not_used(claude, reason) -> None:
    claude["stop_reason"] = reason
    with pytest.raises(ValueError, match="No rules were generated"):
        claude["generator"].generate("T1059.001")


def test_unusable_answer_is_reported_as_invalid(claude) -> None:
    twice = ("EventID", [], ["1"])
    other = ("EventID", [], ["2"])
    claude["rules"] = [_answer(selections=_selection(twice, other))]
    (rule,) = claude["generator"].generate("T1059.001")
    assert not rule.valid
    assert "several values at once" in rule.validation_errors[0]


def test_missing_key_message(monkeypatch) -> None:
    monkeypatch.setattr(generator_module, "ANTHROPIC_API_KEY", "")
    with pytest.raises(ValueError, match="ANTHROPIC_API_KEY"):
        AnthropicProvider()


def test_fixed_fields_come_from_code() -> None:
    rule = build_rule(_answer(technique_ids=["T9999"]), POWERSHELL, {}, today=dt.date(2026, 1, 2))
    assert rule["tags"] == ["attack.execution", "attack.t1059.001"]
    assert "date: 2026-01-02\n" in dump_rule(rule)
    assert rule["references"] == [POWERSHELL.url]
    assert rule["title"] == "Encoded PowerShell Command"
    assert validate_sigma_rule(rule).valid


def test_free_text_keeps_only_retrieved_techniques() -> None:
    answer = _answer(technique_ids=["t1059.001", "T9999"])
    rule = build_rule(answer, None, {"T1059.001": POWERSHELL})
    assert rule["tags"] == ["attack.execution", "attack.t1059.001"]


def test_yaml_round_trip_keeps_backslashes_and_nulls() -> None:
    rule = build_rule(ANSWER, POWERSHELL, {})
    loaded = yaml.safe_load(dump_rule(rule))
    assert loaded["detection"]["selection"]["Image|endswith"] == ["\\powershell.exe", "\\pwsh.exe"]
    assert loaded["detection"]["filter_empty_parent"] == {"ParentImage": None}


def test_logsource_capitals_and_other() -> None:
    listed = _answer(logsource="Category=Process_creation Product=Windows")
    assert build_rule(listed, POWERSHELL, {})["logsource"] == {
        "category": "process_creation", "product": "windows",
    }
    custom = _answer(logsource="other", other_logsource={"category": "", "product": "acme", "service": ""})
    assert build_rule(custom, POWERSHELL, {})["logsource"] == {"product": "acme"}


def test_values() -> None:
    assert _detection(("EventID", [], ["4688"])) == {"EventID": 4688}
    assert _detection(("CommandLine", ["contains"], ["4688"])) == {"CommandLine|contains": "4688"}
    assert _detection(("Hash", ["exists"], ["true"])) == {"Hash|exists": True}
    assert _detection(("", [], ["evil", "bad"])) == ["evil", "bad"]


def test_repeated_field_means_both_must_match() -> None:
    assert _detection(
        ("CommandLine", ["contains"], ["a"]), ("CommandLine", ["contains"], ["b"])
    ) == {"CommandLine|contains|all": ["a", "b"]}


@pytest.mark.parametrize(
    "conditions",
    [
        [["a"], ["b", "c"], ["d"]],
        [["a"], ["b", "c"]],
        [["a", "b"], ["c", "d"]],
        [["a", "b"], ["b", "c", "d"], ["a"]],
        [["a", "b"], ["a", "c"], ["b", "d"], ["c", "d"]],
        [["a"], ["a"]],
        [["a"], ["a", "b"], ["c", "d"]],
    ],
)
def test_repeated_field_keeps_its_meaning(conditions) -> None:
    """The blocks together match exactly the texts that satisfy every condition."""
    from itertools import chain, combinations

    blocks = _blocks([{"field": "C", "modifiers": ["contains"], "values": v} for v in conditions])

    def check(key: str, value, text: str) -> bool:
        values = value if isinstance(value, list) else [value]
        return (all if key.endswith("|all") else any)(v in text for v in values)

    for letters in chain.from_iterable(combinations("abcd", n) for n in range(5)):
        text = "".join(letters)
        expected = all(any(v in text for v in values) for values in conditions)
        assert all(check(k, v, text) for b in blocks for k, v in b.items()) == expected


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ("selection_a and not filter", "(selection_a and selection_a_2) and not filter"),
        ("selection_b and not filter", "selection_b and not filter"),
        ("1 of selection_*", "((selection_a and selection_a_2) or selection_b)"),
        ("all of selection_*", "((selection_a and selection_a_2) and selection_b)"),
        ("selection_b and not 1 of filter*", "selection_b and not 1 of filter*"),
        ("all of them", "((selection_a and selection_a_2) and selection_b and filter)"),
    ],
)
def test_condition_covers_a_split_selection(condition, expected) -> None:
    contains = [("CommandLine", ["contains"], ["a", "b"]), ("CommandLine", ["contains"], ["c", "d"])]
    plain = ("Image", ["endswith"], ["x.exe"])
    selections = [
        _selection(*contains)[0] | {"name": "selection_a"},
        _selection(plain)[0] | {"name": "selection_b"},
        _selection(plain)[0] | {"name": "filter"},
    ]
    rule = build_rule(_answer(selections=selections, condition=condition), POWERSHELL, {})
    assert rule["detection"]["condition"] == expected
    assert rule["detection"]["selection_a_2"] == {"CommandLine|contains": ["c", "d"]}
    assert validate_sigma_rule(rule).valid
    assert "&id" not in dump_rule(rule)


def test_prompt_lists_log_sources_and_titles() -> None:
    from sigmagen.generation.prompts import build_generation_prompt

    result = RetrievalResult(
        logsources=[("category=process_creation product=windows", 9)],
        existing_titles=["Known Rule"],
        query="T1059.001",
        query_type="technique_id",
    )
    prompt = build_generation_prompt(result, "T1059.001", structured=True)
    assert "category=process_creation product=windows (9 rules)" in prompt
    assert "- Known Rule" in prompt
