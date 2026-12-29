"""Tests for the RAG retrieval module."""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

import sigmagen.embeddings.pipeline as pipeline
import sigmagen.retrieval.retriever as retriever_module
from sigmagen.ingestion.attack import AttackTechnique
from sigmagen.ingestion.sigma import SigmaRule
from sigmagen.retrieval.retriever import SigmaGenRetriever, TECHNIQUE_ID_RE


@pytest.fixture(autouse=True)
def _no_model_download():
    """Vectors are not what these tests check, so skip the 80 MB model."""
    with patch("sigmagen.retrieval.retriever.embed", return_value=[[0.0] * 384]):
        yield


def test_technique_id_regex_matches_base() -> None:
    """The regex should match base technique IDs like T1059."""
    assert TECHNIQUE_ID_RE.match("T1059")


def test_technique_id_regex_matches_subtechnique() -> None:
    """The regex should match sub-technique IDs like T1059.001."""
    assert TECHNIQUE_ID_RE.match("T1059.001")


def test_technique_id_regex_case_insensitive() -> None:
    """The regex should match lowercase t1059.001."""
    assert TECHNIQUE_ID_RE.match("t1059.001")


def test_technique_id_regex_rejects_freetext() -> None:
    """Free text should not match the technique ID regex."""
    assert not TECHNIQUE_ID_RE.match("powershell download cradle")


def test_technique_id_regex_rejects_partial() -> None:
    """Partial technique IDs should not match."""
    assert not TECHNIQUE_ID_RE.match("T10")


@patch("sigmagen.retrieval.retriever.get_collection")
def test_retrieve_dispatches_technique_id(mock_get_col: MagicMock) -> None:
    """Input matching TXXXX.XXX should be routed as technique_id query type."""
    mock_col = MagicMock()
    mock_col.query.return_value = {"metadatas": [[]], "distances": [[]]}
    mock_col.get.return_value = {"metadatas": []}
    mock_get_col.return_value = mock_col

    retriever = SigmaGenRetriever()
    result = retriever.retrieve("T1059.001")
    assert result.query_type == "technique_id"
    assert result.query == "T1059.001"


@patch("sigmagen.retrieval.retriever.get_collection")
def test_retrieve_dispatches_telemetry(mock_get_col: MagicMock) -> None:
    """Free text input should be routed as telemetry query type."""
    mock_col = MagicMock()
    mock_col.query.return_value = {"metadatas": [[]], "distances": [[]]}
    mock_col.get.return_value = {"metadatas": []}
    mock_get_col.return_value = mock_col

    retriever = SigmaGenRetriever()
    result = retriever.retrieve("powershell download cradle")
    assert result.query_type == "telemetry"


@patch("sigmagen.retrieval.retriever.get_collection")
def test_retrieve_by_technique_id_normalises_input(mock_get_col: MagicMock) -> None:
    """Technique ID input should be uppercased."""
    mock_col = MagicMock()
    mock_col.query.return_value = {"metadatas": [[]], "distances": [[]]}
    mock_col.get.return_value = {"metadatas": []}
    mock_get_col.return_value = mock_col

    retriever = SigmaGenRetriever()
    result = retriever.retrieve_by_technique_id("  t1059.001  ")
    assert result.query == "T1059.001"


@patch("sigmagen.retrieval.retriever.get_collection")
def test_retrieve_by_telemetry_truncates_input(mock_get_col: MagicMock) -> None:
    """Telemetry text should be truncated to 1000 characters."""
    mock_col = MagicMock()
    mock_col.query.return_value = {"metadatas": [[]], "distances": [[]]}
    mock_col.get.return_value = {"metadatas": []}
    mock_get_col.return_value = mock_col

    retriever = SigmaGenRetriever()
    long_text = "x" * 2000
    result = retriever.retrieve_by_telemetry(long_text)
    assert len(result.query) == 1000


def _rule(rule_id: str, technique: str, category: str) -> SigmaRule:
    return SigmaRule(
        rule_id=rule_id,
        title=f"Rule {rule_id}",
        tags=[f"attack.{technique}"],
        logsource={"category": category, "product": "windows"},
        detection={"selection": {"a": "b"}, "condition": "selection"},
        file_path=f"rules/{rule_id}.yml",
    )


def test_technique_lookup_finds_tagged_rules(tmp_path, monkeypatch) -> None:
    """A real ChromaDB returns the rules tagged with the technique, with their YAML."""
    monkeypatch.setattr(pipeline, "CHROMA_DIR", tmp_path / "chroma")
    monkeypatch.setattr(pipeline, "embed", lambda texts: [[1.0, 0.0] for _ in texts])
    monkeypatch.setattr(retriever_module, "embed", lambda texts: [[1.0, 0.0] for _ in texts])
    monkeypatch.setattr(retriever_module, "SIGMA_REPO_DIR", tmp_path)
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules" / "rule-0001.yml").write_text("title: on disk", encoding="utf-8")
    pipeline.embed_attack_techniques([AttackTechnique("T1059.001", "PowerShell")])
    others = [_rule(f"other-{i:03}", "t1003", "file_event") for i in range(20)]
    tagged = [
        _rule("rule-0001", "t1059.001", "process_creation"),
        _rule("rule-0002", "t1059.001", "process_creation"),
        _rule("rule-0003", "t1059.001", "ps_script"),
    ]
    pipeline.embed_sigma_rules(others + tagged)

    result = SigmaGenRetriever().retrieve("T1059.001", n_results=3)

    assert {r.rule.rule_id for r in result.sigma_rules[:3]} == {r.rule_id for r in tagged}
    assert "title: on disk" in {r.rule.raw_yaml for r in result.sigma_rules}
    assert result.logsources == [
        ("category=process_creation product=windows", 2),
        ("category=ps_script product=windows", 1),
    ]


def test_knowledge_base_from_another_model_is_refused(tmp_path, monkeypatch) -> None:
    """Vectors from different models cannot be compared, so say so instead of guessing."""
    monkeypatch.setattr(pipeline, "CHROMA_DIR", tmp_path / "chroma")
    monkeypatch.setattr(pipeline, "embed", lambda texts: [[1.0, 0.0] for _ in texts])
    pipeline.embed_attack_techniques([AttackTechnique("T1059", "x")])
    monkeypatch.setattr(pipeline, "EMBEDDING_MODEL", "some-other-model")
    with pytest.raises(ValueError, match="--force"):
        pipeline.get_collection("attack_techniques")
