"""Checks the real embedding model. Downloads about 80 MB the first time."""
from __future__ import annotations

import numpy as np
from chromadb.utils.embedding_functions.onnx_mini_lm_l6_v2 import ONNXMiniLM_L6_V2

from sigmagen.embeddings.model import embed


def test_vectors_match_chromadb_for_mixed_lengths() -> None:
    """Batching must not change the vectors, or existing knowledge bases would break."""
    texts = [f"rule {i} " + "powershell download " * (i * 7 % 200) for i in range(70)]
    ours = np.array(embed(texts))
    reference = np.array(ONNXMiniLM_L6_V2(preferred_providers=["CPUExecutionProvider"])(texts))
    assert np.allclose(ours, reference, atol=1e-4)


def test_empty_input() -> None:
    assert embed([]) == []
