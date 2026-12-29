"""Turns text into vectors.

The default model runs on onnxruntime, which ChromaDB already installs, so PyTorch
is not needed. Its vectors match the ones sentence-transformers produced for the same
model in SigmaGen 0.1, so knowledge bases built with 0.1 keep working.
"""
from __future__ import annotations

from functools import lru_cache

import numpy as np

from sigmagen.config import EMBEDDING_MODEL

DEFAULT_MODEL = "all-MiniLM-L6-v2"
_BATCH_SIZE = 32


@lru_cache(maxsize=1)
def _default_model():
    from chromadb.utils.embedding_functions.onnx_mini_lm_l6_v2 import ONNXMiniLM_L6_V2

    model = ONNXMiniLM_L6_V2(preferred_providers=["CPUExecutionProvider"])
    model._download_model_if_not_exists()
    # ChromaDB pads every text to 256 tokens. Padding only to the longest text in
    # each batch gives the same vectors for much less work.
    model.tokenizer.enable_padding(pad_id=0, pad_token="[PAD]")
    return model


@lru_cache(maxsize=1)
def _custom_model():
    try:
        from sentence_transformers import SentenceTransformer
    except ImportError as exc:
        raise ValueError(
            f"EMBEDDING_MODEL is set to '{EMBEDDING_MODEL}', which needs an extra package. "
            "Install it with: pip install 'sigmagen[custom-embeddings]'"
        ) from exc
    return SentenceTransformer(EMBEDDING_MODEL)


def _run_default_model(texts: list[str]) -> np.ndarray:
    """Embed one batch: average the token vectors, then scale to length 1."""
    model = _default_model()
    encoded = model.tokenizer.encode_batch(texts)
    ids = np.array([e.ids for e in encoded], dtype=np.int64)
    mask = np.array([e.attention_mask for e in encoded], dtype=np.int64)
    tokens = model.model.run(
        None,
        {"input_ids": ids, "attention_mask": mask, "token_type_ids": np.zeros_like(ids)},
    )[0]
    weights = mask[..., None].astype(np.float32)
    vectors = (tokens * weights).sum(axis=1) / weights.sum(axis=1)
    return vectors / np.linalg.norm(vectors, axis=1, keepdims=True)


def embed(texts: list[str]) -> list[list[float]]:
    """Return one vector per text, in the same order."""
    if not texts:
        return []
    if EMBEDDING_MODEL != DEFAULT_MODEL:
        return _custom_model().encode(texts, convert_to_numpy=True).tolist()

    # Similar lengths together means less padding.
    order = sorted(range(len(texts)), key=lambda i: len(texts[i]))
    vectors: list[list[float]] = [[] for _ in texts]
    for start in range(0, len(order), _BATCH_SIZE):
        batch = order[start : start + _BATCH_SIZE]
        for i, vector in zip(batch, _run_default_model([texts[i] for i in batch])):
            vectors[i] = vector.tolist()
    return vectors
