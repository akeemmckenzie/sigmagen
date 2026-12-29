"""Central configuration loaded from environment variables via python-dotenv."""
from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

# ---------------------------------------------------------------------------
# Directories
# ---------------------------------------------------------------------------

BASE_DIR: Path = Path(__file__).resolve().parent.parent
DATA_DIR: Path = Path(os.getenv("SIGMAGEN_DATA_DIR", "")) or (BASE_DIR / "data")
ATTACK_DIR: Path = DATA_DIR / "attack"
SIGMA_DIR: Path = DATA_DIR / "sigma"
CHROMA_DIR: Path = DATA_DIR / "chroma"

for _d in (DATA_DIR, ATTACK_DIR, SIGMA_DIR, CHROMA_DIR):
    _d.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# ATT&CK data source
# ---------------------------------------------------------------------------

ATTACK_JSON_URL: str = (
    "https://raw.githubusercontent.com/mitre/cti/master/"
    "enterprise-attack/enterprise-attack.json"
)
ATTACK_JSON_PATH: Path = ATTACK_DIR / "enterprise-attack.json"

# ---------------------------------------------------------------------------
# Sigma data source
# ---------------------------------------------------------------------------

SIGMA_REPO_URL: str = "https://github.com/SigmaHQ/sigma.git"
SIGMA_REPO_DIR: Path = SIGMA_DIR / "sigma"
SIGMA_STABLE_RULES_DIR: Path = SIGMA_REPO_DIR / "rules"

# ---------------------------------------------------------------------------
# ChromaDB
# ---------------------------------------------------------------------------

ATTACK_COLLECTION: str = "attack_techniques"
SIGMA_COLLECTION: str = "sigma_rules"
CHROMA_BATCH_SIZE: int = 256

# ---------------------------------------------------------------------------
# Embedding model
# ---------------------------------------------------------------------------

EMBEDDING_MODEL: str = os.getenv("EMBEDDING_MODEL", "all-MiniLM-L6-v2")

# ---------------------------------------------------------------------------
# LLM provider
# ---------------------------------------------------------------------------

LLM_PROVIDER: str = os.getenv("LLM_PROVIDER", "anthropic").lower()
ANTHROPIC_API_KEY: str = os.getenv("ANTHROPIC_API_KEY", "")
ANTHROPIC_MODEL: str = os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-6")
OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
OPENAI_MODEL: str = os.getenv("OPENAI_MODEL", "gpt-4o")

# ---------------------------------------------------------------------------
# Generation parameters
# ---------------------------------------------------------------------------

# OpenAI only. Claude's API no longer accepts it: see generation/structured.py.
OPENAI_TEMPERATURE: float = 0.2
OPENAI_MAX_TOKENS: int = 4096
# Newer Claude models think before answering, and that counts towards this limit.
ANTHROPIC_MAX_TOKENS: int = 16_000

# ---------------------------------------------------------------------------
# RAG retrieval
# ---------------------------------------------------------------------------

RAG_TOP_K: int = 5
