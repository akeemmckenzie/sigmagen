"""FastAPI application for SigmaGen — REST API for Sigma rule generation."""
from __future__ import annotations

from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from sigmagen import __version__
from sigmagen.config import EMBEDDING_MODEL, LLM_PROVIDER
from sigmagen.embeddings.pipeline import get_collection_stats
from sigmagen.generation.generator import SigmaGenGenerator
from sigmagen.retrieval.retriever import SigmaGenRetriever

# ---------------------------------------------------------------------------
# Pydantic models
# ---------------------------------------------------------------------------


class GenerateRequest(BaseModel):
    """Request body for rule generation."""

    technique_id: Optional[str] = None
    telemetry: Optional[str] = None
    n_rules: int = Field(default=1, ge=1, le=5)


class RuleOutput(BaseModel):
    """A single generated Sigma rule."""

    yaml: str
    title: str
    level: str
    technique_ids: list[str]
    valid: bool
    validation_errors: list[str]


class GenerateResponse(BaseModel):
    """Response body for rule generation."""

    rules: list[RuleOutput]
    technique_ids: list[str]
    retrieval_context: dict


class StatusResponse(BaseModel):
    """Response body for status endpoint."""

    status: str
    collections: dict[str, int]
    llm_provider: str
    embedding_model: str


# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------

app = FastAPI(
    title="SigmaGen",
    description="AI-powered Sigma rule generation using MITRE ATT&CK and RAG",
    version=__version__,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
async def _startup_check() -> None:
    """Validate that ChromaDB collections exist and have documents."""
    stats = get_collection_stats()
    empty = [name for name, count in stats.items() if count == 0]
    if empty:
        import warnings

        warnings.warn(
            f"The following collections are empty: {', '.join(empty)}. "
            f"Run 'sigmagen ingest all' to populate them before using the API.",
            stacklevel=1,
        )


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@app.get("/health")
async def health() -> dict:
    """Health check endpoint."""
    return {"status": "ok"}


@app.get("/status", response_model=StatusResponse)
async def status() -> StatusResponse:
    """Return collection stats and configuration."""
    stats = get_collection_stats()
    all_ready = all(v > 0 for v in stats.values())
    return StatusResponse(
        status="ready" if all_ready else "needs_ingestion",
        collections=stats,
        llm_provider=LLM_PROVIDER,
        embedding_model=EMBEDDING_MODEL,
    )


@app.post("/generate", response_model=GenerateResponse)
async def generate(req: GenerateRequest) -> GenerateResponse:
    """Generate Sigma rules from a technique ID or telemetry description."""
    technique = (req.technique_id or "").strip()
    telemetry = (req.telemetry or "").strip()

    if technique and telemetry:
        raise HTTPException(
            status_code=422,
            detail="Provide either 'technique_id' or 'telemetry', not both.",
        )
    if not technique and not telemetry:
        raise HTTPException(
            status_code=422,
            detail="Provide either 'technique_id' or 'telemetry'.",
        )

    input_text = technique or telemetry

    try:
        generator = SigmaGenGenerator()
        results = generator.generate(input_text, n_rules=req.n_rules)
    except ValueError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    all_technique_ids: list[str] = []
    rules: list[RuleOutput] = []
    for r in results:
        rules.append(
            RuleOutput(
                yaml=r.raw_yaml,
                title=r.parsed.get("title", "Untitled"),
                level=r.parsed.get("level", ""),
                technique_ids=r.technique_ids,
                valid=r.valid,
                validation_errors=r.validation_errors,
            )
        )
        all_technique_ids.extend(r.technique_ids)

    return GenerateResponse(
        rules=rules,
        technique_ids=sorted(set(all_technique_ids)),
        retrieval_context={
            "input": input_text,
            "n_rules_requested": req.n_rules,
        },
    )


@app.get("/retrieve")
async def retrieve(
    q: str = Query(..., min_length=1, description="Query text (technique ID or description)"),
    n_results: int = Query(default=5, ge=1, le=20),
) -> dict:
    """Query the knowledge base and return raw retrieval results (for debugging)."""
    if not q.strip():
        raise HTTPException(status_code=422, detail="Query cannot be empty or whitespace.")
    try:
        retriever = SigmaGenRetriever()
    except ValueError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    result = retriever.retrieve(q, n_results=n_results)

    return {
        "query": result.query,
        "query_type": result.query_type,
        "techniques": [
            {
                "technique_id": rt.technique.technique_id,
                "name": rt.technique.name,
                "tactics": rt.technique.tactics,
                "score": round(rt.score, 4),
            }
            for rt in result.techniques
        ],
        "sigma_rules": [
            {
                "rule_id": rr.rule.rule_id,
                "title": rr.rule.title,
                "level": rr.rule.level,
                "score": round(rr.score, 4),
            }
            for rr in result.sigma_rules
        ],
    }
