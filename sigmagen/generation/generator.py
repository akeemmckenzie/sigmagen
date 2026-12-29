"""LLM-powered Sigma rule generation with provider abstraction."""
from __future__ import annotations

import json
import re
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from rich.console import Console

from sigmagen.config import (
    ANTHROPIC_API_KEY,
    ANTHROPIC_MAX_TOKENS,
    ANTHROPIC_MODEL,
    LLM_PROVIDER,
    OPENAI_API_KEY,
    OPENAI_MAX_TOKENS,
    OPENAI_MODEL,
    OPENAI_TEMPERATURE,
)
from sigmagen.generation.prompts import (
    STRUCTURED_SYSTEM_PROMPT,
    YAML_SYSTEM_PROMPT,
    build_generation_prompt,
)
from sigmagen.generation.structured import RULES_SCHEMA, build_rule, dump_rule, parse_answer
from sigmagen.ingestion.attack import AttackTechnique
from sigmagen.retrieval.retriever import RetrievalResult, SigmaGenRetriever
from sigmagen.validation.validator import validate_sigma_rule

console = Console()


# ---------------------------------------------------------------------------
# Provider abstraction
# ---------------------------------------------------------------------------


class LLMProvider(ABC):
    """Abstract base class for LLM providers."""

    name: str
    structured: bool = False  # True if generate() returns JSON matching RULES_SCHEMA

    @abstractmethod
    def generate(self, system: str, user: str) -> str:
        """Send a system + user prompt and return the raw text response."""


class AnthropicProvider(LLMProvider):
    """Anthropic Claude provider."""

    name = "anthropic"
    structured = True

    def __init__(self) -> None:
        """Initialize the Anthropic client."""
        if not ANTHROPIC_API_KEY:
            raise ValueError(
                "ANTHROPIC_API_KEY is not set. "
                "Add it to your .env file or export it as an environment variable."
            )
        import anthropic

        self._client = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)

    def generate(self, system: str, user: str) -> str:
        """Generate text using Claude."""
        message = self._client.messages.create(
            model=ANTHROPIC_MODEL,
            max_tokens=ANTHROPIC_MAX_TOKENS,
            system=system,
            messages=[{"role": "user", "content": user}],
            output_config={"format": {"type": "json_schema", "schema": RULES_SCHEMA}},
        )
        if message.stop_reason != "end_turn":
            reasons = {
                "refusal": "Claude declined this request",
                "max_tokens": "the answer was cut off; ask for fewer rules",
            }
            reason = reasons.get(message.stop_reason, f"stop reason: {message.stop_reason}")
            raise ValueError(f"No rules were generated ({reason}).")
        # Newer models put a thinking block before the text.
        return "".join(block.text for block in message.content if block.type == "text")


class OpenAIProvider(LLMProvider):
    """OpenAI GPT provider."""

    name = "openai"

    def __init__(self) -> None:
        """Initialize the OpenAI client."""
        if not OPENAI_API_KEY:
            raise ValueError(
                "OPENAI_API_KEY is not set. "
                "Add it to your .env file or export it as an environment variable."
            )
        import openai

        self._client = openai.OpenAI(api_key=OPENAI_API_KEY)

    def generate(self, system: str, user: str) -> str:
        """Generate text using GPT."""
        response = self._client.chat.completions.create(
            model=OPENAI_MODEL,
            max_tokens=OPENAI_MAX_TOKENS,
            temperature=OPENAI_TEMPERATURE,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        )
        return response.choices[0].message.content or ""


def get_provider(override: str | None = None) -> LLMProvider:
    """Return an LLM provider based on configuration or override.

    Raises ``ValueError`` if the requested provider's API key is missing.
    """
    provider_name = (override or LLM_PROVIDER).lower()

    if provider_name == "anthropic":
        return AnthropicProvider()
    if provider_name == "openai":
        return OpenAIProvider()

    raise ValueError(
        f"Unknown LLM provider '{provider_name}'. "
        f"Set LLM_PROVIDER to 'anthropic' or 'openai'."
    )


# ---------------------------------------------------------------------------
# Generated rule dataclass
# ---------------------------------------------------------------------------


@dataclass
class GeneratedRule:
    """A single generated Sigma rule with validation results."""

    raw_yaml: str
    parsed: dict = field(default_factory=dict)
    technique_ids: list[str] = field(default_factory=list)
    valid: bool = False
    validation_errors: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Generator
# ---------------------------------------------------------------------------


def _slugify(text: str) -> str:
    """Convert text to a filesystem-safe slug."""
    slug = text.lower().strip()
    slug = re.sub(r"[^\w\s-]", "", slug)
    slug = re.sub(r"[\s_]+", "_", slug)
    slug = slug.strip("_")
    return slug[:80] or "sigma_rule"


def _strip_markdown_fences(text: str) -> str:
    """Remove markdown code fences if the LLM wrapped its output."""
    text = text.strip()
    if text.startswith("```"):
        lines = text.split("\n")
        # Remove first line (```yaml or ```)
        lines = lines[1:]
        # Remove last line if it's ```
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines)
    return text.strip()


class SigmaGenGenerator:
    """Orchestrates retrieval + LLM generation + validation of Sigma rules."""

    def __init__(self, provider_override: str | None = None) -> None:
        """Initialize the retriever and LLM provider."""
        self._retriever = SigmaGenRetriever()
        self._provider = get_provider(override=provider_override)

    def generate(self, input_text: str, n_rules: int = 1) -> list[GeneratedRule]:
        """Generate Sigma rules for the given input.

        1. Retrieve relevant ATT&CK + Sigma context via RAG.
        2. Build prompt and call the LLM.
        3. Parse the response into individual YAML blocks.
        4. Validate each rule.

        Returns a list of ``GeneratedRule`` objects.
        """
        input_text = input_text.strip()
        if not input_text:
            raise ValueError("Input text cannot be empty.")
        if len(input_text) > 10_000:
            input_text = input_text[:10_000]
        if not 1 <= n_rules <= 5:
            raise ValueError(f"n_rules must be between 1 and 5, got {n_rules}")

        # Retrieval
        console.print("[bold blue]Retrieving context from knowledge base...[/bold blue]")
        retrieval_result = self._retriever.retrieve(input_text)
        console.print(
            f"  Retrieved {len(retrieval_result.techniques)} techniques, "
            f"{len(retrieval_result.sigma_rules)} existing rules"
        )

        # Build prompt
        structured = self._provider.structured
        user_prompt = build_generation_prompt(
            retrieval_result, input_text, n_rules=n_rules, structured=structured
        )

        # Call LLM
        console.print(f"[bold blue]Generating rules via {self._provider.name}...[/bold blue]")
        system_prompt = STRUCTURED_SYSTEM_PROMPT if structured else YAML_SYSTEM_PROMPT
        raw_response = self._provider.generate(system_prompt, user_prompt)

        if structured:
            answers = parse_answer(raw_response)[:n_rules]
            console.print(f"  LLM returned {len(answers)} rule(s)")
            return [self._build_and_validate(a, retrieval_result) for a in answers]

        # Parse into individual rule blocks
        blocks = self._split_yaml_blocks(_strip_markdown_fences(raw_response))[:n_rules]
        console.print(f"  LLM returned {len(blocks)} rule(s)")
        return [self._parse_and_validate(block) for block in blocks]

    def generate_to_files(
        self,
        input_text: str,
        output_dir: Path,
        n_rules: int = 1,
    ) -> list[Path]:
        """Generate rules and write valid ones to YAML files.

        Returns a list of paths to the written files.
        """
        rules = self.generate(input_text, n_rules=n_rules)
        output_dir.mkdir(parents=True, exist_ok=True)

        written: list[Path] = []
        for i, rule in enumerate(rules):
            if not rule.valid:
                console.print(
                    f"[yellow]Skipping invalid rule {i + 1}: "
                    f"{', '.join(rule.validation_errors)}[/yellow]"
                )
                continue

            title = rule.parsed.get("title", f"sigma_rule_{i}")
            slug = _slugify(title)
            filename = f"{slug}.yml"
            path = output_dir / filename

            # Avoid overwriting
            counter = 1
            while path.exists():
                path = output_dir / f"{slug}_{counter}.yml"
                counter += 1

            path.write_text(rule.raw_yaml, encoding="utf-8")
            written.append(path)
            console.print(f"[green]Wrote: {path}[/green]")

        return written

    @classmethod
    def _build_and_validate(cls, answer: dict, retrieved: RetrievalResult) -> GeneratedRule:
        """Complete one rule from a structured answer and validate it."""
        candidates = {rt.technique.technique_id: rt.technique for rt in retrieved.techniques}
        requested = None
        if retrieved.query_type == "technique_id":
            requested = candidates.get(retrieved.query)
            if requested is None:
                requested = AttackTechnique(technique_id=retrieved.query, name="")
        try:
            rule = build_rule(answer, requested, candidates)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            return GeneratedRule(
                raw_yaml=json.dumps(answer, indent=2),
                parsed={"title": str(answer.get("title", "Untitled"))}
                if isinstance(answer, dict) else {},
                validation_errors=[f"Could not build a rule from the answer: {exc}"],
            )
        return cls._parse_and_validate(dump_rule(rule))

    @staticmethod
    def _split_yaml_blocks(text: str) -> list[str]:
        """Split LLM response on YAML document separators (---)."""
        blocks: list[str] = []
        current_lines: list[str] = []

        for line in text.split("\n"):
            if line.strip() == "---" and current_lines:
                block = "\n".join(current_lines).strip()
                if block:
                    blocks.append(block)
                current_lines = []
            else:
                current_lines.append(line)

        # Last block
        if current_lines:
            block = "\n".join(current_lines).strip()
            if block:
                blocks.append(block)

        return blocks if blocks else [text.strip()]

    @staticmethod
    def _parse_and_validate(yaml_text: str) -> GeneratedRule:
        """Parse a YAML block and validate it as a Sigma rule."""
        rule = GeneratedRule(raw_yaml=yaml_text)

        try:
            parsed = yaml.safe_load(yaml_text)
        except yaml.YAMLError as exc:
            rule.validation_errors.append(f"YAML parse error: {exc}")
            return rule

        if not isinstance(parsed, dict):
            rule.validation_errors.append("Parsed YAML is not a mapping")
            return rule

        rule.parsed = parsed

        # Extract technique IDs from tags
        tags = parsed.get("tags", [])
        if isinstance(tags, list):
            tid_pattern = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
            for tag in tags:
                m = tid_pattern.match(str(tag))
                if m:
                    rule.technique_ids.append(m.group(1).upper())

        # Ensure the rule has an id field (inject one if missing)
        if "id" not in parsed:
            parsed["id"] = str(uuid.uuid4())
            # Rebuild raw YAML with the id injected
            rule.raw_yaml = yaml.dump(parsed, default_flow_style=False, sort_keys=False)

        # Validate
        validation = validate_sigma_rule(parsed)
        rule.valid = validation.valid
        rule.validation_errors = validation.errors

        return rule
