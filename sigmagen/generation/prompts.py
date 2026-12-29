"""Prompt templates for Sigma rule generation.

Claude answers in a fixed JSON format (``STRUCTURED_SYSTEM_PROMPT``). OpenAI models
still accept ``temperature`` and answer in YAML (``YAML_SYSTEM_PROMPT``).
"""
from __future__ import annotations

from sigmagen.retrieval.retriever import RetrievalResult

MAX_TITLES = 200

YAML_SYSTEM_PROMPT = """\
You are an expert detection engineer specializing in Sigma detection rules and \
the MITRE ATT&CK framework. You have deep knowledge of Windows, Linux, and \
cloud telemetry, SIEM log sources, and adversary tradecraft.

Your task is to generate production-ready Sigma YAML detection rules that a \
SOC analyst can deploy directly into their SIEM with minimal tuning.

Every rule you produce MUST include ALL of the following fields:

  title        — concise, descriptive, starts with a verb or noun
  id           — a freshly generated UUID v4
  status       — experimental
  description  — 2-4 sentences explaining what the rule detects and why it matters
  references   — at least one URL (MITRE technique page, vendor advisory, blog)
  author       — "SigmaGen"
  date         — today's date in YYYY/MM/DD format
  tags         — list including:
                   - MITRE ATT&CK technique IDs in lowercase format: attack.tXXXX.XXX
                   - MITRE tactic name: attack.<tactic> (e.g. attack.execution)
  logsource    — MUST have at least one of: category, product, service
                   Choose the logsource that matches the actual telemetry for the technique.
                   Common patterns:
                     process_creation → category: process_creation, product: windows
                     powershell       → category: ps_script, product: windows
                     network          → category: firewall or proxy
                     file events      → category: file_event
                     registry         → category: registry_event, product: windows
  detection    — MUST contain:
                   - One or more named selection blocks (selection, selection_*) with \
SPECIFIC field-value conditions — never use "selection: *" or match-all patterns
                   - A "condition" key that references the selections by name
                   - For robust rules, use a filter block to suppress known false positives
                   Example detection structure:
                     detection:
                       selection:
                         ParentImage|endswith: '\\cmd.exe'
                         CommandLine|contains|all:
                           - 'certutil'
                           - '-urlcache'
                       filter_legitimate:
                         CommandLine|contains: 'update.microsoft.com'
                       condition: selection and not filter_legitimate
  falsepositives — at least one entry (even if "Unlikely" or "Legitimate admin usage")
  level        — one of: informational, low, medium, high, critical
                   Choose based on confidence and impact:
                     critical = high confidence + high impact
                     high     = high confidence OR high impact
                     medium   = moderate confidence, needs triage
                     low      = noisy but useful for correlation
                     informational = context enrichment only

OUTPUT FORMAT:
- Output ONLY valid Sigma YAML — no markdown code fences, no explanations before or after.
- If generating multiple rules, separate them with a line containing only "---".
- Ensure proper YAML indentation (2 spaces).
- Do NOT wrap the output in ```yaml``` or any other markers.\
"""


STRUCTURED_SYSTEM_PROMPT = """\
You are a detection engineer who writes Sigma rules for SOC analysts. You are given \
an ATT&CK technique or a description of attacker behaviour, plus reference material \
from ATT&CK and SigmaHQ. You return the parts of each rule that need judgement. The \
id, dates, author, references, tags and YAML layout are added afterwards.

Choosing what to detect:
- Write the rule an experienced analyst would write first for this technique: its core, \
best-known behaviour in a commonly collected log. Leave unusual variants for later rules. \
The same request should lead to the same choice every time.
- Cover the common ways that behaviour is carried out in one rule, so that a different \
tool, switch or spelling does not get past it. Do not tie it to one campaign or file name.
- Learn field names, log sources and typical exclusions from the existing SigmaHQ rules. \
They are already deployed, so do not copy one or reuse a title: your rule combines or \
widens what they cover.

Filling in each field:
- technique_ids: IDs from the ATT&CK context that the rule detects.
- logsource: the listed value whose events contain every field you use. Prefer the \
log sources listed for this request. Only when nothing in the list fits, use \
"other" and fill in other_logsource; otherwise leave its three fields empty.
- selections: each has a name and conditions that must all match. Name the main one \
"selection" (or "selection_<what>" when there are several) and exclusions \
"filter_<what>". Use the field names SigmaHQ uses for that log source. Values within \
a condition are alternatives unless the "all" modifier is present. Leave values empty \
to match an empty field. For a keyword search, leave field empty. Never write a \
selection that matches everything.
- Matching on a program: use the field Image with the endswith modifier and a leading \
backslash (on Linux and macOS, a slash).
- condition: refers to every selection by name, for example \
"selection and not 1 of filter_*".
- title: at most 100 characters, naming the behaviour, with no full stop.
- description: two or three sentences on what is detected and why it matters.
- falsepositives: concrete legitimate causes.
- level: critical only when a match almost always means compromise; high when it \
rarely has a legitimate cause; medium when it needs triage; low when it is common \
and useful only alongside other signals; informational for context only.\
"""


def build_generation_prompt(
    retrieval_result: RetrievalResult,
    user_input: str,
    n_rules: int = 1,
    structured: bool = False,
) -> str:
    """Build the user-turn prompt from retrieval context and user input.

    Includes:
    - The user's original input
    - Retrieved ATT&CK technique metadata
    - Up to 3 most relevant existing Sigma rules as examples
    - Generation instructions
    """
    sections: list[str] = []

    # --- User request ---
    sections.append(f"## User Request\n{user_input}")

    # --- ATT&CK context ---
    if retrieval_result.techniques:
        sections.append("## ATT&CK Technique Context")
        for rt in retrieval_result.techniques[:3]:
            t = rt.technique
            block = [f"**{t.technique_id} — {t.name}** (relevance: {rt.score:.2f})"]
            if t.tactics:
                block.append(f"  Tactics: {', '.join(t.tactics)}")
            if t.platforms:
                block.append(f"  Platforms: {', '.join(t.platforms)}")
            if t.data_sources:
                block.append(f"  Data Sources: {', '.join(t.data_sources)}")
            if t.detection:
                det_text = t.detection[:1500]
                block.append(f"  Detection Guidance:\n    {det_text}")
            sections.append("\n".join(block))

    # --- Existing Sigma rule examples ---
    if retrieval_result.sigma_rules:
        sections.append("## Existing SigmaHQ Rules")
        for rr in retrieval_result.sigma_rules[:3]:
            r = rr.rule
            example_parts = [f"### {r.title} (relevance: {rr.score:.2f})"]
            if r.raw_yaml:
                # Show the raw YAML so the LLM can learn the format
                yaml_preview = r.raw_yaml[:1500]
                example_parts.append(yaml_preview)
            else:
                # Reconstruct from metadata
                example_parts.append(f"  Level: {r.level}")
                example_parts.append(f"  Logsource: {r.logsource}")
                if r.technique_ids:
                    example_parts.append(f"  Techniques: {', '.join(r.technique_ids)}")
            sections.append("\n".join(example_parts))

    # --- Log sources ---
    if structured and retrieval_result.logsources:
        lines = [f"- {label} ({n} rules)" for label, n in retrieval_result.logsources]
        sections.append(
            "## Log Sources Used by SigmaHQ Rules for This Request\n" + "\n".join(lines)
        )
    if structured and retrieval_result.existing_titles:
        titles = retrieval_result.existing_titles[:MAX_TITLES]
        sections.append(
            "## Titles of Existing Rules for This Technique\n"
            + "\n".join(f"- {title}" for title in titles)
        )

    # --- Instructions ---
    count = "exactly 1 Sigma detection rule" if n_rules == 1 else (
        f"exactly {n_rules} Sigma detection rules, each for a different detection angle"
    )
    instructions = f"## Instructions\nGenerate {count} for the request above."
    if not structured:
        instructions += (
            "\n\nUse the ATT&CK context and existing Sigma examples above as reference "
            "for detection logic and logsource selection.\n\n"
            "Output only valid YAML. If generating multiple rules, separate them "
            "with --- on its own line."
        )
    sections.append(instructions)

    return "\n\n".join(sections)
