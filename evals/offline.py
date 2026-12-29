"""Check rule quality without an API key: answer the prompts some other way.

    python evals/offline.py prompts <dir>            write the exact prompts SigmaGen sends
    python evals/offline.py collect <label> <dir>... turn answers into evals/results/<label>.json

Each <dir> given to "collect" is one repeat and holds <technique>.txt files with the
model's raw answers. Uses the SigmaGen that is installed, so it can run an older release.
Such results are not comparable with generate.py: the model and its settings differ, and
nothing forces an answer into the format the way the API does (bad ones count as errors).
"""
from __future__ import annotations

import argparse
import json
import time
from importlib.metadata import version
from pathlib import Path

HERE = Path(__file__).parent


class Prompted(Exception):
    """Raised to stop once the prompt is known."""


class FileProvider:
    """Stands in for Claude: hands over the prompt, or an answer read from a file."""

    name = "offline"
    structured = False
    answer: str | None = None

    def generate(self, system: str, user: str) -> str:
        if self.answer is None:
            raise Prompted(system, user)
        if self.structured:
            import jsonschema

            from sigmagen.generation.structured import RULES_SCHEMA

            jsonschema.validate(json.loads(self.answer), RULES_SCHEMA)
        return self.answer


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    prompts = sub.add_parser("prompts")
    prompts.add_argument("dir", type=Path)
    collect = sub.add_parser("collect")
    collect.add_argument("label")
    collect.add_argument("dirs", type=Path, nargs="+")
    collect.add_argument("--model", required=True, help="what answered, for the record")
    for command in (prompts, collect):
        command.add_argument("--techniques", type=Path, default=HERE / "techniques.json", help="technique list")
    args = parser.parse_args()

    from sigmagen.generation import generator as module

    provider = FileProvider()
    provider.structured = hasattr(module, "STRUCTURED_SYSTEM_PROMPT")
    module.get_provider = lambda override=None: provider
    generator = module.SigmaGenGenerator()
    techniques = json.loads(args.techniques.read_text(encoding="utf-8"))["techniques"]

    if args.command == "prompts":
        args.dir.mkdir(parents=True, exist_ok=True)
        for technique in techniques:
            try:
                generator.generate(technique, n_rules=1)
            except Prompted as prompt:
                system, user = prompt.args
                text = f"<system>\n{system}\n</system>\n\n<user>\n{user}\n</user>\n"
                (args.dir / f"{technique}.txt").write_text(text, encoding="utf-8")
        if provider.structured:
            from sigmagen.generation.structured import RULES_SCHEMA

            (args.dir / "schema.json").write_text(json.dumps(RULES_SCHEMA), encoding="utf-8")
        return

    runs = []
    for technique in sorted(techniques):
        for repeat, folder in enumerate(args.dirs):
            run = {"technique": technique, "repeat": repeat, "rules": [], "error": None}
            try:
                provider.answer = (folder / f"{technique}.txt").read_text(encoding="utf-8")
                run["rules"] = [r.raw_yaml for r in generator.generate(technique, n_rules=1)]
            except Exception as exc:  # record it; score.py counts it as a failure
                run["error"] = f"{type(exc).__name__}: {str(exc)[:300]}"
            runs.append(run)
    out = {
        "label": args.label,
        "sigmagen": version("sigmagen"),
        "model": args.model,
        "offline": True,
        "date": time.strftime("%Y-%m-%d"),
        "runs": runs,
    }
    path = HERE / "results" / f"{args.label}.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(f"Saved {path} ({len(runs)} answers, {sum(bool(r['error']) for r in runs)} errors)")


if __name__ == "__main__":
    main()
