"""Generate rules for the fixed technique list and save them. THIS SPENDS MONEY.

    python evals/generate.py <label> [--repeats 3] [--max-usd 3] --yes

Uses the SigmaGen that is installed, so the same script can run an older release.
Without --yes it only prints what it would do. Score the result with score.py.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from importlib.metadata import version
from pathlib import Path

HERE = Path(__file__).parent
# US dollars per million tokens (input, output). Update when changing model.
PRICES = {"claude-sonnet-4-6": (3.0, 15.0), "claude-sonnet-5-6": (2.0, 10.0)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("label", help="name of the results file")
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--max-usd", type=float, default=3.0, help="stop starting requests here")
    parser.add_argument("--no-temperature", action="store_true", help="drop it from the request")
    parser.add_argument("--yes", action="store_true", help="really call the API")
    args = parser.parse_args()

    from sigmagen.config import ANTHROPIC_MODEL

    if ANTHROPIC_MODEL not in PRICES:
        sys.exit(f"Add the price of {ANTHROPIC_MODEL} to PRICES first.")
    price_in, price_out = PRICES[ANTHROPIC_MODEL]
    techniques = json.loads((HERE / "techniques.json").read_text(encoding="utf-8"))["techniques"]
    jobs = [(t, n) for n in range(args.repeats) for t in techniques]
    print(f"{len(jobs)} requests to {ANTHROPIC_MODEL}, stopping at ${args.max_usd:.2f}")
    if not args.yes:
        sys.exit("Nothing sent. Add --yes to run.")

    from sigmagen.generation.generator import SigmaGenGenerator

    generator = SigmaGenGenerator(provider_override="anthropic")
    usage: list[tuple[int, int]] = []
    messages = generator._provider._client.messages
    send = messages.create

    def record(**request):
        if args.no_temperature:
            request.pop("temperature", None)
        response = send(**request)
        usage.append((response.usage.input_tokens, response.usage.output_tokens))
        return response

    messages.create = record

    def spent() -> float:
        return sum(i * price_in + o * price_out for i, o in usage) / 1e6

    def run(job: tuple[str, int]) -> dict | None:
        technique, repeat = job
        if spent() >= args.max_usd:
            return None
        started = time.monotonic()
        result = {"technique": technique, "repeat": repeat, "rules": [], "error": None}
        try:
            result["rules"] = [r.raw_yaml for r in generator.generate(technique, n_rules=1)]
        except Exception as exc:  # one failed request must not lose the paid-for rest
            result["error"] = f"{type(exc).__name__}: {exc}"
        result["seconds"] = round(time.monotonic() - started, 1)
        return result

    with ThreadPoolExecutor(4) as pool:
        runs = [r for r in pool.map(run, jobs) if r]
    out = {
        "label": args.label,
        "sigmagen": version("sigmagen"),
        "anthropic": version("anthropic"),
        "model": ANTHROPIC_MODEL,
        "temperature_removed": args.no_temperature,
        "date": time.strftime("%Y-%m-%d"),
        "input_tokens": sum(i for i, _ in usage),
        "output_tokens": sum(o for _, o in usage),
        "usd": round(spent(), 4),
        "complete": len(runs) == len(jobs),
        "runs": sorted(runs, key=lambda r: (r["technique"], r["repeat"])),
    }
    path = HERE / "results" / f"{args.label}.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    errors = sum(bool(r["error"]) for r in runs)
    print(f"Saved {path} ({len(runs)}/{len(jobs)} requests, {errors} errors, ${spent():.2f})")


if __name__ == "__main__":
    main()
