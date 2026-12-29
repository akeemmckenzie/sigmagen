# Measuring rule quality

A fixed set of 12 ATT&CK techniques ([techniques.json](techniques.json)) and four checks on every
generated rule:

| Check | Passes when |
|-------|-------------|
| `valid` | pySigma, the reference Sigma parser, accepts the rule and its condition |
| `tags` | the tags name the requested technique, one of its tactics, and no other technique |
| `logsource` | SigmaHQ rules for the same technique already use that log source |
| `original` | under 80% of its field/value pairs match any one SigmaHQ rule, and the title is new |

It also measures steadiness: how alike the rules are when the same request is repeated.

SigmaHQ is pinned to one commit ([sigmahq.py](sigmahq.py)), so scores stay comparable.

What this does not measure: whether a rule catches real attacks, or how many false alarms it raises.
Since 0.2.0 SigmaGen sets the tags itself for technique requests, so `tags` then checks the code, not
the model's judgement.

## Running it

```bash
pip install -e ".[dev,evals]"                          # Python 3.11 or later
sigmagen ingest all
python evals/generate.py my-change                     # shows the plan, sends nothing
python evals/generate.py my-change --max-usd 3 --yes   # calls the API and costs money
python evals/score.py evals/results/*.json             # free, can be repeated
```

To repeat the comparison with 0.1.2, the last version that used `temperature`, see
[compare.sh](compare.sh).

## Without an API key

[offline.py](offline.py) writes out the exact prompts, takes answers from any source and runs them
through the same code and checks. [techniques-unseen.json](techniques-unseen.json) holds 12 more
techniques drawn at random. Prompts must never be tuned on them, so they show whether an improvement
is real.

Results of 2026-12-29, 12 techniques x 3 repeats, answered by Claude Sonnet helpers in Claude Code.
0.1.2 returned three rules per request whatever was asked, so only its first is counted here:

| | 0.1.2 | 0.2.0 | 0.1.2, unseen set | 0.2.0, unseen set |
|---|---|---|---|---|
| `valid` | 100% | 100% | 97% | 100% |
| `tags` | 100% | 100% | 89% | 100% |
| `logsource` | 92% | 92% | 83% | 92% |
| `original` | 100% | 100% | 97% | 100% |
| **All four** | **92%** | **92%** | **67%** | **92%** |
| Same log source when repeated | 1.00 | 0.94 | 0.89 | 0.94 |
| Same level when repeated | 0.94 | 0.83 | 0.94 | 0.89 |
| Detection overlap when repeated | 0.59 | 0.50 | 0.47 | 0.51 |

Read these with care. No request went to the Claude API, so `temperature` played no part, the API's
format check was not exercised, and the helpers' model is not SigmaGen's default model. Each helper
answered 12 requests in one sitting. With 36 requests, a few points of difference mean nothing. The
0.2.0 prompt was tuned on the first set, not on the unseen one. The remaining `logsource` failures
are file creation for Launch Agents and ransom notes, which is a sensible place to look but not one
SigmaHQ uses for those techniques.

Results are saved in `results/`, including every rule, so they can be scored again if a check changes.
