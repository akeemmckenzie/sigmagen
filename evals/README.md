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

Results are saved in `results/`, including every rule, so they can be scored again if a check changes.
