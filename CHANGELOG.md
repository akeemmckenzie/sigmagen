# Changelog

## 0.2.0 (not yet released)

Measured against 0.1.2 on one GitHub Linux machine (Python 3.12, no download cache, two runs):

| | 0.1.2 | 0.2.0 |
|---|---|---|
| Install | 87-104 s, 6,536 MB | 24-33 s, 581 MB |
| `sigmagen ingest all` | 92-134 s, 146 MB | 87-109 s, 101 MB |
| Embedding model on disk | 88 MB | 168 MB |
| Five searches | 32-40 s | 5-8 s |

### Changed
- Works with `anthropic` 1.0 and later, including 2.x. Versions before 1.0 are no longer supported.
- `temperature` is no longer sent to Claude, because the API stopped accepting it. Claude now
  answers in a fixed format, and SigmaGen fills in the id, date, tags, reference and layout.
- The prompt asks for the core detection of a technique first, and lists the titles of existing
  rules so they are not repeated. `evals/` measures the effect.
- `--n-rules` is now followed. Before, it was ignored and you got one to three rules.
- Dates are written as `YYYY-MM-DD`, as SigmaHQ does.
- PyTorch is no longer installed. The same embedding model runs on onnxruntime, with the same
  vectors, so an existing knowledge base keeps working. To use another `EMBEDDING_MODEL`, install
  `sigmagen[custom-embeddings]`.
- `ingest` downloads only the SigmaHQ `rules/` folder unless you pass `--full-corpus`.

- `sigmagen serve` only accepts connections from your own computer unless you pass `--host`, and
  other websites can no longer call it from a browser. It has no login, so anyone who could reach
  it could spend your API credit.

### Fixed
- MITRE's detection guidance and data sources are back. MITRE moved them, so they had been missing.
  Run `sigmagen ingest all --force` to add them to an existing knowledge base.
- Searching by technique ID now finds the rules tagged with it. The filter failed silently before.
- Existing rules are now shown to the model in full. Before, it saw only their titles and tags.
- An interrupted SigmaHQ download is no longer mistaken for a finished one.
- The broken `sigma/sigma` submodule link is gone, so the repository checks out normally.

## 0.1.2

- Fixed installation and rule generation on a fresh machine.
