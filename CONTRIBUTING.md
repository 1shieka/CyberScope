# Contributing

Thanks for helping improve CyberScope. Bug reports, new framework rules and UI fixes are all welcome.

## Setup

```sh
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/cyberscope            # http://localhost:8000
.venv/bin/python -m pytest -q
node --check cyberscope/static/app.js
```

## Ground rules

- **Never execute submitted code.** Analysis is static: AST and Tree-sitter parsing plus config files. No imports, no `eval`, no network calls to scanned targets.
- **Every asset and relationship needs evidence:** file, line range and the rule ID that produced it. If a rule can't point at source, it doesn't belong.
- **Be honest about uncertainty.** Mark multi-hop or cross-file links as `inferred`, and record parser limits in coverage instead of guessing.
- **Don't persist secrets.** Strip credentials, query strings and raw source before anything reaches storage.

## Adding a detection rule

1. Add or extend the extractor in `cyberscope/analysis/` (`discovery.py`, `frontend.py`, `relationships.py`, `surface.py`).
2. Add a small fixture repository in a test under `tests/` showing what is detected **and** what is deliberately left unresolved.
3. Document the rule's scope in [`docs/analysis-rules.md`](docs/analysis-rules.md).

## Pull requests

Keep PRs focused, include tests, and describe what changes in the graph for a sample repository. A screenshot helps for UI changes. If you change the UI, refresh the demo with `python scripts/build_demo.py generate`.
