# CyberScope

A local, deterministic repository structure explorer. Submit a public GitHub repository or upload a ZIP, then inspect discovered assets, their relationships, and the source evidence behind them.

Requires Python 3.11+ and Git for GitHub submissions. macOS and Linux are supported by the worker's process and resource limits.

## Run locally

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m uvicorn cyberscope.app:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000. Use one server process and one application instance per data directory. Scan metadata and results persist in `.cyberscope/scans.sqlite3`; set `CYBERSCOPE_DATA_DIR` to change the directory. Submitted source is deleted after each scan.

The dashboard includes a graph, searchable asset inventory, a Relationships view and type filter, coverage report, evidence inspector, scan progress, and recent scans. Dashed edges distinguish inferred connections. Cytoscape is bundled locally, so ZIP analysis and graph rendering require no internet connection. GitHub retrieval requires network access.

## Current scope

Milestone 1 covers Python modules and imports, literal Flask/FastAPI routes, literal Django URL patterns, dependency manifests, Dockerfiles, and Compose declarations.

Milestone 2 adds bounded relationship intelligence:

- Module-level Python function calls and imported helpers.
- JavaScript/TypeScript `fetch` and imported Axios calls, including relative imports of exported Axios clients with literal base URLs.
- Frontend-to-backend matching using a unique HTTP method and effective literal route path, including FastAPI routers and Flask blueprint prefixes.
- API-to-database chains through explicit SQLite, SQLAlchemy, PostgreSQL, MongoDB or Redis client bindings and supported SQLAlchemy session factories.
- Recognized Flask/Django authentication decorators and FastAPI security dependencies, including inherited application/router dependencies. Optional authentication and middleware alone do not establish route protection.
- Literal outbound Python/frontend HTTP calls grouped by external origin. Credentials, query values and database connection strings are not retained.

Unsupported and malformed files appear in coverage. Ambiguous routes, dynamic URLs and prefixes, arbitrary wrappers, class methods and runtime proxies remain unresolved. A route with no recognized authentication guard is labeled unresolved. Relationships require source evidence, and cross-file method/path matches and route/database chains are labeled inferred. Submitted code is never executed, and submitted dependencies are never installed.

Attack-surface rules, trust boundaries, secret detection, dependency vulnerability checks, and risk scoring remain deferred. Static declarations do not establish runtime reachability or security. See [the prototype contract](docs/PROTOTYPE.md) for parser scope and ingestion limits.

## Try Milestone 2

Upload [examples/relationship-demo.zip](examples/relationship-demo.zip) to the prototype. It demonstrates frontend requests, nested route prefixes, a handler/helper/SQLite chain, bearer authentication declarations, and an external HTTP integration. The [demo source](examples/relationship-demo/README.md) describes the expected graph. This fixture is for static analysis and is not a configured runnable application.

After updating dependencies, restart the server and submit a new scan to use the new analyzer. Historical scans preserve their original results.

## Verify

```sh
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
node --check cyberscope/static/app.js
```

Tests use temporary repositories and ZIP fixtures, including real worker-process scans through the HTTP API. They require no external repositories or network calls.
