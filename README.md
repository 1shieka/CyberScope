# CyberScope

**Map the real attack surface of a codebase from source, and find the security flaws along it.**

CyberScope finds an application's entry points, authentication boundaries and sensitive sinks, traces the execution paths between them, and follows user input along those paths to flag injection flaws, insecure configuration and missing authentication. Each node, edge and finding links back to the file, line and rule that produced it.

[![CI](https://github.com/1shieka/CyberScope/actions/workflows/ci.yml/badge.svg)](https://github.com/1shieka/CyberScope/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-3776ab)
[![License: MIT](https://img.shields.io/badge/license-MIT-34d399)](LICENSE)

<!-- Add a screenshot or GIF of the graph here: docs/screenshot.png -->

- **Static and deterministic.** It uses AST and Tree-sitter parsing only. Submitted code is never executed, and no AI or external APIs are involved.
- **Evidence first.** Every finding carries `path:line`, an extraction rule ID, and a *discovered* or *inferred* status.
- **Local by default.** Source is deleted after each scan, and secrets are stripped before anything is stored.

## Quick start

Requires Python 3.11+ and Git. Runs on macOS and Linux.

```sh
git clone https://github.com/1shieka/CyberScope.git && cd CyberScope
python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/cyberscope
```

Open <http://localhost:8000>. Paste a public GitHub URL, or upload a ZIP of a local folder (up to 25 MiB). To try it immediately, upload [`examples/vulnerable-demo.zip`](examples/vulnerable-demo.zip), a small notes app with deliberately planted flaws ([expected findings](examples/vulnerable-demo/README.md)), or [`examples/relationship-demo.zip`](examples/relationship-demo.zip) for cross-file relationships.

Options: `cyberscope --port 9000 --data-dir ~/.cyberscope`. Results persist in `.cyberscope/scans.sqlite3` in the current directory unless `--data-dir` or `CYBERSCOPE_DATA_DIR` is set.

## What it shows

| View | What you get |
|---|---|
| **Graph** | Entry points → auth boundaries → handlers/services → data stores and sinks. Click a node to trace its callers and its full outgoing chain. |
| **Findings** | Security flaws ranked by severity and reachability, each with a step-by-step data-flow trace from the HTTP input to the dangerous call, a CWE, and a fix. |
| **Attack paths** | End-to-end paths from an external entry point to a database, external API or sensitive operation. |
| **Assessment** | Public vs. authenticated entry points, user inputs, file upload/download, command execution, and unprotected paths to sensitive operations. |
| **Inventory / Relationships** | Every asset and edge, filterable, with its evidence. |
| **Coverage** | What was parsed, what was skipped, and why. |

## What it detects

| Area | Supported |
|---|---|
| Backend routes | FastAPI, Flask, Django, Starlette: literal routes, `include_router` / blueprint prefixes |
| Frontend callers | TypeScript / JavaScript `fetch` and Axios with literal URLs and `baseURL` |
| Auth boundaries | FastAPI `OAuth2PasswordBearer` / `HTTPBearer` / `APIKey*` via `Depends`, Flask-Login, Flask-JWT-Extended, Django login/permission decorators, auth middleware |
| User input | Path, query and body parameters, file uploads |
| Data stores | SQLite, PostgreSQL, MySQL, MongoDB, Redis, SQLAlchemy, Tortoise, Peewee |
| Sensitive sinks | `subprocess.*`, `os.system`, file upload/download (`UploadFile`, `FileResponse`, `send_file`) |
| External services | `requests`, `httpx`, `urllib`, boto3, Stripe, SendGrid, Twilio, OpenAI |
| Infrastructure | Dockerfile `EXPOSE`, Compose services and published ports |

## Security findings

| Kind | Rules |
|---|---|
| Taint (user input → sink) | SQL injection, OS command and argument injection, code injection (`eval`/`exec`), unsafe deserialization (`pickle`, unsafe YAML), path traversal, SSRF, template injection, XSS, open redirect |
| Configuration | Debug mode, TLS verification disabled, unsafe `yaml.load`, permissive CORS, unverified JWT signatures, weak hashes, hardcoded secrets (the value is never stored) |
| Access control | Privileged routes and write routes that reach a data store or sensitive operation with no recognized authentication |

Taint analysis starts at route-handler parameters and request objects (`request.args`, `request.json`, …), follows assignments, string formatting and calls into local helpers across files, and stops at recognized sanitizers such as `int()`, `shlex.quote`, `secure_filename` and parameterized queries. A finding reached from a public route keeps its base severity; one behind a recognized authentication guard drops a level.

Paths are statically traceable connections. They don't prove runtime reachability or exploitability, and a declared auth guard is not verified to be enforced. Findings are likewise static: custom sanitizers, validation and authentication schemes may not be recognized. The exact rules and limits are in [docs/analysis-rules.md](docs/analysis-rules.md).

## Deploying

CyberScope has two parts with different hosting needs.

**Static demo (Vercel, Netlify, GitHub Pages).** This is the UI with precomputed results and no backend, so visitors can explore a real graph straight away. Importing the repo into Vercel picks up [`vercel.json`](vercel.json) with no extra settings. To refresh or add demo scans:

```sh
.venv/bin/python scripts/build_demo.py generate --repo https://github.com/owner/repo   # writes demo/, commit it
python3 scripts/build_demo.py site                                                      # assembles dist/
```

**Full scanner (Docker).** Scans need a long-running worker process, `git` and a writable disk, so they can't run on serverless platforms. Use a container host such as Fly.io, Railway or Render:

```sh
docker build -t cyberscope .
docker run -p 8000:8000 -e CYBERSCOPE_ALLOWED_HOSTS=scope.example.com cyberscope
```

> CyberScope has no user accounts or rate limiting. If you expose the full scanner beyond your own machine, put it behind authentication (for example Cloudflare Access or an OAuth proxy).

## Development

```sh
.venv/bin/pip install -e ".[dev]"
.venv/bin/python -m pytest -q
node --check cyberscope/static/app.js
```

Tests build temporary repositories and ZIP fixtures and run real worker-process scans through the HTTP API, with no network access. See [CONTRIBUTING.md](CONTRIBUTING.md) to add detection rules, and [SECURITY.md](SECURITY.md) to report vulnerabilities.

## License

[MIT](LICENSE). Bundles [Cytoscape.js](https://js.cytoscape.org/) (MIT, see `cyberscope/static/vendor/`).
