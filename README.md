# CyberScope — Intelligent Attack Surface Discovery & Mapping

A local, deterministic repository attack surface explorer. Submit a public GitHub repository or upload a ZIP, then inspect discovered security assets, their execution paths, and the source evidence behind them.

CyberScope maps what actually matters from a security perspective: external entry points, user-controlled inputs, request execution paths, authentication boundaries, sensitive data access, file operations, command execution sinks, and external third-party integrations.

Requires Python 3.11+ and Git for GitHub submissions. macOS and Linux are supported by the worker's process and resource limits.

## Run locally

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m uvicorn cyberscope.app:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000. Use one server process and one application instance per data directory. Scan metadata and results persist in `.cyberscope/scans.sqlite3`; set `CYBERSCOPE_DATA_DIR` to change the directory. Submitted source is deleted after each scan.

The dashboard includes:
- **Interactive Attack Surface Graph**: Displays security-relevant assets with directional execution edges, highlighting external entry points, auth boundaries, handlers, services, data stores, external APIs, and sensitive sinks.
- **Interactive Execution Path Tracing**: Click any endpoint or asset to trace its complete incoming callers and outgoing execution chain up to sensitive operations.
- **Attack Paths View**: Direct end-to-end paths from entry points through handlers and services to sensitive data stores or sinks, highlighting potential unprotected sensitive paths.
- **Security Assessment**: Highlights public vs authenticated entry points, accepted user inputs, file upload/download functionality, command execution sinks, and infrastructure exposure.
- **Evidence Inspector**: Source file and line references, detection rules, and confidence for every asset and relationship.

## Analysis capabilities

1. **Understand Architecture & Structure**:
   - Python backend frameworks (FastAPI, Flask, Django, Starlette) with literal routes and URL patterns.
   - Frontend components (TypeScript / JavaScript `fetch` and Axios clients with literal base URLs).
   - Docker container services, Dockerfile EXPOSE instructions, and published compose ports.

2. **Security-Relevant Attack Surface Identification**:
   - **External Entry Points**: Public and authenticated API routes, frontend callers, published Docker ports.
   - **User-Controlled Input**: Route path parameters (`{param}`, `<id>`), query parameters, body payloads, file upload parameters.
   - **Authentication Boundaries**: FastAPI security dependencies (`OAuth2PasswordBearer`, `HTTPBearer`, `APIKey`), Flask login/JWT guards, Django login/permission decorators, and authentication middleware.
   - **Sensitive Operations & Data Sinks**:
     - Database connections (SQLite, PostgreSQL, MySQL, MongoDB, Redis, SQLAlchemy, Tortoise ORM, Peewee).
     - File upload (`UploadFile`, `File`, `request.files`) and download handlers (`FileResponse`, `send_file`).
     - System command execution (`subprocess.run`, `subprocess.Popen`, `os.system`, etc.).
     - External third-party integrations (AWS SDK `boto3`, Stripe, SendGrid, Twilio, OpenAI, external HTTP endpoints).

3. **Relationship Mapping & Path Tracing**:
   - Multi-hop deterministic execution paths: `Frontend Entry Point → API Route → Auth Boundary → Handler → Service → Database / Sensitive Sink`.
   - Distinguishes directly discovered AST relationships from inferred multi-hop chains.

4. **Evidence & Determinism**:
   - Every asset and relationship carries source file paths, line ranges, and extraction rules.
   - No AI, LLMs, or external APIs are used. Submitted code is never executed.

## Try Milestone 2

Upload [examples/relationship-demo.zip](examples/relationship-demo.zip) to the prototype. It demonstrates frontend requests, nested route prefixes, a handler/helper/SQLite chain, bearer authentication declarations, and an external HTTP integration. The [demo source](examples/relationship-demo/README.md) describes the expected graph. This fixture is for static analysis and is not a configured runnable application.

## Verify

```sh
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -v
node --check cyberscope/static/app.js
```

Tests use temporary repositories and ZIP fixtures, including real worker-process scans through the HTTP API. They require no external repositories or network calls.
