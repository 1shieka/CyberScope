# Analysis rules and data model

## Scope and milestones

Milestone 1 provides repository ingestion/discovery, explicit structural relationships and an interactive graph. Milestone 2 adds relationship intelligence across supported frontend and Python application patterns. Public HTTPS GitHub repositories and ZIP uploads enter the identical analysis pipeline. Local folders can be zipped; direct server-path submission is unavailable. CyberScope is local, single-user software, bound to loopback by default. Serverless hosts cannot run the Python/Git worker; see the README for the static demo build and container deployment.

Supported repository observations: Python modules, imported frameworks, Flask/FastAPI application objects and literal route decorators, Django literal URL patterns, requirements.txt, pyproject.toml project dependencies, package.json metadata, Dockerfile EXPOSE and FROM, Compose services/depends_on/ports/image, and JSON/YAML configuration presence. No vulnerability checks or risk scores run yet.

## Milestone 2 extraction rules

Python analysis indexes module-level functions, imports, application/router objects and explicitly bound supported clients. Function calls resolve through exact local/imported symbols. Class methods, nested imports/functions, arbitrary aliases and argument/return-value data flow are outside scope. Dependency declarations are evaluated structurally; repository code is never imported or executed.

Frontend analysis uses bundled Python Tree-sitter bindings with JavaScript, TypeScript and TSX grammars. It extracts browser `fetch` and imported Axios method calls with literal URLs/methods or supported immutable module constants. Locally shadowed clients, reassigned clients, interpolated/escaped URLs, arbitrary wrappers and dynamic request options are unresolved. Relative imports can resolve exported Axios clients with literal `baseURL`. Package aliases, runtime environment variables, re-exports and bundler proxy configuration are unresolved. Syntax-error files roll back all observations from that file.

`include_router` and `register_blueprint` declarations contribute literal effective paths. Flask registration prefixes override blueprint defaults. Unmounted routers and dynamic prefixes cannot produce frontend/API matches. Only a unique literal effective path and HTTP method yields `calls_api`, marked inferred with request, import, client, route and mount evidence. Parameterized paths, duplicate routes and deployment origins are unresolved. Absolute HTTP URLs identify an external origin and are never assumed to target an in-repository backend.

Database rules recognize explicit `sqlite3.connect`, `psycopg.connect`, `psycopg2.connect`, `sqlalchemy.create_engine`, SQLAlchemy async engines, `pymongo.MongoClient`, and Redis constructors. Explicit SQLAlchemy session-factory/bind references can resolve across imports. Database assets represent constructor sites, not verified running databases. Connection strings, credentials, database names and query text are not retained. Route-to-database chains traverse handler, dependency and helper-call evidence, with a maximum of 12 links and 256 visited components per route. They are inferred, do not prove traffic, and do not distinguish reads from writes. Generic `.query` calls and installed database packages alone do not establish connections.

Authentication rules recognize imported Flask-Login `login_required`, Flask-JWT-Extended `jwt_required`, Django login/permission decorators, and selected FastAPI OAuth2/HTTP/API-key security schemes used through `Depends`/`Security`. FastAPI dependencies on functions can resolve to security schemes through explicit dependency chains. Application/router constructor and registration dependencies are inherited. Guards with `optional=True` or security schemes with `auto_error=False` do not establish required authentication. A Flask guard outside its route decorator does not establish protection of the already registered view. Dependencies present on only some router mounts do not label all mounts protected. Known authentication middleware is recorded as context setup without asserting route protection. Other/custom authentication patterns and authentication effectiveness remain unresolved; no route is labeled public merely because a guard was not found.

Outbound requests through literal Python `requests`, `httpx`, explicitly bound Requests/HTTPX clients and `urllib.request.urlopen`, plus supported frontend calls, produce HTTP-request assets and external-origin integrations. This does not identify arbitrary vendor SDK usage. URL userinfo, query values and fragments are discarded before persistence.

Framework semantics referenced when defining these bounded rules: [FastAPI decorator dependencies](https://fastapi.tiangolo.com/tutorial/dependencies/dependencies-in-path-operation-decorators/), [Flask JWT guards](https://flask-jwt-extended.readthedocs.io/en/stable/basic_usage.html), [SQLAlchemy sessions](https://docs.sqlalchemy.org/en/20/orm/session_basics.html), and [Axios instances](https://axios-http.com/docs/instance).

## Data models

Pydantic models define the serialized contract. Scan stores id, source kind/reference, status, stage, progress, timestamps, error and result in SQLite. Result contains assets, relationships, coverage, file inventory and explicit module execution statuses. Assets have deterministic IDs, category, subtype, name, technologies, attributes, evidence and discovered/inferred/verified status. Evidence contains a relative path, line range, parser/rule ID and safe structural description; raw source and literal credentials are never persisted. Observations may carry supporting evidence and discovered/inferred status; relationship mapping preserves both and deduplicates evidence. Relationships require source/target IDs, a type, at least one evidence record, and extraction rule. Graph responses include statuses, attributes and evidence. No verified assertions are emitted by static discovery. Relationship analyzer version 2.0 is recorded in new snapshots; old snapshots remain readable and are not silently rewritten.

Coverage records dimension (language/framework/configuration/asset_type), technology, status (fully/partially/not_analyzed), file counters and limitations. Fully means all encountered files were processed for the specifically stated bounded parser scope, never comprehensive semantic analysis. Unsupported, excluded, oversized, binary and malformed files remain visible in inventory/coverage. Missing technologies are not described as analyzed.

## Structure and module interfaces

```
cyberscope/
  app.py                 HTTP endpoints and static serving
  models.py              shared data contracts
  storage.py             SQLite scan lifecycle and JSON snapshots
  ingestion.py           URL validation, bounded clone, safe ZIP extraction
  worker.py              bounded isolated job process and pipeline orchestration
  analysis/
    discovery.py         discover(root, progress) -> Discovery
    intelligence.py      Python bindings, calls, authentication and cross-file resolution
    frontend.py          JavaScript/TypeScript syntax-tree HTTP/client extraction
    relationships.py     map_relationships(discovery) -> list[Relationship]
    surface.py           analyze(assets, relationships) -> module status
    vulnerabilities.py   detect(assets) -> module status
  static/                HTML, CSS, JS, vendored Cytoscape
tests/                   safety, parser and end-to-end regression tests
docs/PROTOTYPE.md         this contract
```

Ingestion returns a workspace root. Discovery returns assets, inventory, coverage and structured link observations. Relationship mapping resolves only those explicit observations and requires evidence/rule IDs. Surface analysis and vulnerability detection are independent modules returning `not_run` in this milestone. The UI reads persisted results; it creates no assets or edges.

## Lifecycle and limits

queued → ingesting → analyzing → mapping → completed, or failed/interrupted. One active scan, no unbounded queue. API body 26 MiB, archive 25 MiB, expanded tree 100 MiB, 3,000 entries, individual analyzed files 1 MiB, depth 20, scan deadline 120 seconds, clone deadline 45 seconds. Reject archive traversal, absolute paths, backslashes, duplicate paths, symlinks, devices, encryption and suspicious compression ratios. Git uses a clean environment, no checkout hooks, no LFS/submodules, HTTPS GitHub only, no redirects and no credential prompts. Repository code/dependencies are never run/installed. Raw workspaces are deleted on completion/failure. SQLite retains structural evidence and results; no secret scanning is claimed.

## Verification

Pytest covers malicious ZIPs, URL validation, bounded input, evidence-backed relationships, unsupported/malformed coverage, secret non-disclosure and asynchronous API scan-to-graph behavior. Relationship regressions cover cross-file frontend/router/helper/database chains, syntax errors, comments, shadowed clients, optional and inherited authentication, decorator order, ambiguous routes and cycles. The demo ZIP is scanned through the actual worker in the API regression. Test fixtures are inputs only and never dashboard defaults. UI offers empty states, progress, recent scans, inventory search/category filters, a relationship type filter and Relationships view, graph pan/zoom, dashed inferred edges, node/edge evidence selection, authentication declaration labels, coverage and explicit deferred checks.
