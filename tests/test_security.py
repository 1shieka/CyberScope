"""Security findings: taint flows, sanitizers, patterns, ranking and attack-path completeness."""
import json
import textwrap
from pathlib import Path

from cyberscope.analysis.discovery import discover, module_path
from cyberscope.analysis.relationships import map_relationships
from cyberscope.analysis import surface
from cyberscope.worker import analyze


def write(root, files):
    for name, text in files.items():
        path = Path(root) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text))


def findings(root):
    return analyze(root)['modules']['vulnerabilities']['findings']


def by_rule(items, rule):
    return [f for f in items if f['rule'] == rule]


def line_of(root, name, snippet):
    lines = (Path(root) / name).read_text().splitlines()
    return next(i for i, line in enumerate(lines, 1) if snippet in line)


FASTAPI_APP = {
    'app/__init__.py': '',
    'app/main.py': '''
        from fastapi import FastAPI, Depends
        from fastapi.security import HTTPBearer
        import sqlite3, subprocess, requests, os, pickle
        from .helpers import lookup, archive

        app = FastAPI()
        auth = HTTPBearer()
        db = sqlite3.connect("app.db")

        @app.get("/users")
        def users(name: str):
            return lookup(name)

        @app.post("/ping")
        def ping(host: str):
            return subprocess.run(f"ping -c 1 {host}", shell=True)

        @app.get("/fetch")
        def fetch(url: str, token=Depends(auth)):
            return requests.get(url)

        @app.get("/safe")
        def safe_route(user_id: str):
            uid = int(user_id)
            db.execute("SELECT * FROM t WHERE id = ?", (uid,))
            return requests.get(f"https://api.example.com/users/{user_id}")

        @app.post("/load")
        def load(blob: str):
            return pickle.loads(blob)

        @app.get("/file")
        def read_file(path: str):
            full = os.path.join("/srv/files", path)
            with open(full) as f:
                return f.read()

        @app.post("/archive")
        def do_archive(name: str):
            return archive(name)
    ''',
    'app/helpers.py': '''
        import sqlite3, os
        conn = sqlite3.connect("x")

        def lookup(term):
            q = "SELECT * FROM users WHERE name = '" + term + "'"
            return conn.execute(q).fetchall()

        def archive(label):
            cleaned = label.strip()
            os.system("tar czf /tmp/" + cleaned + ".tgz /data")
    ''',
}


def test_taint_rules_and_interprocedural_traces(tmp_path):
    write(tmp_path, FASTAPI_APP)
    items = findings(tmp_path)

    sql = by_rule(items, 'sql_injection')
    assert len(sql) == 1 and sql[0]['location']['path'] == 'app/helpers.py'
    kinds = [s['kind'] for s in sql[0]['trace']]
    assert kinds[0] == 'source' and 'call' in kinds and kinds[-1] == 'sink'
    assert sql[0]['exposure'] == 'public' and sql[0]['severity'] == 'critical'

    commands = {f['location']['path'] for f in by_rule(items, 'command_injection')}
    assert commands == {'app/main.py', 'app/helpers.py'}
    assert by_rule(items, 'unsafe_deserialization')
    assert by_rule(items, 'path_traversal')[0]['location']['line_start'] == line_of(tmp_path, 'app/main.py', 'with open(full)')


def test_sanitizers_parameterized_queries_and_fixed_hosts_are_clean(tmp_path):
    write(tmp_path, FASTAPI_APP)
    start = line_of(tmp_path, 'app/main.py', 'def safe_route')
    safe_lines = range(start, start + 4)
    assert not [f for f in findings(tmp_path) if f['location']['path'] == 'app/main.py' and f['location']['line_start'] in safe_lines]


def test_authenticated_routes_rank_one_level_lower(tmp_path):
    write(tmp_path, FASTAPI_APP)
    ssrf = by_rule(findings(tmp_path), 'ssrf')
    assert len(ssrf) == 1
    assert ssrf[0]['exposure'] == 'authenticated' and ssrf[0]['severity'] == 'medium'


def test_flask_request_sources_hooks_and_upload_paths(tmp_path):
    write(tmp_path, {'app.py': '''
        from flask import Flask, request, render_template_string, redirect
        from werkzeug.utils import secure_filename
        import sqlite3
        app = Flask(__name__)
        db = sqlite3.connect("x")

        @app.route("/search")
        def search():
            term = request.args.get("q")
            return db.execute("SELECT * FROM t WHERE name = '%s'" % term).fetchall()

        @app.route("/upload", methods=["POST"])
        def upload():
            f = request.files["file"]
            f.save("/uploads/" + f.filename)
            f.save("/uploads/" + secure_filename(f.filename))
            return "ok"

        @app.route("/go")
        def go():
            return redirect(request.args["next"])

        @app.errorhandler(404)
        def missing(e):
            return render_template_string("<h1>%s</h1>" % request.url), 404
    '''})
    items = findings(tmp_path)
    assert by_rule(items, 'sql_injection')[0]['location']['line_start'] == line_of(tmp_path, 'app.py', 'WHERE name')
    traversal = by_rule(items, 'path_traversal')
    assert [f['location']['line_start'] for f in traversal] == [line_of(tmp_path, 'app.py', '"/uploads/" + f.filename')]
    assert by_rule(items, 'open_redirect')
    assert by_rule(items, 'ssti')[0]['location']['line_start'] == line_of(tmp_path, 'app.py', 'request.url')


def test_annotated_dependencies_resolve_auth_from_a_subdirectory_package(tmp_path):
    # Mirrors the FastAPI full-stack template: code lives under backend/, imports are `app.*`.
    write(tmp_path, {
        'backend/app/__init__.py': '',
        'backend/app/api/__init__.py': '',
        'backend/app/api/deps.py': '''
            from typing import Annotated
            from fastapi import Depends
            from fastapi.security import OAuth2PasswordBearer
            oauth2 = OAuth2PasswordBearer(tokenUrl="token")
            TokenDep = Annotated[str, Depends(oauth2)]
            def get_current_user(token: TokenDep):
                return token
            CurrentUser = Annotated[dict, Depends(get_current_user)]
        ''',
        'backend/app/main.py': '''
            from fastapi import FastAPI
            from app.api.deps import CurrentUser
            import subprocess
            app = FastAPI()

            @app.post("/run")
            def run(current_user: CurrentUser, cmd: str):
                subprocess.run(current_user, shell=True)
                return subprocess.run(cmd, shell=True)
        ''',
    })
    result = analyze(tmp_path)
    route = next(e for e in result['modules']['attack_surface']['entry_points'] if e['name'] == 'POST /run')
    assert route['auth_status'] == 'authenticated'
    injections = by_rule(result['modules']['vulnerabilities']['findings'], 'command_injection')
    # Only `cmd` is request data; the injected user object is not.
    assert [f['location']['line_start'] for f in injections] == [line_of(tmp_path, 'backend/app/main.py', 'run(cmd')]
    assert injections[0]['exposure'] == 'authenticated' and injections[0]['severity'] == 'high'


def test_module_path_follows_package_roots():
    packages = {'backend/app', 'backend/app/api'}
    assert module_path('backend/app/api/deps.py', packages) == 'app.api.deps'
    assert module_path('app/main.py', set()) == 'app.main'
    assert module_path('scripts/tool.py', packages) == 'scripts.tool'


def test_patterns_and_secret_values_are_never_persisted(tmp_path):
    secret = 'sk_live_9fQ2xLm7Rt8Kp3Zw'
    write(tmp_path, {
        'service.py': f'''
            import requests, hashlib, yaml, jwt
            from fastapi import FastAPI
            from fastapi.middleware.cors import CORSMiddleware
            STRIPE_SECRET = "{secret}"
            PASSWORD = "changeme"
            app = FastAPI()
            app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
            requests.get("https://example.com", verify=False)
            hashlib.md5(b"x")
            hashlib.md5(b"x", usedforsecurity=False)
            yaml.load(open("c.yml"))
            jwt.decode("t", options={{"verify_signature": False}})
        ''',
        'tests/test_x.py': f'API_KEY = "{secret}"\n',
    })
    result = analyze(tmp_path)
    items = result['modules']['vulnerabilities']['findings']
    rules = {f['rule'] for f in items}
    assert {'hardcoded_secret', 'permissive_cors', 'tls_verification_disabled', 'weak_hash',
            'unsafe_yaml_load', 'jwt_signature_unverified'} <= rules
    secrets = by_rule(items, 'hardcoded_secret')
    assert [f['location']['path'] for f in secrets] == ['service.py']  # placeholder and test file ignored
    assert len(by_rule(items, 'weak_hash')) == 1
    assert secret not in json.dumps(result)


def test_missing_auth_on_privileged_and_write_routes(tmp_path):
    write(tmp_path, {'app.py': '''
        from fastapi import FastAPI
        import sqlite3
        app = FastAPI()
        db = sqlite3.connect("x")

        @app.delete("/items")
        def delete_items():
            db.execute("DELETE FROM items")

        @app.post("/login")
        def login():
            db.execute("SELECT 1")

        @app.get("/admin/stats")
        def stats():
            return {}
    '''})
    items = findings(tmp_path)
    assert [f['location']['line_start'] for f in by_rule(items, 'missing_auth_state_change')] == [line_of(tmp_path, 'app.py', '@app.delete')]
    assert by_rule(items, 'missing_auth_privileged')[0]['severity'] == 'high'


def test_attack_paths_find_every_sink_behind_shared_helpers(tmp_path):
    # A lattice of shared helpers made the old path enumeration exhaust its visit budget
    # before reaching the only branch that executes a command.
    width, depth = 3, 4
    lines = ['import sqlite3', 'db = sqlite3.connect("x")']
    for level in range(depth, -1, -1):
        for i in range(width):
            body = [f'    h{level + 1}_{j}()' for j in range(width)] if level < depth else ['    db.execute("q")']
            lines += [f'def h{level}_{i}():', *body]
    calls = '\n'.join(f'    h0_{i}()' for i in range(width))
    write(tmp_path, {
        'svc.py': '\n'.join(lines) + '\n',
        'main.py': f'from fastapi import FastAPI\nimport os\nfrom svc import h0_0, h0_1, h0_2\napp = FastAPI()\n'
                   f'def rare():\n    os.system("x")\n@app.get("/vuln")\ndef vuln():\n    rare()\n{calls}\n',
    })
    discovery = discover(tmp_path)
    surf = surface.analyze(discovery.assets, map_relationships(discovery))
    sinks = {p['sink_name'] for p in surf['attack_paths'] if p['entry_point_name'] == 'GET /vuln'}
    assert 'Command execution (system)' in sinks and 'SQLite connection' in sinks
    # One shortest path per reachable sink, not one per permutation of helpers.
    assert len([p for p in surf['attack_paths'] if p['entry_point_name'] == 'GET /vuln']) == len(sinks)


def test_vulnerable_demo_matches_its_documented_findings():
    root = Path(__file__).resolve().parents[1] / 'examples' / 'vulnerable-demo'
    items = findings(root)
    found = {(f['rule'], f['location']['path']) for f in items}
    assert {
        ('sql_injection', 'backend/store.py'), ('command_injection', 'backend/tools.py'),
        ('path_traversal', 'backend/main.py'), ('ssrf', 'backend/main.py'),
        ('unsafe_deserialization', 'backend/main.py'), ('hardcoded_secret', 'backend/main.py'),
        ('permissive_cors', 'backend/main.py'), ('weak_hash', 'backend/tools.py'),
        ('missing_auth_privileged', 'backend/main.py'), ('missing_auth_state_change', 'backend/main.py'),
    } == found
    assert by_rule(items, 'ssrf')[0]['exposure'] == 'authenticated'
    assert by_rule(items, 'sql_injection')[0]['callers'] == ['frontend/api.ts:6']
    # The int()-converted, parameterized route is the safe counterpart.
    safe_line = line_of(root, 'backend/main.py', 'def read_note')
    assert not [f for f in items if f['location']['path'] == 'backend/main.py' and safe_line <= f['location']['line_start'] <= safe_line + 1]
