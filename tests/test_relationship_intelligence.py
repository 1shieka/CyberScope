import json

import pytest

from cyberscope.analysis.discovery import discover
from cyberscope.analysis.relationships import map_relationships
from cyberscope.models import ScanResult


def analyze(tmp_path, sources):
    for path, source in sources.items():
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source)
    result = discover(tmp_path)
    return result, map_relationships(result)


def of_type(result, subtype):
    return [a for a in result.assets if a.subtype == subtype]


def test_full_cross_file_chain(tmp_path):
    result, edges = analyze(tmp_path, {
        'backend/__init__.py': '',
        'backend/db.py': '''from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
engine = create_engine("postgresql://admin:DO_NOT_STORE@db/private")
SessionLocal = sessionmaker(bind=engine)
def get_db():
    db = SessionLocal()
    yield db
''',
        'backend/routes.py': '''from fastapi import APIRouter, Depends
from fastapi.security import HTTPBearer
from .db import get_db
auth = HTTPBearer()
router = APIRouter(prefix="/v1")
@router.get("/users")
def users(db=Depends(get_db), token=Depends(auth)):
    return db.query(User).all()
''',
        'backend/main.py': '''from fastapi import FastAPI
from .routes import router
app = FastAPI()
app.include_router(router, prefix="/api")
''',
        'frontend/client.ts': 'import axios from "axios"; export const api = axios.create({baseURL: "/api/v1"});',
        'frontend/Page.tsx': 'import {api} from "./client"; export function Page(){api.get("/users");return <div/>;}',
    })
    route = of_type(result, 'api_route')[0]
    assert route.attributes['effective_paths'] == ['/api/v1/users']
    assert route.attributes['authentication'] == 'required_by_declaration'
    call = next(e for e in edges if e.type == 'calls_api')
    assert call.target == route.id and call.status == 'inferred'
    assert {ev.path for ev in call.evidence} >= {'frontend/client.ts', 'frontend/Page.tsx', 'backend/routes.py', 'backend/main.py'}
    database = next(e for e in edges if e.type == 'connects_to_database')
    assert database.source == route.id and database.status == 'inferred'
    assert {ev.path for ev in database.evidence} >= {'backend/db.py', 'backend/routes.py'}
    assert any(e.type == 'requires_authentication' and e.source == route.id for e in edges)
    assert 'DO_NOT_STORE' not in result.model_dump_json()
    assert all(e.source in {a.id for a in result.assets} and e.target in {a.id for a in result.assets} and e.evidence for e in edges)
    assert len({e.id for e in edges}) == len(edges)


@pytest.mark.parametrize('extension', ['js', 'jsx', 'ts', 'tsx'])
def test_fetch_method_matching_and_external_origin(tmp_path, extension):
    result, edges = analyze(tmp_path, {
        'app.py': 'from fastapi import FastAPI\napp=FastAPI()\n@app.post("/save")\ndef save(): pass\n',
        f'page.{extension}': '''// fetch('/save', {method: 'POST'});
const example = "fetch('/save')";
fetch('/save', {method: 'POST'});
fetch('/save');
fetch('https://vendor.example/save?token=DO_NOT_PERSIST', {method: 'POST'});
''',
    })
    assert len(of_type(result, 'http_request')) == 3
    assert sum(e.type == 'calls_api' for e in edges) == 1
    assert sum(e.type == 'calls_external_service' for e in edges) == 1
    assert of_type(result, 'external_service')[0].name == 'https://vendor.example'
    assert 'DO_NOT_PERSIST' not in result.model_dump_json()


@pytest.mark.parametrize('frontend', [
    'function load(fetch){fetch("/users");}',
    'function fetch(url){} fetch("/users");',
    'function load(){const fetch=custom; fetch("/users");}',
    'import axios from "axios"; function load(axios){axios.get("/users");}',
    'import axios from "axios"; axios = custom; axios.get("/users");',
    'fetch(`/users/${id}`);',
    'fetch("/users", options);',
    'fetch("/users", {method: method});',
    'fetch("/users", {...options});',
    'const notCode="fetch(\'/users\')"; /* fetch("/users"); */',
    'import axios from "axios"; const api=axios.create({baseURL: process.env.API}); api.get("/users");',
])
def test_dynamic_or_shadowed_frontend_never_claims_api_match(tmp_path, frontend):
    _, edges = analyze(tmp_path, {
        'app.py': 'from fastapi import FastAPI\napp=FastAPI()\n@app.get("/users")\ndef users(): pass\n',
        'page.js': frontend,
    })
    assert not any(e.type == 'calls_api' for e in edges)


def test_duplicate_routes_and_unmounted_router_remain_unresolved(tmp_path):
    result, edges = analyze(tmp_path, {
        'one.py': 'from fastapi import FastAPI\napp=FastAPI()\n@app.get("/users")\ndef users(): pass\n',
        'two.py': 'from flask import Flask\napp=Flask(__name__)\n@app.get("/users")\ndef users(): pass\n',
        'unmounted.py': 'from fastapi import APIRouter\nrouter=APIRouter(prefix="/api")\n@router.get("/private")\ndef private(): pass\n',
        'page.js': 'fetch("/users"); fetch("/api/private");',
    })
    assert not any(e.type == 'calls_api' for e in edges)
    assert {r.attributes['resolution'] for r in of_type(result, 'http_request')} == {'ambiguous', 'unresolved'}
    assert any(c.technology == 'Unresolved router registration' for c in result.coverage)


@pytest.mark.parametrize('optional', [False, True])
def test_auth_scheme_and_transitive_dependency(tmp_path, optional):
    result, edges = analyze(tmp_path, {
        'app.py': f'''from fastapi import FastAPI, Depends
from fastapi.security import HTTPBearer
auth=HTTPBearer(auto_error={not optional})
def current_user(token=Depends(auth)): return token
app=FastAPI()
@app.get("/me")
def me(user=Depends(current_user)): return user
@app.get("/health")
def health(): return "ok"
''',
    })
    me = next(a for a in of_type(result, 'api_route') if a.name == 'GET /me')
    health = next(a for a in of_type(result, 'api_route') if a.name == 'GET /health')
    assert me.attributes['authentication'] == ('unresolved' if optional else 'required_by_declaration')
    assert health.attributes['authentication'] == 'unresolved'
    assert bool([e for e in edges if e.source == me.id and e.type == 'requires_authentication']) is not optional


def test_inherited_auth_and_middleware_scope(tmp_path):
    result, edges = analyze(tmp_path, {
        'app.py': '''from fastapi import FastAPI, APIRouter, Depends
from fastapi.security import HTTPBasic
from starlette.middleware.authentication import AuthenticationMiddleware
guard=HTTPBasic()
router=APIRouter()
@router.get("/private")
def private(): pass
app=FastAPI()
app.add_middleware(AuthenticationMiddleware)
app.include_router(router, dependencies=[Depends(guard)])
@app.get("/health")
def health(): pass
''',
    })
    states = {a.name: a.attributes['authentication'] for a in of_type(result, 'api_route')}
    assert states == {'GET /private': 'required_by_declaration', 'GET /health': 'unresolved'}
    assert sum(e.type == 'installs_middleware' for e in edges) == 1


def test_flask_jwt_optional_and_blueprint_prefix(tmp_path):
    result, edges = analyze(tmp_path, {
        'app.py': '''from flask import Flask, Blueprint
from flask_jwt_extended import jwt_required
bp=Blueprint('api', __name__, url_prefix='/old')
@bp.get('/private')
@jwt_required()
def private(): pass
@bp.get('/optional')
@jwt_required(optional=True)
def optional(): pass
app=Flask(__name__)
app.register_blueprint(bp, url_prefix='/new')
''',
        'page.js': 'fetch("/new/private");',
    })
    routes = {a.name: a for a in of_type(result, 'api_route')}
    assert routes['GET /private'].attributes['effective_paths'] == ['/new/private']
    assert routes['GET /private'].attributes['authentication'] == 'required_by_declaration'
    assert routes['GET /optional'].attributes['authentication'] == 'unresolved'
    assert any(e.type == 'calls_api' for e in edges)


def test_helper_calls_and_sqlite_without_cooccurrence(tmp_path):
    result, edges = analyze(tmp_path, {
        'store.py': 'import sqlite3\ndef read():\n conn=sqlite3.connect("private.db")\n return conn.execute("SELECT 1")\n',
        'app.py': 'from flask import Flask\nfrom store import read\napp=Flask(__name__)\n@app.get("/data")\ndef data(): return read()\n@app.get("/health")\ndef health(): return "ok"\n',
    })
    db_edges = [e for e in edges if e.type == 'connects_to_database']
    assert len(db_edges) == 1
    names = {a.id: a.name for a in result.assets}
    assert names[db_edges[0].source] == 'GET /data'
    assert {ev.path for ev in db_edges[0].evidence} == {'app.py', 'store.py'}


def test_external_python_client_and_credential_redaction(tmp_path):
    secret = 'private-credential-96718'
    result, edges = analyze(tmp_path, {
        'app.py': f'''import requests as r
import httpx
client=httpx.Client(base_url="https://user:{secret}@service.example/v1")
def load():
 r.get("https://other.example/items?key={secret}")
 client.post("/events")
def shadowed(requests):
 requests.get("https://fake.example")
''',
    })
    assert len([e for e in edges if e.type == 'calls_external_service']) == 2
    assert {a.name for a in of_type(result, 'external_service')} == {'https://service.example', 'https://other.example'}
    assert secret not in result.model_dump_json()


def test_frontend_malformed_file_rolls_back_and_default_client_import(tmp_path):
    result, edges = analyze(tmp_path, {
        'client.js': 'import axios from "axios"; export default axios.create({baseURL: "/api"});',
        'page.js': 'import api from "./client"; api.get("/users");',
        'bad.ts': 'fetch("/api/users"); const = ;',
        'app.py': 'from fastapi import FastAPI\napp=FastAPI()\n@app.get("/api/users")\ndef users(): pass\n',
    })
    assert sum(e.type == 'calls_api' for e in edges) == 1
    assert next(f for f in result.files if f.path == 'bad.ts').status == 'not_analyzed'
    assert not any(a.evidence[0].path == 'bad.ts' for a in result.assets)
    assert all(e.status != 'verified' for e in edges)


def test_cyclic_helpers_terminate_and_old_snapshots_validate(tmp_path):
    result, edges = analyze(tmp_path, {
        'app.py': 'from fastapi import FastAPI\napp=FastAPI()\ndef a(): return b()\ndef b(): return a()\n@app.get("/cycle")\ndef cycle(): return a()\n',
    })
    assert any(e.type == 'calls' for e in edges)
    payload = dict(assets=[a.model_dump() for a in result.assets], relationships=[e.model_dump() for e in edges], coverage=[], files=[], modules={})
    assert ScanResult.model_validate(json.loads(json.dumps(payload))).relationships


def test_guard_outside_flask_route_does_not_claim_protection(tmp_path):
    result, _ = analyze(tmp_path, {
        'app.py': 'from flask import Flask\nfrom flask_login import login_required\napp=Flask(__name__)\n@login_required\n@app.get("/items")\ndef items(): pass\n',
    })
    assert of_type(result, 'api_route')[0].attributes['authentication'] == 'unresolved'
    assert any(c.technology == 'Unresolved authentication decorator order' for c in result.coverage)


def test_mixed_router_auth_does_not_claim_all_mounts_protected(tmp_path):
    result, edges = analyze(tmp_path, {
        'app.py': '''from fastapi import FastAPI, APIRouter, Depends
from fastapi.security import HTTPBasic
guard=HTTPBasic()
router=APIRouter()
@router.get('/items')
def items(): pass
app=FastAPI()
app.include_router(router, prefix='/private', dependencies=[Depends(guard)])
app.include_router(router, prefix='/public')
''',
    })
    route = of_type(result, 'api_route')[0]
    assert route.attributes['authentication'] == 'unresolved'
    assert set(route.attributes['effective_paths']) == {'/private/items', '/public/items'}
    assert not any(e.source == route.id and e.type == 'requires_authentication' for e in edges)


def test_empty_flask_prefix_overrides_blueprint_default(tmp_path):
    result, edges = analyze(tmp_path, {
        'app.py': 'from flask import Flask, Blueprint\nbp=Blueprint("api",__name__,url_prefix="/old")\n@bp.get("/items")\ndef items(): pass\napp=Flask(__name__)\napp.register_blueprint(bp,url_prefix="")\n',
        'page.js': 'fetch("/items");',
    })
    assert of_type(result, 'api_route')[0].attributes['effective_paths'] == ['/items']
    assert any(e.type == 'calls_api' for e in edges)


def test_demo_zip_real_worker_and_graph_contract(tmp_path):
    from pathlib import Path
    from fastapi.testclient import TestClient
    from cyberscope.app import create_app
    from tests.test_prototype import wait_scan

    demo = Path(__file__).resolve().parents[1] / 'examples' / 'relationship-demo.zip'
    with TestClient(create_app(tmp_path / 'data')) as client:
        response = client.post('/api/scans/zip', content=demo.read_bytes(), headers={'Content-Type': 'application/zip'})
        assert response.status_code == 202
        scan = wait_scan(client, response.json()['id'])
        assert scan['status'] == 'completed', scan
        assert scan['result']['modules']['relationships']['version'] == '2.0'
        graph = client.get(f"/api/scans/{scan['id']}/graph").json()
        kinds = [e['data']['label'] for e in graph['edges']]
        assert kinds.count('calls_api') == 3
        assert kinds.count('connects_to_database') == 1
        assert kinds.count('calls_external_service') == 1
        assert all(e['data']['evidence'] and e['data']['status'] in {'discovered', 'inferred'} for e in graph['edges'])
        assert all('attributes' in n['data'] for n in graph['nodes'])
