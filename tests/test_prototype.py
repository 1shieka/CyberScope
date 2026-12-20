import io
import stat
import time
import zipfile

import pytest
from fastapi.testclient import TestClient

from cyberscope.analysis.discovery import discover
from cyberscope.analysis.relationships import map_relationships
from cyberscope.app import create_app
from cyberscope.ingestion import InputError, MAX_FILE, extract_zip, validate_url
from cyberscope.storage import Store


def archive(entries):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w') as output:
        for name, content in entries:
            output.writestr(name, content)
    return stream.getvalue()


@pytest.mark.parametrize('url', [
    'http://github.com/a/b', 'https://github.com.evil/a/b',
    'https://user:pass@github.com/a/b', 'https://github.com/a/b/tree/main',
    'https://github.com/a/b?token=secret', 'file:///tmp/repo',
    'https://github.com/a/..', 'https://127.0.0.1/a/b',
])
def test_reject_unsupported_urls(url):
    with pytest.raises(InputError):
        validate_url(url)


def test_canonical_url():
    assert validate_url('https://github.com/owner/project/') == 'https://github.com/owner/project.git'
    assert validate_url('https://github.com/owner/project.git') == 'https://github.com/owner/project.git'


@pytest.mark.parametrize('name', ['../escape.py', '/absolute.py', 'a/../../escape', 'a\\b', 'C:/file'])
def test_zip_paths(tmp_path, name):
    source = tmp_path / 'input.zip'
    source.write_bytes(archive([(name, 'bad')]))
    with pytest.raises(InputError):
        extract_zip(source, tmp_path / 'source')
    assert not (tmp_path / 'source').exists()


def test_zip_symlink(tmp_path):
    info = zipfile.ZipInfo('link')
    info.create_system = 3
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    source = tmp_path / 'input.zip'
    source.write_bytes(archive([(info, '/etc/passwd')]))
    with pytest.raises(InputError):
        extract_zip(source, tmp_path / 'source')


def test_zip_expansion_limit(tmp_path):
    source = tmp_path / 'input.zip'
    with zipfile.ZipFile(source, 'w', compression=zipfile.ZIP_DEFLATED) as output:
        output.writestr('bomb.txt', 'a' * 100000)
    with pytest.raises(InputError, match='expansion'):
        extract_zip(source, tmp_path / 'source')


def test_zip_duplicate_path(tmp_path):
    source = tmp_path / 'input.zip'
    source.write_bytes(archive([('a.py', 'first'), ('./a.py', 'second')]))
    with pytest.raises(InputError, match='Duplicate'):
        extract_zip(source, tmp_path / 'source')


def test_dependencies_and_django(tmp_path):
    (tmp_path / 'requirements.txt').write_text('Flask==3.1.0\n# comment\n-r other.txt\n')
    (tmp_path / 'pyproject.toml').write_text('[project]\ndependencies = ["fastapi>=0.115"]\n')
    (tmp_path / 'package.json').write_text('{"dependencies": {"express": "^5.0.0"}}')
    (tmp_path / 'urls.py').write_text('from django.urls import path\nurlpatterns = [path("health/", view)]\n')
    result = discover(tmp_path)
    packages = {a.name for a in result.assets if a.subtype == 'declared_package'}
    assert packages == {'Flask', 'fastapi', 'express'}
    assert any(a.name == 'health/' and a.subtype == 'url_pattern' for a in result.assets)
    edges = map_relationships(result)
    assert sum(e.type == 'declares_dependency' for e in edges) == 3


def test_url_credentials_not_persisted(tmp_path):
    secret = 'private-example-value-3826'
    (tmp_path / 'app.py').write_text(f'from fastapi import FastAPI\napp = FastAPI()\n@app.get("/x?token={secret}")\ndef view(): pass\n')
    assert secret not in discover(tmp_path).model_dump_json()


def test_discovery_evidence_and_no_execution(tmp_path):
    (tmp_path / 'app.py').write_text('from fastapi import FastAPI\nimport helper\napp = FastAPI()\n@app.get("/health")\ndef health(): pass\nraise RuntimeError("never execute")\n')
    (tmp_path / 'helper.py').write_text('from fastapi import APIRouter\nrouter = APIRouter()\n')
    (tmp_path / 'unrelated.py').write_text('value = 1\n')
    result = discover(tmp_path)
    edges = map_relationships(result)
    assets = {a.id: a for a in result.assets}
    route = next(a for a in result.assets if a.subtype == 'api_route')
    assert route.name == 'GET /health'
    assert route.evidence[0].line_start == 4
    assert any(e.target == route.id and e.type == 'declares_route' for e in edges)
    local = [e for e in edges if e.rule == 'python.local_import']
    assert [(assets[e.source].name, assets[e.target].name) for e in local] == [('app.py', 'helper.py')]
    framework = next(a for a in result.assets if a.subtype == 'imported_framework')
    assert {ev.path for ev in framework.evidence} == {'app.py', 'helper.py'}
    assert all(e.evidence and e.source in assets and e.target in assets for e in edges)
    assert all(a.status != 'verified' for a in result.assets)
    assert {a.id for a in discover(tmp_path).assets} == set(assets)


def test_malformed_unsupported_and_secret_handling(tmp_path):
    secret = 'super-private-credential-92817'
    (tmp_path / 'config.yaml').write_text(f'password: {secret}\n')
    (tmp_path / 'broken.py').write_text('from fastapi import FastAPI\napp = FastAPI(\n')
    (tmp_path / 'frontend.ts').write_text('const x = 1')
    (tmp_path / 'binary.py').write_bytes(b'\x00\x01')
    (tmp_path / 'huge.py').write_text('#' * (MAX_FILE + 1))
    (tmp_path / 'node_modules').mkdir()
    (tmp_path / 'node_modules' / 'hidden.py').write_text('bad')
    result = discover(tmp_path)
    serialized = result.model_dump_json()
    assert secret not in serialized
    assert not any(a.name == 'broken.py' for a in result.assets)
    files = {f.path: f.status for f in result.files}
    assert files['broken.py'] == files['binary.py'] == 'not_analyzed'
    assert files['frontend.ts'] == 'analyzed'
    assert files['huge.py'] == files['node_modules/'] == 'skipped'
    assert any(c.technology == 'TypeScript' and c.status == 'partially' for c in result.coverage)


def test_compose_edges_are_explicit(tmp_path):
    (tmp_path / 'compose.yaml').write_text('services:\n  web:\n    image: python:3.13\n    depends_on: [db]\n    ports: ["8080:80"]\n  db:\n    image: postgres:17\n  other:\n    image: redis:7\n')
    result = discover(tmp_path)
    names = {a.id: a.name for a in result.assets}
    edges = map_relationships(result)
    assert [(names[e.source], names[e.target]) for e in edges if e.type == 'startup_depends_on'] == [('web', 'db')]
    assert any(e.type == 'configures_port' for e in edges)


def wait_scan(client, scan_id):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        scan = client.get(f'/api/scans/{scan_id}').json()
        if scan['status'] in {'completed', 'failed', 'interrupted'}:
            return scan
        time.sleep(0.05)
    pytest.fail('Worker did not finish within 15 seconds')


def test_api_zip_to_persisted_graph(tmp_path):
    app = create_app(tmp_path / 'data')
    payload = archive([('project/app.py', 'from flask import Flask\napp = Flask(__name__)\n@app.get("/hello")\ndef hello(): pass\n')])
    with TestClient(app) as client:
        assert client.get('/').status_code == 200
        assert client.get('/static/vendor/cytoscape.min.js').status_code == 200
        response = client.post('/api/scans/zip', content=payload, headers={'Content-Type': 'application/zip'})
        assert response.status_code == 202
        scan_id = response.json()['id']
        scan = wait_scan(client, scan_id)
        assert scan['status'] == 'completed', scan
        assert scan['progress'] == 100
        result = scan['result']
        assert result['modules']['vulnerabilities']['status'] == 'completed'
        graph = client.get(f'/api/scans/{scan_id}/graph').json()
        assert len(graph['nodes']) == len(result['assets'])
        assert len(graph['edges']) == len(result['relationships']) > 0
        assert Store(tmp_path / 'data').get(scan_id)['result'] == result
        assert client.get('/api/scans').json()[0]['id'] == scan_id
    assert not (tmp_path / 'data' / 'work' / scan_id).exists()


def test_api_bad_inputs_and_local_boundary(tmp_path):
    with TestClient(create_app(tmp_path / 'data')) as client:
        assert client.post('/api/scans/github', json={'url': 'file:///etc/passwd'}).status_code == 422
        assert client.post('/api/scans/github', content='x' * 1025).status_code == 413
        assert client.post('/api/scans/zip', content=b'').status_code == 415
        assert client.post('/api/scans/zip', content=b'', headers={'Content-Type': 'application/zip'}).status_code == 422
        assert client.post('/api/scans/github', json={}, headers={'Origin': 'https://evil.example'}).status_code == 403
        assert client.get('/api/scans', headers={'Host': 'evil.example'}).status_code == 400
        assert client.get('/api/scans/missing').status_code == 404
        response = client.post('/api/scans/zip', content=b'not a zip', headers={'Content-Type': 'application/zip'})
        scan = wait_scan(client, response.json()['id'])
        assert scan['status'] == 'failed'
        assert 'Invalid or unsupported ZIP' in scan['error']


def test_busy_scan_rejected_and_restart_interrupted(tmp_path):
    app = create_app(tmp_path / 'data')
    with TestClient(app) as client:
        app.state.jobs.reserve()
        try:
            assert client.post('/api/scans/zip', content=b'x', headers={'Content-Type': 'application/zip'}).status_code == 409
        finally:
            app.state.jobs.lock.release()
    store = Store(tmp_path / 'data')
    store.create('unfinished', 'zip', 'Uploaded application ZIP')
    with TestClient(create_app(tmp_path / 'data')) as client:
        assert client.get('/api/scans/unfinished').json()['status'] == 'interrupted'
