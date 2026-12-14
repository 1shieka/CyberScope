import json
import subprocess
import sys
from pathlib import Path

from fastapi.testclient import TestClient

from cyberscope.app import create_app
from cyberscope.worker import analyze

ROOT = Path(__file__).resolve().parent.parent


def test_allowed_hosts_default_to_loopback(tmp_path, monkeypatch):
    monkeypatch.delenv('CYBERSCOPE_ALLOWED_HOSTS', raising=False)
    with TestClient(create_app(tmp_path / 'data'), base_url='http://scope.example.com') as client:
        assert client.get('/api/scans').status_code == 400


def test_allowed_hosts_extend_from_environment(tmp_path, monkeypatch):
    monkeypatch.setenv('CYBERSCOPE_ALLOWED_HOSTS', 'scope.example.com, other.example.com')
    with TestClient(create_app(tmp_path / 'data'), base_url='http://scope.example.com') as client:
        assert client.get('/api/scans').status_code == 200


def test_analyze_returns_json_serializable_result():
    result = analyze(ROOT / 'examples' / 'relationship-demo')
    json.dumps(result)
    assert result['assets'] and result['relationships']
    assert result['modules']['attack_surface']['summary']['attack_paths'] > 0


def test_committed_demo_builds_static_site(tmp_path):
    subprocess.run([sys.executable, 'scripts/build_demo.py', 'site'], cwd=ROOT, check=True, capture_output=True)
    dist = ROOT / 'dist'
    assert 'data-mode="demo"' in (dist / 'index.html').read_text()
    index = json.loads((dist / 'demo' / 'scans.json').read_text())
    for scan in index:
        data = json.loads((dist / 'demo' / 'scans' / f"{scan['id']}.json").read_text())
        assert data['result']['assets']
    assert (dist / 'static' / 'vendor' / 'cytoscape.min.js').exists()
