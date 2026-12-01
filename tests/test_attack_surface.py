import pytest
from pathlib import Path
from fastapi.testclient import TestClient

from cyberscope.analysis.discovery import discover
from cyberscope.analysis.relationships import map_relationships
from cyberscope.analysis import surface
from cyberscope.app import create_app
from tests.test_prototype import wait_scan


def test_attack_surface_analysis_demo():
    root = Path('examples/relationship-demo')
    discovery = discover(root)
    edges = map_relationships(discovery)
    surf = surface.analyze(discovery.assets, edges)

    assert surf['status'] == 'completed'
    assert surf['version'] == '1.0'
    summary = surf['summary']

    assert summary['data_stores'] >= 1
    assert summary['external_services'] >= 1
    assert summary['attack_paths'] >= 2

    # Check routes classification
    ep_map = {ep['name']: ep for ep in surf['entry_points']}
    assert 'GET /items' in ep_map or 'GET /api/v1/items' in ep_map
    items_ep = ep_map.get('GET /items') or ep_map.get('GET /api/v1/items')
    assert items_ep['auth_status'] == 'authenticated'
    assert any(s['name'] == 'SQLite connection' for s in items_ep['connected_sinks'])

    health_ep = ep_map.get('GET /health')
    assert health_ep is not None
    assert health_ep['auth_status'] == 'public_unauthenticated'

    notify_ep = ep_map.get('POST /notify')
    assert notify_ep is not None
    assert notify_ep['auth_status'] == 'authenticated'

    # Check traced attack paths
    paths = surf['attack_paths']
    assert any('SQLite connection' in p['sink_name'] for p in paths)
    assert any('notifications.example.com' in p['sink_name'] for p in paths)

    # Check hop details on paths
    db_path = next(p for p in paths if 'SQLite connection' in p['sink_name'] and p['entry_point_name'] == 'GET /items')
    hop_names = [h['name'] for h in db_path['hops']]
    assert 'GET /items' in hop_names
    assert 'items' in hop_names
    assert 'read_items' in hop_names
    assert 'SQLite connection' in hop_names
    assert all(h['file'] and h['line'] >= 1 for h in db_path['hops'])


def test_unprotected_sensitive_path(tmp_path):
    (tmp_path / 'app.py').write_text('''
from flask import Flask
import sqlite3
import os

app = Flask(__name__)

@app.route('/public/data')
def get_data():
    conn = sqlite3.connect('app.db')
    return conn.execute('SELECT 1').fetchall()

@app.route('/public/exec')
def run_command():
    os.system("echo sensitive")
    return "done"
''')

    discovery = discover(tmp_path)
    edges = map_relationships(discovery)
    surf = surface.analyze(discovery.assets, edges)

    assert surf['summary']['unprotected_sensitive_paths'] >= 2
    unprotected = surf['unprotected_sensitive_paths']

    db_unprot = next((p for p in unprotected if 'SQLite' in p['sink_name']), None)
    assert db_unprot is not None
    assert db_unprot['auth_status'] == 'public_unauthenticated'
    assert db_unprot['is_unprotected_sensitive'] is True

    cmd_unprot = next((p for p in unprotected if 'Command' in p['sink_name']), None)
    assert cmd_unprot is not None
    assert cmd_unprot['auth_status'] == 'public_unauthenticated'
    assert cmd_unprot['is_unprotected_sensitive'] is True


def test_user_input_and_file_operations(tmp_path):
    (tmp_path / 'routes.py').write_text('''
from fastapi import APIRouter, File, UploadFile
from fastapi.responses import FileResponse

router = APIRouter()

@router.post("/upload/{category}")
def upload_file(category: str, file: UploadFile = File(...)):
    return {"filename": file.filename}

@router.get("/download/{file_id}")
def download_file(file_id: int):
    return FileResponse(f"/tmp/{file_id}.pdf")
''')

    discovery = discover(tmp_path)
    edges = map_relationships(discovery)
    surf = surface.analyze(discovery.assets, edges)

    # Route with inputs
    upload_ep = next(ep for ep in surf['entry_points'] if '/upload/' in ep['name'])
    assert upload_ep['has_user_input'] is True
    assert any('category (path)' in inp for inp in upload_ep['inputs'])
    assert any('file (file_upload)' in inp for inp in upload_ep['inputs'])

    # Sensitive operations created
    ops = [a for a in discovery.assets if a.subtype == 'sensitive_operation']
    assert any(a.attributes.get('operation') == 'file_upload' for a in ops)
    assert any(a.attributes.get('operation') == 'file_download' for a in ops)


def test_aws_sdk_and_third_party_integrations(tmp_path):
    (tmp_path / 'services.py').write_text('''
import boto3
import stripe

s3 = boto3.client('s3')
dynamo = boto3.resource('dynamodb')

def charge():
    return stripe.PaymentIntent.create(amount=1000)
''')

    discovery = discover(tmp_path)
    edges = map_relationships(discovery)
    surf = surface.analyze(discovery.assets, edges)

    assert any('AWS S3' in a.name for a in discovery.assets)
    assert any('AWS DYNAMODB' in a.name for a in discovery.assets)
    assert any('Stripe' in a.name for a in discovery.assets)


def test_worker_api_end_to_end_attack_surface(tmp_path):
    demo = Path('examples/relationship-demo.zip')
    app = create_app(tmp_path / 'data')
    with TestClient(app) as client:
        response = client.post('/api/scans/zip', content=demo.read_bytes(), headers={'Content-Type': 'application/zip'})
        assert response.status_code == 202
        scan = wait_scan(client, response.json()['id'])
        assert scan['status'] == 'completed'
        result = scan['result']

        assert 'attack_surface' in result['modules']
        surf = result['modules']['attack_surface']
        assert surf['status'] == 'completed'
        assert surf['summary']['data_stores'] >= 1
        assert surf['summary']['external_services'] >= 1
        assert len(surf['attack_paths']) >= 2

        # Verify graph endpoint works and carries new attributes
        graph = client.get(f"/api/scans/{scan['id']}/graph").json()
        assert len(graph['nodes']) > 0
        assert all('attributes' in n['data'] for n in graph['nodes'])
        assert any(n['data']['attributes'].get('attack_surface_role') == 'entry_point' for n in graph['nodes'])
        assert any(n['data']['attributes'].get('attack_surface_role') == 'data_store' for n in graph['nodes'])


def test_complex_enterprise_attack_surface(tmp_path):
    repo = tmp_path / 'enterprise_app'
    repo.mkdir()

    # Docker Compose
    (repo / 'docker-compose.yml').write_text('''
services:
  web:
    image: python:3.11
    ports:
      - "8000:8000"
    depends_on:
      - db
  db:
    image: postgres:15
    ports:
      - "5432:5432"
''')

    # Backend
    backend = repo / 'backend'
    backend.mkdir()
    (backend / '__init__.py').write_text('')
    (backend / 'db.py').write_text('''
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

engine = create_engine("postgresql://admin:secret@db:5432/corp")
SessionLocal = sessionmaker(bind=engine)

def get_db():
    db = SessionLocal()
    yield db
''')

    (backend / 'auth.py').write_text('''
from fastapi.security import OAuth2PasswordBearer

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")
''')

    (backend / 'routes.py').write_text('''
from fastapi import APIRouter, Depends, UploadFile, File
from fastapi.responses import FileResponse
import subprocess
import requests
from .db import get_db
from .auth import oauth2_scheme

router = APIRouter(prefix="/v1")

@router.get("/public/health")
def health():
    return {"status": "healthy"}

@router.post("/auth/login")
def login(username: str, password: str, db=Depends(get_db)):
    return {"token": "sample"}

@router.get("/users/{user_id}")
def get_user(user_id: int, token=Depends(oauth2_scheme), db=Depends(get_db)):
    return {"id": user_id}

@router.post("/documents/upload")
def upload_doc(file: UploadFile = File(...), token=Depends(oauth2_scheme)):
    return {"filename": file.filename}

@router.get("/documents/download/{doc_id}")
def download_doc(doc_id: str, token=Depends(oauth2_scheme)):
    return FileResponse(f"/var/docs/{doc_id}.pdf")

@router.post("/admin/backup")
def trigger_backup(token=Depends(oauth2_scheme)):
    subprocess.run(["pg_dump", "-h", "db", "-U", "admin", "corp"])
    return {"status": "backup started"}

@router.post("/billing/charge")
def charge(token=Depends(oauth2_scheme)):
    requests.post("https://api.stripe.com/v1/charges")
    return {"status": "charged"}
''')

    (backend / 'main.py').write_text('''
from fastapi import FastAPI
from .routes import router

app = FastAPI()
app.include_router(router, prefix="/api")
''')

    # Frontend
    frontend = repo / 'frontend'
    frontend.mkdir()
    (frontend / 'client.ts').write_text('''
import axios from "axios";
export const api = axios.create({ baseURL: "/api/v1" });
''')
    (frontend / 'App.tsx').write_text('''
import { api } from "./client";

export function App() {
    api.get("/public/health");
    api.post("/billing/charge");
    return <div>Enterprise App</div>;
}
''')

    discovery = discover(repo)
    edges = map_relationships(discovery)
    surf = surface.analyze(discovery.assets, edges)

    summary = surf['summary']
    assert summary['total_entry_points'] >= 6
    assert summary['public_entry_points'] >= 1
    assert summary['authenticated_entry_points'] >= 4
    assert summary['data_stores'] >= 1
    assert summary['external_services'] >= 1
    assert summary['sensitive_operations'] >= 3

    # Check attack paths
    paths = surf['attack_paths']
    assert any('subprocess.run' in p['sink_name'] or 'Command' in p['sink_name'] for p in paths)
    assert any('stripe.com' in p['sink_name'] for p in paths)
    assert any('PostgreSQL' in p['sink_name'] or 'database' in p['sink_type'] for p in paths)

    # Check that public /auth/login connects to DB and is labeled public_unauthenticated
    login_ep = next(ep for ep in surf['entry_points'] if '/auth/login' in ep['name'])
    assert login_ep['auth_status'] == 'public_unauthenticated'
    assert any('SQLAlchemy' in s['name'] or 'PostgreSQL' in s['name'] or s['type'] == 'database' for s in login_ep['connected_sinks'])
    assert login_ep['has_unprotected_path'] is True

    # Check admin privileged endpoint
    backup_ep = next(ep for ep in surf['entry_points'] if '/admin/backup' in ep['name'])
    assert backup_ep['privileged'] is True
    assert backup_ep['auth_status'] == 'authenticated'

    # Check file upload endpoint
    upload_ep = next(ep for ep in surf['entry_points'] if '/documents/upload' in ep['name'])
    assert upload_ep['auth_status'] == 'authenticated'
    assert any('file (file_upload)' in inp for inp in upload_ep['inputs'])
