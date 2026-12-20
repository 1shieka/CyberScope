import asyncio
import os
import shutil
import signal
import subprocess
import sys
import threading
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware
from cyberscope.ingestion import MAX_ARCHIVE, InputError, validate_url
from cyberscope.storage import Store

BASE = Path(__file__).resolve().parent
PROJECT = BASE.parent

class GitHubInput(BaseModel):
    url: str = Field(max_length=250)

class Jobs:
    def __init__(self, store):
        self.store = store
        self.lock = threading.Lock()
        self.process = None
        self.thread = None
        self.scan_id = None

    def reserve(self):
        if not self.lock.acquire(blocking=False):
            raise HTTPException(409, 'A scan is already running. Wait for it to finish.')

    def start(self, scan_id):
        self.scan_id = scan_id
        try:
            self.process = subprocess.Popen([sys.executable, '-m', 'cyberscope.worker', str(self.store.directory), scan_id], cwd=PROJECT, start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            self.store.update(scan_id, status='failed', stage='Worker could not start', error='Worker could not start')
            self.lock.release()
            raise
        self.thread = threading.Thread(target=self.watch, args=(self.process, scan_id), daemon=True)
        self.thread.start()

    def stop_process(self, process):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            # macOS reports EPERM, not ESRCH, when the group's only member has already exited.
            if process.poll() is None:
                process.kill()
        process.wait()

    def watch(self, process, scan_id):
        try:
            try:
                process.wait(timeout=120)
            except subprocess.TimeoutExpired:
                self.stop_process(process)
                self.store.update(scan_id, status='failed', stage='Scan timed out', error='Scan exceeded the 120 second limit')
            scan = self.store.get(scan_id)
            if scan and scan['status'] not in {'completed', 'failed', 'interrupted'}:
                self.store.update(scan_id, status='failed', stage='Worker stopped', error='Worker stopped before completing analysis')
        finally:
            # Kill any lingering children, including a Git subprocess, then delete raw input.
            self.stop_process(process)
            shutil.rmtree(self.store.directory / 'work' / scan_id, ignore_errors=True)
            self.lock.release()

    def close(self):
        if self.process is not None and self.process.poll() is None:
            self.stop_process(self.process)
        if self.thread:
            self.thread.join(timeout=5)


DEFAULT_HOSTS = ['localhost', '127.0.0.1', 'testserver']


def allowed_hosts():
    """Loopback by default; CYBERSCOPE_ALLOWED_HOSTS adds comma-separated hostnames for container or private deployments."""
    extra = [h.strip() for h in os.environ.get('CYBERSCOPE_ALLOWED_HOSTS', '').split(',') if h.strip()]
    return DEFAULT_HOSTS + extra


def create_app(data_dir=None):
    store = Store(data_dir or os.environ.get('CYBERSCOPE_DATA_DIR', Path.cwd() / '.cyberscope'))
    jobs = Jobs(store)

    @asynccontextmanager
    async def lifespan(app):
        store.interrupt()
        # Single application instance owns this private working directory.
        shutil.rmtree(store.directory / 'work', ignore_errors=True)
        yield
        jobs.close()

    app = FastAPI(title='CyberScope', version='0.2.0', lifespan=lifespan)
    app.state.store = store
    app.state.jobs = jobs
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts())

    @app.middleware('http')
    async def local_boundary(request, call_next):
        if request.method in {'POST', 'PUT', 'DELETE', 'PATCH'}:
            origin = request.headers.get('origin')
            if origin and origin != str(request.base_url).rstrip('/'):
                from fastapi.responses import JSONResponse
                return JSONResponse({'detail': 'Cross-origin submissions are not allowed'}, status_code=403)
            if request.headers.get('sec-fetch-site') == 'cross-site':
                from fastapi.responses import JSONResponse
                return JSONResponse({'detail': 'Cross-site submissions are not allowed'}, status_code=403)
        response = await call_next(request)
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        return response

    @app.get('/api/scans')
    def recent():
        return store.recent()

    @app.get('/api/scans/{scan_id}')
    def scan(scan_id: str):
        result = store.get(scan_id)
        if not result:
            raise HTTPException(404, 'Scan not found')
        return result

    @app.get('/api/scans/{scan_id}/graph')
    def graph(scan_id: str):
        record = store.get(scan_id)
        if not record:
            raise HTTPException(404, 'Scan not found')
        if not record['result']:
            raise HTTPException(409, 'Scan results are not available yet')
        data = record['result']
        return {'nodes': [{'data': {'id': a['id'], 'label': a['name'], 'category': a['category'], 'subtype': a['subtype'], 'status': a['status'], 'attributes': a['attributes'], 'evidence': a['evidence']}} for a in data['assets']], 'edges': [{'data': {'id': e['id'], 'source': e['source'], 'target': e['target'], 'label': e['type'], 'rule': e['rule'], 'status': e['status'], 'evidence': e['evidence']}} for e in data['relationships']]}

    @app.post('/api/scans/github', status_code=202)
    async def github(request: Request):
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 1024:
                raise HTTPException(413, 'Repository request is too large')
        try:
            submitted = GitHubInput.model_validate_json(body)
            url = validate_url(submitted.url.strip())
        except (ValueError, InputError):
            raise HTTPException(422, 'Use a public HTTPS GitHub URL: https://github.com/owner/repository')
        jobs.reserve()
        scan_id = uuid.uuid4().hex
        work = store.directory / 'work' / scan_id
        try:
            work.mkdir(parents=True)
            store.create(scan_id, 'github', url)
        except Exception:
            jobs.lock.release()
            shutil.rmtree(work, ignore_errors=True)
            raise
        jobs.start(scan_id)
        return {'id': scan_id}

    @app.post('/api/scans/zip', status_code=202)
    async def upload(request: Request):
        # Raw application/zip avoids multipart parsing before enforcing byte limits.
        if request.headers.get('content-type', '').split(';')[0] not in {'application/zip', 'application/octet-stream'}:
            raise HTTPException(415, 'Send ZIP bytes with Content-Type: application/zip')
        jobs.reserve()
        scan_id = uuid.uuid4().hex
        work = store.directory / 'work' / scan_id
        try:
            work.mkdir(parents=True)
            size = 0
            with (work / 'input.zip').open('xb') as target:
                async with asyncio.timeout(30):
                    async for chunk in request.stream():
                        size += len(chunk)
                        if size > MAX_ARCHIVE:
                            raise HTTPException(413, 'ZIP exceeds 25 MiB')
                        target.write(chunk)
            if not size:
                raise HTTPException(422, 'ZIP is empty')
            store.create(scan_id, 'zip', 'Uploaded application ZIP')
        except BaseException:
            shutil.rmtree(work, ignore_errors=True)
            jobs.lock.release()
            raise
        jobs.start(scan_id)
        return {'id': scan_id}

    @app.get('/')
    def index():
        return FileResponse(BASE / 'static' / 'index.html')

    app.mount('/static', StaticFiles(directory=BASE / 'static'), name='static')
    return app

app = create_app()
