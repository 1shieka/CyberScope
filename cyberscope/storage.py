import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path


def now():
    return datetime.now(timezone.utc).isoformat()

class Store:
    def __init__(self, directory):
        self.directory = Path(directory).resolve()
        self.directory.mkdir(parents=True, exist_ok=True)
        self.path = self.directory / 'scans.sqlite3'
        with self.connect() as db:
            db.execute('CREATE TABLE IF NOT EXISTS scans (id TEXT PRIMARY KEY, source_kind TEXT, source TEXT, status TEXT, stage TEXT, progress INTEGER, created_at TEXT, updated_at TEXT, error TEXT, result TEXT)')

    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def create(self, scan_id, kind, source):
        with self.connect() as db:
            db.execute('INSERT INTO scans VALUES (?,?,?,?,?,?,?,?,?,?)', (scan_id, kind, source, 'queued', 'Queued', 0, now(), now(), None, None))

    def update(self, scan_id, **fields):
        allowed = {'status', 'stage', 'progress', 'error', 'result'}
        if not set(fields) <= allowed:
            raise ValueError('Invalid scan field')
        if 'result' in fields:
            fields['result'] = json.dumps(fields['result'])
        fields['updated_at'] = now()
        with self.connect() as db:
            db.execute('UPDATE scans SET ' + ','.join(f'{k}=?' for k in fields) + ' WHERE id=?', [*fields.values(), scan_id])

    def get(self, scan_id):
        with self.connect() as db:
            row = db.execute('SELECT * FROM scans WHERE id=?', (scan_id,)).fetchone()
        if not row:
            return None
        data = dict(row)
        data['result'] = json.loads(data['result']) if data['result'] else None
        return data

    def recent(self):
        with self.connect() as db:
            return [dict(r) for r in db.execute('SELECT id,source_kind,source,status,stage,progress,created_at,error FROM scans ORDER BY created_at DESC LIMIT 30')]

    def interrupt(self):
        with self.connect() as db:
            db.execute("UPDATE scans SET status='interrupted', stage='Interrupted by application restart', updated_at=? WHERE status IN ('queued','ingesting','analyzing','mapping')", (now(),))
