"""Deliberately vulnerable demo application. Never deploy this code."""
import os
import pickle

import requests
from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.security import HTTPBearer

from .store import delete_all, get_note, search_notes
from .tools import export_archive

app = FastAPI()
bearer = HTTPBearer()
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
SIGNING_SECRET = "notes-signing-k3y-91xq"
FILES_DIR = "/srv/notes/files"


@app.get("/api/notes/search")
def search(q: str):
    return search_notes(q)


@app.get("/api/notes/{note_id}")
def read_note(note_id: str, token=Depends(bearer)):
    return get_note(int(note_id))


@app.delete("/api/notes")
def clear_notes():
    return delete_all()


@app.post("/api/admin/export")
def export(label: str):
    return export_archive(label)


@app.get("/api/files/{name}")
def download(name: str):
    path = os.path.join(FILES_DIR, name)
    return FileResponse(path)


@app.post("/api/webhooks/test")
def test_webhook(url: str, token=Depends(bearer)):
    return requests.post(url, json={"event": "ping"}).status_code


@app.post("/api/import")
def import_notes(payload: bytes):
    return pickle.loads(payload)
