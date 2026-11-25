from fastapi import APIRouter, Depends
from fastapi.security import HTTPBearer
import requests
from .store import read_items

auth = HTTPBearer()
router = APIRouter(prefix='/v1')


@router.get('/items')
def items(token=Depends(auth)):
    return read_items()


@router.get('/health')
def health():
    return {'status': 'ok'}


@router.post('/notify')
def notify(token=Depends(auth)):
    return requests.post('https://notifications.example.com/events')
