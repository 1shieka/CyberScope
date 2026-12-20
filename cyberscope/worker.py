"""Application-owned worker process; submitted repositories are data, never programs."""
import hashlib
import os
import resource
import shutil
import signal
import sys
from pathlib import Path
from cyberscope.analysis.discovery import discover
from cyberscope.analysis.relationships import map_relationships
from cyberscope.analysis import surface, vulnerabilities
from cyberscope.ingestion import InputError, clone_repository, extract_zip
from cyberscope.models import ScanResult
from cyberscope.storage import Store


def analyze(root, progress=None, mapping=None):
    """Run the full static pipeline on an extracted source tree and return a serializable result."""
    discovery = discover(root, progress or (lambda value, stage: None))
    if mapping:
        mapping()
    edges = map_relationships(discovery)
    attack_surface = surface.analyze(discovery.assets, edges)
    findings = vulnerabilities.detect(discovery.findings, discovery.assets, edges, attack_surface)
    result = ScanResult(assets=discovery.assets, relationships=edges, files=discovery.files, coverage=discovery.coverage, modules={'discovery': {'status': 'completed'}, 'relationships': {'status': 'completed', 'version': '2.0', 'scope': 'Static relationship intelligence; runtime behavior unverified'}, 'attack_surface': attack_surface, 'vulnerabilities': findings})
    return result.model_dump(mode='json')


def run(directory, scan_id):
    store = Store(directory)
    work = Path(directory) / 'work' / scan_id
    scan = store.get(scan_id)
    try:
        resource.setrlimit(resource.RLIMIT_CPU, (110, 110))
        resource.setrlimit(resource.RLIMIT_FSIZE, (110 * 1024 * 1024, 110 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
        store.update(scan_id, status='ingesting', stage='Validating and retrieving source', progress=5)
        if scan['source_kind'] == 'github':
            root = clone_repository(scan['source'], work / 'source')
        else:
            root = extract_zip(work / 'input.zip', work / 'source')
        store.update(scan_id, status='analyzing', stage='Building file inventory', progress=30)
        result = analyze(root, lambda value, stage: store.update(scan_id, progress=value, stage=stage), lambda: store.update(scan_id, status='mapping', stage='Resolving evidence-backed relationships', progress=85))
        store.update(scan_id, result=result, status='completed', stage='Analysis complete', progress=100)
    except InputError as exc:
        store.update(scan_id, status='failed', stage='Scan failed', error=str(exc))
    except Exception:
        # Never serialize parser exceptions: they may contain submitted credentials.
        store.update(scan_id, status='failed', stage='Scan failed', error='Analysis could not finish safely. Input may be malformed or exceed parser limits.')
    finally:
        shutil.rmtree(work, ignore_errors=True)

if __name__ == '__main__':
    run(sys.argv[1], sys.argv[2])
