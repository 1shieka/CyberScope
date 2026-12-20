"""Build a static, read-only demo of the CyberScope UI (for Vercel, Netlify, GitHub Pages...).

Steps:
  1. Generate precomputed scans (needs the analysis dependencies):
       python scripts/build_demo.py generate [--repo https://github.com/owner/repo ...]
     Results are written to demo/ and are meant to be committed.
  2. Assemble the site (standard library only, so hosts need no pip install):
       python scripts/build_demo.py site
     Output: dist/
"""
import argparse
import json
import re
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / 'demo'
DIST = ROOT / 'dist'
STATIC = ROOT / 'cyberscope' / 'static'


def generate(repos):
    sys.path.insert(0, str(ROOT))
    from cyberscope.ingestion import clone_repository, validate_url
    from cyberscope.worker import analyze

    # The first scan is the one the demo opens to.
    sources = [(name, 'example', f'examples/{name}', lambda tmp, name=name: ROOT / 'examples' / name)
               for name in ('vulnerable-demo', 'relationship-demo')]
    for url in repos:
        url = validate_url(url)
        slug = re.sub(r'[^a-z0-9]+', '-', url.removeprefix('https://github.com/').removesuffix('.git').lower()).strip('-')
        sources.append((slug, 'github', url, lambda tmp, url=url: clone_repository(url, tmp / 'source')))

    shutil.rmtree(DEMO / 'scans', ignore_errors=True)
    (DEMO / 'scans').mkdir(parents=True)
    index = []
    for scan_id, kind, source, fetch in sources:
        with tempfile.TemporaryDirectory() as tmp:
            print(f'analyzing {source}…')
            result = analyze(fetch(Path(tmp)))
        stamp = datetime.now(timezone.utc).isoformat()
        summary = {'id': scan_id, 'source_kind': kind, 'source': source, 'status': 'completed', 'stage': 'Analysis complete', 'progress': 100, 'created_at': stamp, 'error': None}
        index.append(summary)
        (DEMO / 'scans' / f'{scan_id}.json').write_text(json.dumps({**summary, 'updated_at': stamp, 'result': result}, separators=(',', ':')))
    (DEMO / 'scans.json').write_text(json.dumps(index, indent=2) + '\n')
    print(f'wrote {len(index)} scan(s) to {DEMO.relative_to(ROOT)}/')


def site():
    if not (DEMO / 'scans.json').exists():
        sys.exit('demo/scans.json is missing. Run: python scripts/build_demo.py generate')
    shutil.rmtree(DIST, ignore_errors=True)
    shutil.copytree(STATIC, DIST / 'static')
    shutil.copytree(DEMO, DIST / 'demo')
    html = (STATIC / 'index.html').read_text()
    html = html.replace('<html lang="en">', '<html lang="en" data-mode="demo">', 1)
    (DIST / 'index.html').write_text(html)
    print(f'static demo written to {DIST.relative_to(ROOT)}/')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    gen = sub.add_parser('generate', help='run analysis and write demo/*.json')
    gen.add_argument('--repo', action='append', default=[], help='public GitHub repository to include (repeatable)')
    sub.add_parser('site', help='assemble dist/ from cyberscope/static and demo/')
    args = parser.parse_args()
    generate(args.repo) if args.command == 'generate' else site()
