import os
import re
import shutil
import signal
import stat
import subprocess
import time
import zipfile
from pathlib import Path, PurePosixPath

MAX_ARCHIVE = 25 * 1024 * 1024
MAX_EXPANDED = 100 * 1024 * 1024
MAX_FILES = 3000
MAX_FILE = 1024 * 1024

class InputError(ValueError):
    pass


def validate_url(url):
    match = re.fullmatch(r'https://github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9_.-]{1,100})/?', url)
    if not match or match[2] in {'.', '..', '.git'}:
        raise InputError('Use a public HTTPS GitHub URL: https://github.com/owner/repository')
    return f'https://github.com/{match[1]}/{match[2].removesuffix(".git")}.git'


def extract_zip(archive, destination):
    if archive.stat().st_size > MAX_ARCHIVE:
        raise InputError('ZIP exceeds the 25 MiB upload limit')
    try:
        with zipfile.ZipFile(archive) as z:
            entries = z.infolist()
            if len(entries) > MAX_FILES:
                raise InputError('Archive exceeds 3,000 entries')
            total = 0
            seen = set()
            for info in entries:
                name = info.filename
                path = PurePosixPath(name)
                mode = info.external_attr >> 16
                if not name or '\\' in name or '\x00' in name or path.is_absolute() or '..' in path.parts or ':' in name or len(path.parts) > 20:
                    raise InputError('Unsafe archive path')
                if str(path) in seen:
                    raise InputError('Duplicate archive path')
                seen.add(str(path))
                kind = stat.S_IFMT(mode)
                if kind not in (0, stat.S_IFREG, stat.S_IFDIR) or info.flag_bits & 1:
                    raise InputError('Links, special files and encrypted entries are unsupported')
                total += info.file_size
                if total > MAX_EXPANDED or info.file_size > MAX_EXPANDED or info.file_size / max(info.compress_size, 1) > 200:
                    raise InputError('Archive expansion limit exceeded')
            destination.mkdir(parents=True, exist_ok=True)
            written = 0
            for info in entries:
                target = destination.joinpath(*PurePosixPath(info.filename).parts)
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with z.open(info) as src, target.open('xb') as dst:
                    while chunk := src.read(65536):
                        written += len(chunk)
                        if written > MAX_EXPANDED:
                            raise InputError('Archive expansion limit exceeded')
                        dst.write(chunk)
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        raise InputError('Invalid or unsupported ZIP archive') from exc
    # GitHub archives and zipped folders commonly have one enclosing directory.
    children = list(destination.iterdir())
    return children[0] if len(children) == 1 and children[0].is_dir() else destination


def clone_repository(url, destination):
    url = validate_url(url)
    clean_home = destination.parent / 'git-home'
    clean_home.mkdir()
    env = {'PATH': os.defpath + ':/opt/homebrew/bin', 'HOME': str(clean_home), 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_TERMINAL_PROMPT': '0', 'GIT_LFS_SKIP_SMUDGE': '1'}
    args = ['git', '-c', 'core.hooksPath=/dev/null', '-c', 'protocol.allow=never', '-c', 'protocol.https.allow=always', '-c', 'http.followRedirects=false', 'clone', '--depth=1', '--single-branch', '--no-tags', '--no-recurse-submodules', '--', url, str(destination)]
    # Keep clone output out of logs: remote text is untrusted and can contain secrets.
    with open(os.devnull, 'wb') as null:
        process = subprocess.Popen(args, env=env, stdout=null, stderr=null, start_new_session=False)
        start = time.monotonic()
        try:
            while process.poll() is None:
                if time.monotonic() - start > 45:
                    raise InputError('Repository retrieval exceeded 45 seconds')
                total = count = 0
                for base, dirs, files in os.walk(destination):
                    for name in files:
                        p = Path(base) / name
                        if not p.is_symlink():
                            total += p.stat().st_size
                            count += 1
                        if total > MAX_EXPANDED or count > MAX_FILES * 2:
                            raise InputError('Repository exceeds retrieval limits')
                time.sleep(0.1)
            if process.returncode:
                raise InputError('Could not retrieve public repository; check URL and network access')
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()
    return destination
