"""Bounded, deterministic static discovery. Never import submitted Python modules."""
import ast
import hashlib
import json
import os
import re
import tomllib
from pathlib import Path
import yaml
from cyberscope.ingestion import MAX_FILE, MAX_FILES, MAX_EXPANDED, InputError
from cyberscope.models import Asset, Coverage, Discovery, Evidence, FileRecord, Observation
from cyberscope.analysis.intelligence import PythonIntelligence, resolve_intelligence
from cyberscope.analysis.frontend import parse_frontend, resolve_frontend
from cyberscope.analysis.security import scan_security

EXCLUDED = {'.git', '.venv', 'venv', 'node_modules', '__pycache__', 'dist', 'build', '.cyberscope', '.pytest_cache', '.mypy_cache'}
FRAMEWORKS = {'fastapi': 'FastAPI', 'flask': 'Flask', 'django': 'Django', 'starlette': 'Starlette', 'sqlalchemy': 'SQLAlchemy'}
LANGUAGES = {'.py': 'Python', '.js': 'JavaScript', '.ts': 'TypeScript', '.tsx': 'TypeScript', '.jsx': 'JavaScript', '.go': 'Go', '.rs': 'Rust', '.java': 'Java', '.rb': 'Ruby', '.php': 'PHP', '.html': 'HTML', '.css': 'CSS', '.sh': 'Shell'}


def ident(*parts):
    return hashlib.sha256('\0'.join(map(str, parts)).encode()).hexdigest()[:20]


def safe(value):
    value = str(value)[:240]
    value = re.sub(r'(?i)(https?://)[^/\s@]+@', r'\1[REDACTED]@', value)
    value = re.sub(r'(?i)([?&](?:[^=&#]+)=)[^&#\s]+', r'\1[REDACTED]', value)
    value = re.sub(r'(?i)(?:gh[pousr]_[a-z0-9_]+|github_pat_[a-z0-9_]+|AKIA[A-Z0-9]{16}|sk-[a-z0-9_-]{16,})', '[REDACTED]', value)
    value = re.sub(r'(?i)((?:password|secret|token|api[_-]?key)\s*[:=]\s*)[^\s,;]+', r'\1[REDACTED]', value)
    return value

class Builder:
    def __init__(self):
        self.result = Discovery()
        self.assets = {}
        self.coverage = {}
        self.modules = {}
        self.imports = []
        self.intelligence = []
        self.annotated_aliases = {}
        self.package_dirs = set()

    def evidence(self, path, rule, line=1, description='Structural declaration identified'):
        return Evidence(path=safe(path), line_start=line, line_end=line, rule=rule, description=description)

    def asset(self, key, name, category, subtype, evidence, tech=None, **attributes):
        key = ident(key)
        if key not in self.assets:
            self.assets[key] = Asset(id=key, name=safe(name), category=category, subtype=subtype, evidence=[evidence], technologies=tech or [], attributes=attributes)
        elif evidence not in self.assets[key].evidence:
            self.assets[key].evidence.append(evidence)
        return key

    def link(self, source, target, kind, rule, evidence, supporting=(), status='discovered'):
        self.result.observations.append(Observation(source=source, target=target, type=kind, rule=rule, evidence=evidence, supporting_evidence=list(supporting), status=status))

    def cover(self, dimension, technology, analyzed, scope, limitation=''):
        key = (dimension, technology)
        if key not in self.coverage:
            self.coverage[key] = Coverage(dimension=dimension, technology=technology, status='fully', scope=scope)
        item = self.coverage[key]
        item.files_seen += 1
        item.files_analyzed += int(analyzed)
        if limitation and limitation not in item.limitations:
            item.limitations.append(limitation)
        item.status = 'partially' if item.limitations or item.files_analyzed < item.files_seen else 'fully'
        if not item.files_analyzed:
            item.status = 'not_analyzed'


def symbol(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return symbol(node.value) + '.' + node.attr
    return ''


def literal(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def module_path(path, package_dirs):
    """Dotted module name as Python would import it: rooted at the topmost package above the file.

    `backend/app/api/deps.py` with `app/__init__.py` imports as `app.api.deps`. Files outside any
    regular package keep their full repository path, so namespace-package layouts still resolve.
    """
    parts = path.removesuffix('.py').split('/')
    root = len(parts) - 1
    while root > 0 and '/'.join(parts[:root]) in package_dirs:
        root -= 1
    if root == len(parts) - 1:
        root = 0
    return '.'.join(parts[root:])


def parse_python(b, path, text):
    tree = ast.parse(text, filename=path)
    module_name = module_path(path, b.package_dirs)
    if module_name.endswith('.__init__'):
        module_name = module_name[:-9]
    ev = b.evidence(path, 'python.module', description='Python source module')
    module = b.asset('module:' + path, path, 'application', 'python_module', ev, module=module_name)
    b.modules[module_name] = module
    aliases = {}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for item in node.names:
                aliases[item.asname or item.name.split('.')[0]] = item.name if item.asname else item.name.split('.')[0]
                b.imports.append((module, item.name, b.evidence(path, 'python.import', node.lineno, 'Explicit Python import')))
        elif isinstance(node, ast.ImportFrom):
            prefix = node.module or ''
            if node.level:
                parent = module_name.split('.') if path.endswith('__init__.py') else module_name.split('.')[:-1]
                prefix = '.'.join(parent[:len(parent) - node.level + 1] + ([node.module] if node.module else []))
            for item in node.names:
                aliases[item.asname or item.name] = '.'.join(filter(None, [prefix, item.name]))
                if not node.module:
                    b.imports.append((module, aliases[item.asname or item.name], b.evidence(path, 'python.import', node.lineno, 'Explicit relative from-import')))
            b.imports.append((module, prefix, b.evidence(path, 'python.import', node.lineno, 'Explicit Python from-import')))
    def resolved(node):
        name = symbol(node)
        head, *tail = name.split('.')
        return '.'.join([aliases.get(head, head), *tail])
    for imported in sorted(set(aliases.values())):
        root = imported.split('.')[0]
        if root in FRAMEWORKS:
            name = FRAMEWORKS[root]
            e = b.evidence(path, 'python.framework_import', description='Explicit framework import; runtime behavior unverified')
            dep = b.asset('import:' + root, name, 'dependency', 'imported_framework', e, [name])
            b.link(module, dep, 'imports', 'python.framework_import', e)
            b.cover('framework', name, True, 'Imports, constructors and literal route decorators', 'Dynamic behavior and runtime reachability are not analyzed')
    objects = {}
    routes = []
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Call):
            kind = resolved(node.value.func)
            if kind in {'fastapi.FastAPI', 'fastapi.APIRouter', 'flask.Flask', 'flask.Blueprint'}:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if isinstance(target, ast.Name):
                        e = b.evidence(path, 'python.application_constructor', node.lineno, 'Recognized framework application/router constructor')
                        app = b.asset(f'app:{path}:{target.id}', target.id, 'application', 'router' if kind.endswith(('APIRouter', 'Blueprint')) else 'web_application', e, [FRAMEWORKS[kind.split('.')[0]]], is_security_asset=True, attack_surface_role='router')
                        objects[target.id] = app
                        b.link(module, app, 'defines', e.rule, e)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for decorator in node.decorator_list:
                if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
                    continue
                owner = symbol(decorator.func.value)
                method = decorator.func.attr
                if owner not in objects or method not in {'get', 'post', 'put', 'patch', 'delete', 'options', 'head', 'route', 'api_route', 'websocket'}:
                    continue
                value = literal(decorator.args[0]) if decorator.args else next((literal(k.value) for k in decorator.keywords if k.arg in {'path', 'rule'}), None)
                if value is None:
                    b.cover('asset_type', 'Dynamic routes', False, 'Literal paths only', 'A dynamic route path could not be resolved')
                    continue
                methods = [method.upper()] if method not in {'route', 'api_route'} else ['GET']
                for kw in decorator.keywords:
                    if kw.arg == 'methods':
                        methods = [literal(x) for x in kw.value.elts if literal(x)] if isinstance(kw.value, (ast.List, ast.Tuple)) else ['DYNAMIC']
                e = b.evidence(path, 'python.route_decorator', decorator.lineno, 'Literal route decorator bound to a recognized application/router')
                route = b.asset(f'route:{path}:{node.lineno}:{value}', f'{"/".join(methods)} {safe(value)}', 'network', 'api_route', e, path=safe(value), methods=methods, handler=node.name, is_security_asset=True, is_entry_point=True, attack_surface_role='entry_point')
                b.link(objects[owner], route, 'declares_route', e.rule, e)
                routes.append((route, node, owner, decorator, value, methods))
        if isinstance(node, ast.Call) and resolved(node.func) in {'django.urls.path', 'django.urls.re_path'} and len(node.args) >= 2:
            value = literal(node.args[0])
            if value is not None:
                e = b.evidence(path, 'django.url_pattern', node.lineno, 'Literal Django URL declaration; registration and handler resolution unverified')
                route = b.asset(f'django:{path}:{node.lineno}', safe(value) or '/', 'network', 'url_pattern', e, ['Django'], is_security_asset=True, is_entry_point=True, attack_surface_role='entry_point', path=safe(value) or '/', methods=['GET', 'POST'])
                b.link(module, route, 'declares_url_pattern', e.rule, e)
    b.intelligence.append(PythonIntelligence(b, path, tree, module_name, module, aliases, objects, routes))


def parse_dependencies(b, path, text):
    e = b.evidence(path, 'dependency.manifest', description='Dependency manifest')
    manifest = b.asset('config:' + path, path, 'infrastructure', 'dependency_manifest', e)
    declarations = []
    if path.endswith('requirements.txt'):
        declarations = [(i, line.strip()) for i, line in enumerate(text.splitlines(), 1) if line.strip() and not line.lstrip().startswith(('#', '-'))]
    elif path.endswith('pyproject.toml'):
        data = tomllib.loads(text)
        deps = data.get('project', {}).get('dependencies', [])
        if not isinstance(deps, list):
            raise ValueError('Dependencies must be a list')
        declarations = [(1, d) for d in deps if isinstance(d, str)]
    elif path.endswith('package.json'):
        data = json.loads(text)
        for section in ('dependencies', 'devDependencies'):
            deps = data.get(section, {})
            if not isinstance(deps, dict):
                raise ValueError('Dependencies must be an object')
            declarations.extend((1, f'{name} {version}') for name, version in deps.items())
    for line, declaration in declarations:
        match = re.match(r'^([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[\w, .-]+\])?\s*((?:===|==|~=|>=|<=|>|<|!=)[A-Za-z0-9.*+!,<>=~ -]+)?', declaration)
        if not match:
            continue
        # Only safe package names/version constraints are retained, never URLs/options.
        name = match[1]
        version = (match[2] or '').strip()
        ev = b.evidence(path, 'dependency.declaration', line, 'Explicit dependency declaration; not installed or vulnerability checked')
        dep = b.asset(f'dep:{path}:{name}', name, 'dependency', 'declared_package', ev, version_constraint=version)
        b.link(manifest, dep, 'declares_dependency', ev.rule, ev)


def parse_config(b, path, text):
    name = Path(path).name.lower()
    e = b.evidence(path, 'configuration.file', description='Configuration file present')
    config = b.asset('config:' + path, path, 'infrastructure', 'configuration', e)
    if name == 'dockerfile':
        for i, line in enumerate(text.splitlines(), 1):
            match = re.match(r'\s*EXPOSE\s+(\d{1,5})(?:/(tcp|udp))?\s*(?:#.*)?$', line, re.I)
            if match and 0 < int(match[1]) <= 65535:
                ev = b.evidence(path, 'docker.expose', i, 'Docker EXPOSE instruction; does not prove a published port')
                port = b.asset(f'port:{path}:{match[1]}', f'{match[1]}/{match[2] or "tcp"}', 'network', 'declared_port', ev, is_security_asset=True, attack_surface_role='infrastructure')
                b.link(config, port, 'declares_port', ev.rule, ev)
            match = re.match(r'\s*FROM\s+([a-zA-Z0-9][a-zA-Z0-9._:/@-]*)(?:\s|$)', line, re.I)
            if match:
                ev = b.evidence(path, 'docker.base_image', i, 'Literal Docker base image')
                image = b.asset('image:' + match[1], safe(match[1]), 'dependency', 'container_image', ev)
                b.link(config, image, 'uses_base_image', ev.rule, ev)
        return
    data = json.loads(text) if name.endswith('.json') else yaml.safe_load(text)
    if not isinstance(data, dict) or name not in {'compose.yml', 'compose.yaml', 'docker-compose.yml', 'docker-compose.yaml'}:
        return
    services = data.get('services', {})
    if not isinstance(services, dict) or len(services) > 1000:
        raise ValueError('Invalid services mapping')
    ids = {}
    for service, settings in services.items():
        if not isinstance(service, str) or not isinstance(settings, dict):
            continue
        ev = b.evidence(path, 'compose.service', description='Explicit Compose service declaration')
        ids[service] = b.asset(f'service:{path}:{service}', safe(service), 'infrastructure', 'container_service', ev, ['Docker Compose'], is_security_asset=True, attack_surface_role='infrastructure')
        b.link(config, ids[service], 'defines_service', ev.rule, ev)
    for service, asset in ids.items():
        settings = services[service]
        deps = settings.get('depends_on', [])
        if isinstance(deps, (list, dict)):
            for target in deps:
                if isinstance(target, str) and target in ids:
                    ev = b.evidence(path, 'compose.depends_on', description='Explicit depends_on reference; startup dependency, not proof of network traffic')
                    b.link(asset, ids[target], 'startup_depends_on', ev.rule, ev)
        image = settings.get('image')
        if isinstance(image, str) and re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,180}', image):
            ev = b.evidence(path, 'compose.image', description='Explicit container image declaration')
            target = b.asset('image:' + image, safe(image), 'dependency', 'container_image', ev)
            b.link(asset, target, 'uses_image', ev.rule, ev)
        ports = settings.get('ports', [])
        if isinstance(ports, list):
            for index, port in enumerate(ports[:100]):
                # Store only validated numerical mapping, never interpolation or arbitrary strings.
                value = str(port)
                if not re.fullmatch(r'(?:[0-9.]+:)?\d{1,5}(?::\d{1,5})?(?:/(?:tcp|udp))?', value):
                    continue
                ev = b.evidence(path, 'compose.published_port', description='Literal Compose ports declaration; deployment reachability unverified')
                target = b.asset(f'published:{path}:{service}:{index}', value, 'network', 'configured_published_port', ev, is_security_asset=True, is_entry_point=True, attack_surface_role='entry_point')
                b.link(asset, target, 'configures_port', ev.rule, ev)


def discover(root, progress=lambda *_: None):
    root = Path(root)
    b = Builder()
    entries = []
    total = 0
    for base, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        for name in list(dirs):
            p = Path(base) / name
            if name in EXCLUDED or p.is_symlink():
                b.result.files.append(FileRecord(path=safe(p.relative_to(root).as_posix()) + '/', size=0, status='skipped', reason='Excluded directory or symbolic link; contents not analyzed'))
                dirs.remove(name)
        for name in sorted(files):
            p = Path(base) / name
            rel = p.relative_to(root).as_posix()
            if p.is_symlink() or not p.is_file():
                b.result.files.append(FileRecord(path=safe(rel), size=0, status='skipped', reason='Not a regular file'))
                continue
            size = p.stat().st_size
            total += size
            entries.append((p, rel, size))
            if len(entries) > MAX_FILES or total > MAX_EXPANDED:
                raise InputError('Repository exceeds file inventory limits')
            if len(Path(rel).parts) > 20:
                raise InputError('Repository exceeds directory depth limit')
    b.package_dirs = {str(Path(rel).parent.as_posix()) for _, rel, _ in entries if Path(rel).name == '__init__.py'}
    for index, (p, path, size) in enumerate(entries):
        suffix = p.suffix.lower()
        name = p.name.lower()
        language = LANGUAGES.get(suffix)
        parser = parse_python if suffix == '.py' else parse_frontend if suffix in {'.js', '.jsx', '.ts', '.tsx'} else parse_dependencies if name in {'requirements.txt', 'pyproject.toml', 'package.json'} else parse_config if name == 'dockerfile' or suffix in {'.json', '.yaml', '.yml'} else None
        scope = 'AST modules, imports, supported constructors and literal routes' if suffix == '.py' else 'Bounded dependency/configuration declarations'
        dimension = 'language' if language else 'configuration'
        technology = language or ('Other files' if parser is None else name)
        reason = ''
        status = 'analyzed'
        if parser is None:
            status, reason = 'not_analyzed', 'No semantic parser in this milestone'
        elif size > MAX_FILE:
            status, reason = 'skipped', 'File exceeds 1 MiB parser limit'
        else:
            try:
                raw = p.read_bytes()
                if b'\x00' in raw:
                    raise ValueError('Binary file')
                text = raw.decode('utf-8-sig')
                # Parse into a temporary builder to avoid keeping observations from failed files.
                local = Builder()
                local.package_dirs = b.package_dirs
                parser(local, path, text)
                for key, asset in local.assets.items():
                    if key not in b.assets:
                        b.assets[key] = asset
                    else:
                        existing = b.assets[key]
                        existing.evidence.extend(ev for ev in asset.evidence if ev not in existing.evidence)
                b.modules.update(local.modules)
                b.imports.extend(local.imports)
                b.intelligence.extend(local.intelligence)
                b.result.observations.extend(local.result.observations)
                for key, coverage in local.coverage.items():
                    for _ in range(coverage.files_seen):
                        b.cover(*key, bool(coverage.files_analyzed), coverage.scope, '; '.join(coverage.limitations))
            except (SyntaxError, ValueError, UnicodeError, yaml.YAMLError, RecursionError, TypeError, AttributeError, OverflowError):
                status, reason = 'not_analyzed', 'Malformed, binary, unsupported encoding or parser limit; file contents not retained'
        limitation = reason
        if status == 'analyzed' and suffix == '.py':
            limitation = 'Bounded calls, registration and authentication declarations only; runtime behavior and arbitrary data flow are unresolved'
        elif status == 'analyzed' and parser == parse_frontend:
            scope = 'Syntax-tree extraction of fetch and imported Axios calls'
            limitation = 'Literal URLs and methods only; dynamic URLs, runtime proxies and arbitrary client wrappers are unresolved'
        elif status == 'analyzed' and parser in {parse_config, parse_dependencies}:
            limitation = 'Only supported declarations are extracted; other fields and dependency formats are not resolved'
        b.cover(dimension, technology, status == 'analyzed', scope if parser else 'Inventory only', limitation)
        b.result.files.append(FileRecord(path=safe(path), size=size, status=status, reason=reason))
        progress(35 + int(45 * (index + 1) / max(1, len(entries))), f'Analyzing files ({index + 1}/{len(entries)})')
    # Resolve only exact module imports, never arbitrary co-occurrence.
    for source, target_name, evidence in b.imports:
        if target_name in b.modules and b.modules[target_name] != source:
            b.link(source, b.modules[target_name], 'imports', 'python.local_import', evidence)
    resolve_frontend(b)
    resolve_intelligence(b)
    b.result.findings = scan_security(b)
    if any(f.status == 'skipped' for f in b.result.files):
        b.cover('configuration', 'Excluded inputs', False, 'Inventory exclusions', 'Some directories/files were excluded; contents not analyzed')
    for category in ('application', 'infrastructure', 'dependency', 'network', 'data', 'identity'):
        count = sum(a.category == category for a in b.assets.values())
        b.result.coverage.append(Coverage(dimension='asset_type', technology=category, status='partially' if count else 'not_analyzed', scope='Supported static declarations only', limitations=['No exhaustive discovery claim; dynamic and unsupported patterns remain unresolved']))
    b.result.assets = list(b.assets.values())
    b.result.coverage.extend(b.coverage.values())
    return b.result
