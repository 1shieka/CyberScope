"""Bounded static relationship rules. No submitted code is imported or executed."""
import ast
from dataclasses import dataclass, field
import re
from urllib.parse import urlsplit


HTTP_METHODS = {'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'}
DATABASES = {
    'sqlite3.connect': 'SQLite', 'psycopg.connect': 'PostgreSQL',
    'psycopg2.connect': 'PostgreSQL', 'psycopg3.connect': 'PostgreSQL',
    'asyncpg.connect': 'PostgreSQL', 'asyncpg.create_pool': 'PostgreSQL',
    'mysql.connector.connect': 'MySQL', 'pymysql.connect': 'MySQL',
    'pymongo.MongoClient': 'MongoDB', 'motor.motor_asyncio.AsyncIOMotorClient': 'MongoDB',
    'sqlalchemy.create_engine': 'SQLAlchemy',
    'sqlalchemy.ext.asyncio.create_async_engine': 'SQLAlchemy',
    'redis.Redis': 'Redis', 'redis.from_url': 'Redis',
    'peewee.SqliteDatabase': 'SQLite', 'peewee.PostgresqlDatabase': 'PostgreSQL',
    'peewee.MySQLDatabase': 'MySQL', 'tortoise.Tortoise.init': 'Tortoise ORM',
}
CMD_RUNNERS = {
    'subprocess.run': 'subprocess.run',
    'subprocess.Popen': 'subprocess.Popen',
    'subprocess.call': 'subprocess.call',
    'subprocess.check_output': 'subprocess.check_output',
    'subprocess.check_call': 'subprocess.check_call',
    'os.system': 'os.system',
    'os.popen': 'os.popen',
    'posix.system': 'os.system',
}
FILE_DOWNLOAD_CALLS = {
    'fastapi.responses.FileResponse', 'starlette.responses.FileResponse',
    'flask.send_file', 'flask.send_from_directory',
    'django.http.FileResponse',
}
SESSION_FACTORIES = {'sqlalchemy.orm.sessionmaker', 'sqlalchemy.ext.asyncio.async_sessionmaker',
                     'sqlalchemy.orm.Session', 'sqlalchemy.ext.asyncio.AsyncSession'}
AUTH_SCHEMES = {
    'fastapi.security.OAuth2PasswordBearer', 'fastapi.security.OAuth2AuthorizationCodeBearer',
    'fastapi.security.HTTPBearer', 'fastapi.security.HTTPBasic',
    'fastapi.security.APIKeyHeader', 'fastapi.security.APIKeyCookie', 'fastapi.security.APIKeyQuery',
}
AUTH_DECORATORS = {'flask_login.login_required', 'flask_jwt_extended.jwt_required',
                   'django.contrib.auth.decorators.login_required',
                   'django.contrib.auth.decorators.permission_required',
                   'flask_security.auth_required', 'flask_security.roles_required'}
AUTH_MIDDLEWARE = {'starlette.middleware.authentication.AuthenticationMiddleware',
                   'django.contrib.auth.middleware.AuthenticationMiddleware'}
DEPENDENCIES = {'fastapi.Depends', 'fastapi.Security'}


def symbol(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return symbol(node.value) + '.' + node.attr
    return ''


def string(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def keyword(call, name):
    return next((k.value for k in call.keywords if k.arg == name), None)


def local_nodes(node):
    """Visit one lexical scope, excluding nested function/class bodies."""
    stack = list(reversed(node.body))
    while stack:
        item = stack.pop()
        yield item
        if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            stack.extend(reversed(list(ast.iter_child_nodes(item))))


@dataclass
class Request:
    asset: str
    url: str
    method: str
    evidence: object
    supporting: list = field(default_factory=list)
    base: str | None = ''


def http_target(value):
    """Retain only origin and path; never credentials, query values or fragments."""
    if not isinstance(value, str) or len(value) > 2000 or any(c.isspace() for c in value):
        return None
    try:
        parts = urlsplit(value)
        if parts.scheme in {'http', 'https'} and parts.hostname:
            host = parts.hostname.lower()
            if ':' in host:
                host = f'[{host}]'
            origin = f'{parts.scheme}://{host}' + (f':{parts.port}' if parts.port else '')
            return origin, parts.path or '/'
        if not parts.scheme and not parts.netloc and value.startswith('/') and not value.startswith('//'):
            return '', parts.path or '/'
    except ValueError:
        pass
    return None


def extract_inputs(node, route_path):
    inputs = []
    if route_path:
        path_params = re.findall(r'\{([a-zA-Z_][a-zA-Z0-9_]*)(?::[^}]+)?\}', route_path)
        path_params.extend(re.findall(r'<(?:\w+:)?([a-zA-Z_][a-zA-Z0-9_]*)>', route_path))
        for p in set(path_params):
            inputs.append(f'{p} (path)')
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        for arg in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]:
            name = arg.arg
            if name in {'self', 'cls', 'request'}:
                continue
            ann_text = symbol(arg.annotation) if arg.annotation else ''
            if not ann_text and isinstance(arg.annotation, ast.Name):
                ann_text = arg.annotation.id
            if any(name == p.split()[0] for p in inputs):
                continue
            if 'UploadFile' in ann_text or 'File' in ann_text:
                inputs.append(f'{name} (file_upload)')
            elif ann_text and ann_text[0].isupper() and ann_text not in {'Depends', 'Security'}:
                inputs.append(f'{name} (body:{ann_text})')
            elif ann_text not in {'Depends', 'Security'}:
                inputs.append(f'{name} (param)')
        for item in local_nodes(node):
            if isinstance(item, ast.Attribute) and symbol(item.value) in {'request', 'req'}:
                attr = item.attr
                if attr in {'args', 'GET'} and not any('(query' in i for i in inputs):
                    inputs.append('request.args (query)')
                elif attr in {'form', 'POST', 'json', 'data'} and not any('(body' in i for i in inputs):
                    inputs.append(f'request.{attr} (body)')
                elif attr in {'files', 'FILES'} and not any('(file' in i for i in inputs):
                    inputs.append(f'request.{attr} (file_upload)')
            elif isinstance(item, ast.Call) and symbol(item.func) in {'request.get_json', 'req.get_json'}:
                if not any('(body' in i for i in inputs):
                    inputs.append('request.get_json() (body)')
    return inputs


class PythonIntelligence:
    kind = 'python'

    def __init__(self, b, path, tree, module_name, module, aliases, objects, routes):
        self.path, self.module_name, self.module = path, module_name, module
        self.tree = tree  # Retained for the security pass; never executed.
        self.aliases, self.objects = dict(aliases), objects
        self.exports, self.bindings, self.calls, self.registrations = {}, {}, [], []
        self.routes, self.requests, self.auth_edges, self.binding_uses = [], [], [], []
        self.evidence = b.evidence(path, 'python.import_binding', description='Module-level import binding used to resolve a cross-file reference')
        self.import_evidence = [b.evidence(path, 'python.import_binding', n.lineno, 'Explicit import binding')
                                for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
        self.functions = {}
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.aliases.pop(node.name, None)
                ev = b.evidence(path, 'python.function', node.lineno, 'Top-level function declaration')
                fn = b.asset(f'function:{path}:{node.name}', node.name, 'application', 'python_function', ev)
                self.functions[node.name] = (fn, node)
                self.exports[f'{module_name}.{node.name}'] = fn
                b.link(module, fn, 'defines', ev.rule, ev)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                for target in (node.targets if isinstance(node, ast.Assign) else [node.target]):
                    if isinstance(target, ast.Name):
                        self.aliases.pop(target.id, None)
        for name, asset in objects.items():
            self.exports[f'{module_name}.{name}'] = asset
        # Module-level `Alias = Annotated[T, Depends(x)]` declarations, the FastAPI-recommended style.
        self.annotated_aliases, self.annotated_uses = {}, []
        for node in tree.body:
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Subscript) \
                    and symbol(node.value.value).rsplit('.', 1)[-1] == 'Annotated':
                deps = self.dependencies(node.value)
                for target in (node.targets if isinstance(node, ast.Assign) else [node.target]):
                    if isinstance(target, ast.Name) and deps:
                        self.annotated_aliases[f'{module_name}.{target.id}'] = [ref for ref, _ in deps]
        self.object_meta = {}
        for node in tree.body:
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                self.assignment(b, node, {}, module)
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if isinstance(target, ast.Name) and target.id in objects:
                        call = node.value
                        prefix_key = 'url_prefix' if self.resolve(call.func).startswith('flask.') else 'prefix'
                        prefix_node = keyword(call, prefix_key)
                        prefix = string(prefix_node) if prefix_node is not None else ''
                        deps = self.dependencies(call)
                        self.object_meta[f'{module_name}.{target.id}'] = (objects[target.id], prefix, deps)
        for name, (fn, node) in self.functions.items():
            locals_ = {a.arg: f'!parameter:{module_name}.{name}.{a.arg}' for a in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]}
            for param in (node.args.vararg, node.args.kwarg):
                if param:
                    locals_[param.arg] = f'!parameter:{module_name}.{name}.{param.arg}'
            # Any local assignment shadows globals throughout a Python function.
            for item in local_nodes(node):
                if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Store):
                    locals_[item.id] = f'!local:{module_name}.{name}.{item.id}'
            self.add_dependencies(b, fn, node, {})
            for dec in node.decorator_list:
                call = dec if isinstance(dec, ast.Call) else None
                resolved = self.resolve(call.func if call else dec)
                if resolved in AUTH_DECORATORS:
                    # Guards outside route decorators wrap a name after registration.
                    position = node.decorator_list.index(dec)
                    route_positions = [node.decorator_list.index(r[3]) for r in routes if r[1] is node]
                    if any(position < index for index in route_positions):
                        b.cover('asset_type', 'Unresolved authentication decorator order', False,
                                'Authentication guards inside route decorators', 'An outer guard does not establish protection of the registered handler')
                        continue
                    optional = call and any(k.arg == 'optional' and not (isinstance(k.value, ast.Constant) and k.value.value is False) for k in call.keywords)
                    ev = b.evidence(path, 'auth.decorator', dec.lineno, 'Recognized authentication decorator; enforcement is not runtime verified')
                    auth = b.asset('auth:' + resolved, resolved.rsplit('.', 1)[-1], 'identity', 'authentication_guard', ev, is_security_asset=True, attack_surface_role='auth_boundary')
                    self.auth_edges.append((fn, auth, ev, not optional))
            is_upload = any(
                'UploadFile' in (symbol(a.annotation) if a.annotation else '')
                for a in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
            ) or any(
                isinstance(item, ast.Attribute) and item.attr in {'files', 'FILES'} and symbol(item.value) in {'request', 'req'}
                for item in local_nodes(node)
            )
            if is_upload:
                ev_up = b.evidence(path, 'file.upload_handler', node.lineno, f'File upload handler in {node.name}')
                up_asset = b.asset(f'upload:{path}:{node.name}', f'File upload ({node.name})', 'application', 'sensitive_operation', ev_up,
                                   operation='file_upload', is_security_asset=True, is_sensitive=True, attack_surface_role='sensitive_sink')
                b.link(fn, up_asset, 'handles_file_upload', 'file.upload_handler', ev_up)
            for item in local_nodes(node):
                if isinstance(item, (ast.Assign, ast.AnnAssign)):
                    self.assignment(b, item, locals_, fn)
                elif isinstance(item, (ast.Import, ast.ImportFrom)):
                    # Nested imports are intentionally unresolved, not treated as globals.
                    for alias in item.names:
                        locals_[alias.asname or alias.name.split('.')[0]] = '!nested_import'
                if isinstance(item, ast.Call):
                    self.call(b, item, locals_, fn)
        for route, node, owner, decorator, value, methods in routes:
            handler = self.functions.get(node.name)
            if handler and handler[1] is node:
                ev = b.evidence(path, 'python.route_handler', decorator.lineno, 'Route decorator is attached to this handler')
                b.link(route, handler[0], 'handled_by', ev.rule, ev)
                self.add_dependencies(b, handler[0], decorator, {})
                inputs = extract_inputs(node, value)
                b.assets[route].attributes.update(
                    inputs=inputs,
                    has_user_input=len(inputs) > 0,
                    privileged=any(x in (value or '').lower() for x in ['/admin', '/manage', '/internal']),
                    is_security_asset=True,
                    is_entry_point=True,
                    attack_surface_role='entry_point',
                )
                b.assets[handler[0]].attributes.update(
                    is_security_asset=True,
                    attack_surface_role='request_handler',
                )
                self.routes.append({'asset': route, 'handler': handler[0], 'owner': f'{module_name}.{owner}',
                                    'path': value, 'methods': methods, 'evidence': ev})
        # Django literal path declarations attach imported or local handlers.
        for node in local_nodes(tree):
            if isinstance(node, ast.Call):
                self.call(b, node, {}, module)
                name = self.resolve(node.func)
                if name == 'django.urls.path' and len(node.args) >= 2 and string(node.args[0]) is not None:
                    route = next((a for a in b.assets.values() if a.subtype == 'url_pattern' and a.evidence[0].line_start == node.lineno), None)
                    if route:
                        ev = b.evidence(path, 'django.route_handler', node.lineno, 'Literal URL declaration references a handler; registration remains unresolved')
                        self.calls.append((route.id, self.resolve(node.args[1]), 'handled_by', ev))
        b.cover('asset_type', 'Relationship intelligence', True,
                'Module-level Python functions, explicit imports, selected database/HTTP clients and authentication declarations',
                'Class methods, arbitrary wrappers, branching and runtime enforcement are unresolved')

    def resolve(self, node, locals_=None):
        name = symbol(node)
        if not name:
            return ''
        head, *tail = name.split('.')
        root = (locals_ or {}).get(head, self.aliases.get(head, f'{self.module_name}.{head}'))
        return '.'.join([root, *tail])

    def dependencies(self, node):
        return [(self.resolve(n.args[0]), n) for n in ast.walk(node)
                if isinstance(n, ast.Call) and self.resolve(n.func) in DEPENDENCIES and n.args]

    def add_dependencies(self, b, source, node, locals_):
        # Function defaults, Annotated parameters and decorator dependencies only.
        nodes = [node.args, *node.decorator_list] if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else [node]
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for arg in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]:
                if isinstance(arg.annotation, (ast.Name, ast.Attribute)):
                    ev = b.evidence(self.path, 'python.annotated_dependency', arg.annotation.lineno,
                                    'Parameter annotated with an Annotated[..., Depends()] alias')
                    self.annotated_uses.append((source, self.resolve(arg.annotation), ev))
        for root in nodes:
            for ref, dep in self.dependencies(root):
                ev = b.evidence(self.path, 'python.dependency', dep.lineno, 'Explicit FastAPI Depends/Security declaration')
                self.calls.append((source, ref, 'depends_on', ev))

    def assignment(self, b, node, locals_, owner):
        call = node.value
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        names = [n.id for n in targets if isinstance(n, ast.Name)]
        if not names:
            return
        ref = f'{self.module_name}.{names[0]}' if owner == self.module else f'{self.module_name}.@{owner}.{names[0]}:{node.lineno}'
        if owner != self.module:
            for name in names:
                locals_[name] = ref
        if not isinstance(call, ast.Call):
            return
        name = self.resolve(call.func, locals_)
        ev = b.evidence(self.path, 'database.constructor', call.lineno, 'Recognized database client constructor; connection details are not retained')
        if name in DATABASES:
            engine = DATABASES[name]
            asset = b.asset(f'database:{self.path}:{call.lineno}', f'{engine} connection', 'data', 'database', ev, [engine], connection_details='not retained', is_security_asset=True, is_sensitive=True, attack_surface_role='data_store')
            self.bindings[ref] = ('database', asset, [ev])
            self.binding_uses.append((owner, ref, ev))
        elif name in SESSION_FACTORIES:
            bind = keyword(call, 'bind') or (call.args[0] if call.args else None)
            if bind is not None:
                self.bindings[ref] = ('alias', self.resolve(bind, locals_), [ev])
        elif name in AUTH_SCHEMES:
            ev = b.evidence(self.path, 'auth.security_scheme', call.lineno, 'Recognized FastAPI security dependency constructor')
            auto_error = keyword(call, 'auto_error')
            mandatory = auto_error is None or (isinstance(auto_error, ast.Constant) and auto_error.value is True)
            asset = b.asset(f'auth_scheme:{self.path}:{call.lineno}', name.rsplit('.', 1)[-1], 'identity', 'authentication_scheme', ev, required_by_declaration=mandatory, is_security_asset=True, attack_surface_role='auth_boundary')
            self.bindings[ref] = ('auth' if mandatory else 'optional_auth', asset, [ev])
            self.exports[ref] = asset
        elif name in {'httpx.Client', 'httpx.AsyncClient', 'requests.Session'}:
            base_node = keyword(call, 'base_url')
            base = string(base_node) if base_node is not None else ''
            self.bindings[ref] = ('http', base, [b.evidence(self.path, 'http.client', call.lineno, 'Recognized HTTP client constructor')])
        else:
            # Only resolve through recorded bindings, never variable-name guesses.
            self.bindings[ref] = ('alias', name, [b.evidence(self.path, 'python.binding', call.lineno, 'Explicit constructor/factory binding')])

    def call(self, b, node, locals_, owner):
        name = self.resolve(node.func, locals_)
        ev = b.evidence(self.path, 'python.call', node.lineno, 'Explicit call expression; branching and runtime invocation are unresolved')
        self.calls.append((owner, name, 'calls', ev))
        if name in CMD_RUNNERS:
            runner = CMD_RUNNERS[name]
            ev_cmd = b.evidence(self.path, 'command.subprocess', node.lineno, f'System command execution call ({runner})')
            cmd_asset = b.asset(f'cmd:{self.path}:{node.lineno}', f'Command execution ({runner.rsplit(".", 1)[-1]})', 'application', 'sensitive_operation', ev_cmd,
                                operation='command_execution', runner=runner, is_security_asset=True, is_sensitive=True, attack_surface_role='sensitive_sink')
            b.link(owner, cmd_asset, 'executes_command', 'command.subprocess', ev_cmd)
        if name in FILE_DOWNLOAD_CALLS or (isinstance(node.func, ast.Name) and node.func.id in {'FileResponse', 'send_file', 'send_from_directory'}):
            fn_call = name.rsplit('.', 1)[-1] if '.' in name else node.func.id
            ev_dl = b.evidence(self.path, 'file.download', node.lineno, f'File download/serving ({fn_call})')
            dl_asset = b.asset(f'file_dl:{self.path}:{node.lineno}', f'File download ({fn_call})', 'application', 'sensitive_operation', ev_dl,
                               operation='file_download', is_security_asset=True, is_sensitive=True, attack_surface_role='sensitive_sink')
            b.link(owner, dl_asset, 'serves_file', 'file.download', ev_dl)
        if name in {'boto3.client', 'boto3.resource'} and node.args:
            svc = string(node.args[0])
            if svc:
                svc_clean = svc.lower()
                is_db = svc_clean in {'dynamodb', 'rds'}
                category = 'data' if is_db else 'network'
                subtype = 'database' if is_db else 'external_service'
                tech = f'AWS {svc.upper()}'
                ev_boto = b.evidence(self.path, 'aws.sdk', node.lineno, f'AWS SDK client constructor ({tech})')
                target = b.asset(f'aws:{self.path}:{node.lineno}:{svc_clean}', tech, category, subtype, ev_boto, [tech],
                                 is_security_asset=True, is_sensitive=True,
                                 attack_surface_role='data_store' if is_db else 'external_service')
                b.link(owner, target, 'connects_to_database' if is_db else 'calls_external_service', 'aws.sdk', ev_boto)
        for sdk_prefix, sdk_name in [('stripe.', 'Stripe'), ('sendgrid.', 'SendGrid'), ('twilio.', 'Twilio'), ('openai.', 'OpenAI')]:
            if name.startswith(sdk_prefix):
                ev_sdk = b.evidence(self.path, f'sdk.{sdk_name.lower()}', node.lineno, f'{sdk_name} SDK integration call')
                sdk_asset = b.asset(f'sdk:{self.path}:{sdk_name.lower()}', f'{sdk_name} Service', 'network', 'external_service', ev_sdk, [sdk_name],
                                    is_security_asset=True, is_sensitive=True, attack_surface_role='external_service')
                b.link(owner, sdk_asset, 'calls_external_service', f'sdk.{sdk_name.lower()}', ev_sdk)
                break
        if isinstance(node.func, ast.Attribute):
            base = self.resolve(node.func.value, locals_)
            self.binding_uses.append((owner, base, ev))
            if node.func.attr in {'include_router', 'register_blueprint'} and node.args:
                prefix_key = 'prefix' if node.func.attr == 'include_router' else 'url_prefix'
                prefix_node = keyword(node, prefix_key)
                prefix = string(prefix_node) if prefix_node is not None else ''
                self.registrations.append((base, self.resolve(node.args[0], locals_), prefix, self.dependencies(node), ev, prefix_node is not None))
            if node.func.attr == 'add_middleware' and node.args and self.resolve(node.args[0]) in AUTH_MIDDLEWARE:
                auth = b.asset(f'middleware:{self.path}:{node.lineno}', 'AuthenticationMiddleware', 'identity', 'authentication_middleware', ev,
                               enforcement='authentication context only; route protection unresolved',
                               is_security_asset=True, attack_surface_role='auth_boundary')
                self.calls.append((auth, base, 'middleware_on', ev))
        method = name.rsplit('.', 1)[-1].upper()
        if method in HTTP_METHODS and node.args:
            root = name.rsplit('.', 1)[0]
            if root in {'requests', 'httpx'}:
                self.request(b, owner, node, string(node.args[0]), method)
            else:
                # Resolve explicit client instances after cross-file bindings are merged.
                self.requests.append(('client', owner, root, node, string(node.args[0]), method))
        if name == 'urllib.request.urlopen' and node.args:
            self.request(b, owner, node, string(node.args[0]), 'GET')
        self.binding_uses.append((owner, name, ev))

    def request(self, b, owner, node, url, method, base='', supporting=()):
        if url is None or base is None:
            b.cover('asset_type', 'Unresolved HTTP calls', False, 'Literal HTTP URLs only', 'A dynamic URL or client base URL could not be resolved')
            return
        ev = b.evidence(self.path, 'python.http_request', node.lineno, 'HTTP client call with a literal URL; runtime request unverified')
        asset = b.asset(f'http:{self.path}:{node.lineno}:{node.col_offset}', f'{method} HTTP request', 'network', 'http_request', ev, method=method, is_security_asset=True, attack_surface_role='external_request')
        b.link(owner, asset, 'makes_request', ev.rule, ev)
        self.requests.append(Request(asset, url, method, ev, list(supporting), base))


def resolve_intelligence(b):
    contexts = [c for c in b.intelligence if getattr(c, 'kind', '') == 'python']
    symbols, bindings, meta, registrations, routes, requests = {}, {}, {}, [], [], []
    for c in contexts:
        symbols.update(c.exports)
        bindings.update(c.bindings)
        meta.update(c.object_meta)
        registrations.extend(c.registrations)
        routes.extend(c.routes)

    def binding(ref):
        evidence, seen = [], set()
        while ref in bindings and ref not in seen and len(seen) < 16:
            seen.add(ref)
            kind, target, support = bindings[ref]
            evidence.extend(support)
            if kind != 'alias':
                return kind, target, evidence
            ref = target
        return None, None, evidence

    annotated = {}
    for c in contexts:
        annotated.update(c.annotated_aliases)
    b.annotated_aliases = annotated
    for c in contexts:
        for source, alias, ev in c.annotated_uses:
            for ref in annotated.get(alias, []):
                c.calls.append((source, ref, 'depends_on', ev))
    for c in contexts:
        for source, target, kind, ev in c.calls:
            if kind == 'middleware_on':
                if target in symbols:
                    b.link(symbols[target], source, 'installs_middleware', 'auth.middleware', ev)
                continue
            if target in symbols and source != symbols[target]:
                b.link(source, symbols[target], kind, f'python.{kind}', ev,
                       [*b.assets[symbols[target]].evidence, *(c.import_evidence if not target.startswith(c.module_name + '.') else [])])
            bk, asset, support = binding(target)
            if kind == 'depends_on' and bk in {'auth', 'optional_auth'}:
                b.link(source, asset, 'requires_authentication' if bk == 'auth' else 'uses_optional_authentication', 'auth.security_dependency', ev, support)
        for source, ref, ev in c.binding_uses:
            kind, asset, support = binding(ref)
            if kind == 'database':
                b.link(source, asset, 'uses_database', 'database.explicit_binding', ev, support)
        for source, auth, ev, mandatory in c.auth_edges:
            b.link(source, auth, 'requires_authentication' if mandatory else 'uses_optional_authentication', 'auth.decorator', ev)
        for item in list(c.requests):
            if isinstance(item, Request):
                requests.append(item)
            elif item[0] == 'client':
                _, owner, root, node, url, method = item
                kind, base, support = binding(root)
                if kind == 'http':
                    previous = len(c.requests)
                    c.request(b, owner, node, url, method, base, support)
                    requests.extend(r for r in c.requests[previous:] if isinstance(r, Request))

    # Resolve mounts by explicit imported symbol. No assumed router registration.
    mounts = {}
    for ref, (asset, prefix, deps) in meta.items():
        if b.assets[asset].subtype == 'web_application':
            mounts[ref] = [('', [], deps)]
    for _ in range(12):
        changed = False
        for owner, target, prefix, deps, ev, explicit_prefix in registrations:
            if owner not in mounts or target not in meta:
                continue
            b.link(symbols[owner], meta[target][0], 'registers_router', 'python.router_registration', ev)
            own_prefix = meta[target][1]
            # Flask registration overrides a blueprint's url_prefix.
            if 'Flask' in b.assets[meta[target][0]].technologies and explicit_prefix:
                own_prefix = ''
            if prefix is None or own_prefix is None:
                continue
            for parent, support, inherited in list(mounts[owner]):
                value = parent + prefix + own_prefix
                record = (value, [*support, ev], [*inherited, *deps, *meta[target][2]])
                if len(value) > 500 or len(record[1]) > 12:
                    continue
                current = mounts.setdefault(target, [])
                if record not in current and len(current) < 32:
                    current.append(record)
                    changed = True
        if not changed:
            break
    for route in routes:
        asset = b.assets[route['asset']]
        effective = mounts.get(route['owner'], [])
        asset.attributes['declared_path'] = asset.attributes.get('path', '')
        asset.attributes['effective_paths'] = []
        dependency_sets = [{ref for ref, _ in [*deps, *meta.get(route['owner'], (None, None, []))[2]]} for _, _, deps in effective]
        shared_dependencies = set.intersection(*dependency_sets) if dependency_sets else set()
        for prefix, support, dependencies in effective:
            full_path = prefix + route['path']
            # Redact with the same label policy used for all persisted source values.
            from cyberscope.analysis.discovery import safe
            clean = safe(full_path)
            if clean not in asset.attributes['effective_paths']:
                asset.attributes['effective_paths'].append(clean)
            for ref, dep in [*dependencies, *meta.get(route['owner'], (None, None, []))[2]]:
                target = symbols.get(ref)
                if target:
                    ev = b.evidence(route['evidence'].path, 'auth.inherited_dependency', route['evidence'].line_start,
                                    'Route inherits an explicit application/router dependency')
                    kind, _, binding_evidence = binding(ref)
                    relation = 'depends_on' if ref in shared_dependencies else 'uses_mount_dependency'
                    if kind in {'auth', 'optional_auth'}:
                        relation = 'requires_authentication' if kind == 'auth' and ref in shared_dependencies else 'uses_optional_authentication'
                    b.link(asset.id, target, relation, ev.rule, ev, [*support, *binding_evidence, *b.assets[target].evidence])
            route.setdefault('matches', []).append((full_path, support))
        if not effective:
            b.cover('asset_type', 'Unresolved router registration', False, 'Explicit include_router/register_blueprint only',
                    'A router route has no resolved mount or has a dynamic prefix')

    # Traverse bounded, evidence-backed function/dependency paths.
    observations = list(b.result.observations)
    adjacency = {}
    for o in observations:
        adjacency.setdefault(o.source, []).append(o)

    def reachable(start, allowed):
        stack, seen, visits, truncated = [(start, [], 0)], set(), 0, False
        while stack and visits < 256:
            current, support, depth = stack.pop()
            if depth > 12:
                truncated = True
                continue
            if current in seen:
                continue
            seen.add(current)
            visits += 1
            for edge in adjacency.get(current, []):
                chain = [*support, edge.evidence, *edge.supporting_evidence]
                yield edge, chain
                if edge.type in allowed:
                    stack.append((edge.target, chain, depth + 1))
        if stack or truncated:
            b.cover('asset_type', 'Bounded relationship traversal', False, 'At most 12 links and 256 visited components per route',
                    'A relationship chain exceeded traversal limits; additional connections remain unresolved')

    all_routes = [a for a in b.assets.values() if a.subtype in {'api_route', 'url_pattern'}]
    for route in all_routes:
        route.attributes['authentication'] = 'unresolved'
        for edge, chain in reachable(route.id, {'handled_by', 'depends_on', 'calls'}):
            if edge.type == 'uses_database':
                b.link(route.id, edge.target, 'connects_to_database', 'relationship.route_database', chain[0], chain[1:], status='inferred')
            elif edge.type == 'executes_command':
                b.link(route.id, edge.target, 'executes_command', 'relationship.route_command', chain[0], chain[1:], status='inferred')
            elif edge.type == 'handles_file_upload':
                b.link(route.id, edge.target, 'handles_file_upload', 'relationship.route_file_upload', chain[0], chain[1:], status='inferred')
            elif edge.type == 'serves_file':
                b.link(route.id, edge.target, 'serves_file', 'relationship.route_file_download', chain[0], chain[1:], status='inferred')
        for edge, chain in reachable(route.id, {'handled_by', 'depends_on'}):
            if edge.type == 'requires_authentication':
                route.attributes['authentication'] = 'required_by_declaration'
                b.link(route.id, edge.target, 'requires_authentication', 'relationship.route_authentication', chain[0], chain[1:], status='inferred')
        is_auth = route.attributes.get('authentication') == 'required_by_declaration'
        route.attributes['auth_status'] = 'authenticated' if is_auth else 'public_unauthenticated'

    for c in b.intelligence:
        if getattr(c, 'kind', '') == 'frontend':
            requests.extend(c.requests)
    for req in requests:
        url = req.url
        if req.base:
            url = req.base.rstrip('/') + '/' + url.lstrip('/') if not urlsplit(url).scheme else url
        target = http_target(url)
        if not target:
            b.cover('asset_type', 'Unresolved HTTP targets', False, 'Absolute HTTP URLs or root-relative paths', 'A relative, dynamic or unsupported URL could not be mapped')
            continue
        origin, path = target
        from cyberscope.analysis.discovery import safe
        b.assets[req.asset].attributes.update(path=safe(path), origin=safe(origin), resolution='unresolved')
        b.assets[req.asset].name = safe(f'{req.method} {origin}{path}')
        if origin:
            ev = req.evidence
            service = b.asset('external:' + origin, origin, 'network', 'external_service', ev,
                              scope='HTTP origin; ownership and runtime reachability unverified',
                              is_security_asset=True, is_sensitive=True, attack_surface_role='external_service')
            b.link(req.asset, service, 'calls_external_service', 'http.literal_origin', ev, req.supporting)
            b.assets[req.asset].attributes['resolution'] = 'external_origin'
            continue
        matches = []
        for route in routes:
            if req.method not in route['methods']:
                continue
            for full_path, support in route.get('matches', []):
                # Exact literal paths only. Parameterized paths remain unresolved.
                if path == full_path and not any(char in full_path for char in '{}<>'):
                    matches.append((route, support))
        unique = {r['asset'] for r, _ in matches}
        if len(unique) == 1:
            route, support = matches[0]
            b.link(req.asset, route['asset'], 'calls_api', 'http.method_path_match', req.evidence,
                   [*req.supporting, route['evidence'], *support], status='inferred')
            b.assets[req.asset].attributes['resolution'] = 'unique_method_path_match'
        else:
            b.assets[req.asset].attributes['resolution'] = 'ambiguous' if matches else 'unresolved'
            b.cover('asset_type', 'Unresolved frontend/backend matches', False, 'Unique literal method and effective path',
                    'No unique backend route match; proxies, deployment routing and parameterized paths are unresolved')

    for route in all_routes:
        for edge, _ in reachable(route.id, {'handled_by', 'depends_on', 'calls'}):
            target_asset = b.assets.get(edge.target)
            if target_asset and target_asset.subtype == 'python_function':
                if target_asset.attributes.get('attack_surface_role') != 'request_handler':
                    target_asset.attributes['is_security_asset'] = True
                    target_asset.attributes['attack_surface_role'] = 'service'

    for asset in b.assets.values():
        if asset.subtype in {'api_route', 'url_pattern'}:
            asset.attributes.setdefault('is_security_asset', True)
            asset.attributes.setdefault('is_entry_point', True)
            asset.attributes.setdefault('attack_surface_role', 'entry_point')
        elif asset.subtype in {'database'}:
            asset.attributes.setdefault('is_security_asset', True)
            asset.attributes.setdefault('is_sensitive', True)
            asset.attributes.setdefault('attack_surface_role', 'data_store')
        elif asset.subtype in {'external_service'}:
            asset.attributes.setdefault('is_security_asset', True)
            asset.attributes.setdefault('is_sensitive', True)
            asset.attributes.setdefault('attack_surface_role', 'external_service')
        elif asset.subtype in {'authentication_guard', 'authentication_scheme', 'authentication_middleware'}:
            asset.attributes.setdefault('is_security_asset', True)
            asset.attributes.setdefault('attack_surface_role', 'auth_boundary')
        elif asset.subtype in {'sensitive_operation'}:
            asset.attributes.setdefault('is_security_asset', True)
            asset.attributes.setdefault('is_sensitive', True)
            asset.attributes.setdefault('attack_surface_role', 'sensitive_sink')
        elif asset.subtype in {'http_request'}:
            if asset.id.startswith('frontend_request:'):
                asset.attributes.setdefault('is_security_asset', True)
                asset.attributes.setdefault('is_entry_point', True)
                asset.attributes.setdefault('attack_surface_role', 'frontend_entry_point')
            else:
                asset.attributes.setdefault('is_security_asset', True)
                asset.attributes.setdefault('attack_surface_role', 'external_request')
        elif asset.subtype in {'configured_published_port'}:
            asset.attributes.setdefault('is_security_asset', True)
            asset.attributes.setdefault('is_entry_point', True)
            asset.attributes.setdefault('attack_surface_role', 'entry_point')
        elif asset.subtype in {'container_service', 'declared_port'}:
            asset.attributes.setdefault('is_security_asset', True)
            asset.attributes.setdefault('attack_surface_role', 'infrastructure')
        elif asset.attributes.get('attack_surface_role') not in {'request_handler', 'service'}:
            asset.attributes.setdefault('is_security_asset', False)
            asset.attributes.setdefault('attack_surface_role', 'internal_component')
