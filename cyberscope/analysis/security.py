"""Static security rules over already-parsed Python ASTs. Submitted code is never executed.

Two passes:
1. Interprocedural taint: user input enters at route-handler parameters and request objects, flows
   through assignments, string building and calls to local helpers, and is reported when it reaches
   a dangerous sink without passing a recognized sanitizer.
2. Patterns: insecure configuration, weak cryptography and hardcoded secrets anywhere in the code.

Findings carry file:line evidence and a step-by-step trace. Literal values (query text, secrets)
are inspected only to classify a call and are never persisted.
"""
import ast
import re

from cyberscope.analysis.intelligence import symbol, string, keyword
from cyberscope.models import Evidence, Finding, TraceStep

RULES = {
    # Taint rules: user input reaches a dangerous operation.
    'sql_injection': ('CWE-89', 'SQL injection', 'injection', 'critical',
                      'User input is formatted into SQL text.',
                      'Use parameterized queries (placeholders plus a separate parameters argument) or the ORM query API.'),
    'command_injection': ('CWE-78', 'OS command injection', 'injection', 'critical',
                          'User input reaches a shell command.',
                          'Avoid the shell: pass an argument list without shell=True, validate against an allowlist, or quote with shlex.quote.'),
    'argument_injection': ('CWE-88', 'Command argument injection', 'injection', 'medium',
                           'User input is passed as an argument to an external program.',
                           'Validate the value against an allowlist and terminate options with "--" before user-supplied arguments.'),
    'code_injection': ('CWE-94', 'Code injection', 'injection', 'critical',
                       'User input is evaluated as Python code.',
                       'Never evaluate user input. Use ast.literal_eval for literals or an explicit parser.'),
    'unsafe_deserialization': ('CWE-502', 'Unsafe deserialization', 'injection', 'critical',
                               'User input is deserialized with a format that can execute code.',
                               'Use JSON or yaml.safe_load for untrusted data; never unpickle user input.'),
    'path_traversal': ('CWE-22', 'Path traversal', 'injection', 'high',
                       'User input controls a filesystem path.',
                       'Resolve the path and verify it stays inside an allowed base directory, or use werkzeug.utils.secure_filename.'),
    'ssrf': ('CWE-918', 'Server-side request forgery', 'injection', 'high',
             'User input controls the destination of a server-side HTTP request.',
             'Validate the URL against an allowlist of hosts and schemes; never let users choose the full URL.'),
    'ssti': ('CWE-1336', 'Server-side template injection', 'injection', 'high',
             'User input is compiled as a template.',
             'Render fixed templates and pass user input only as context variables.'),
    'xss': ('CWE-79', 'Cross-site scripting', 'injection', 'medium',
            'User input is returned as HTML without escaping.',
            'Render through an auto-escaping template, or escape with markupsafe.escape / html.escape.'),
    'open_redirect': ('CWE-601', 'Open redirect', 'injection', 'medium',
                      'User input controls a redirect target.',
                      'Redirect only to relative paths or an allowlist of hosts.'),
    # Pattern rules: no taint required.
    'dynamic_sql': ('CWE-89', 'Dynamically built SQL', 'injection', 'low',
                    'SQL text is built with string formatting. No user input was traced to it, but the pattern is injection-prone.',
                    'Use parameterized queries even for internal values.'),
    'shell_enabled': ('CWE-78', 'Shell enabled with a dynamic command', 'injection', 'low',
                      'A subprocess runs a non-literal command through the shell.',
                      'Pass an argument list without shell=True.'),
    'debug_enabled': ('CWE-489', 'Debug mode enabled', 'configuration', 'medium',
                      'Debug mode exposes stack traces and, for Flask/Werkzeug, an interactive console that executes code.',
                      'Disable debug mode outside local development and read it from the environment.'),
    'tls_verification_disabled': ('CWE-295', 'TLS certificate verification disabled', 'configuration', 'medium',
                                  'An HTTPS request is made with certificate verification turned off, allowing interception.',
                                  'Remove verify=False; pass a CA bundle path if a private CA is required.'),
    'unsafe_yaml_load': ('CWE-502', 'Unsafe YAML load', 'configuration', 'medium',
                         'yaml.load without SafeLoader can construct arbitrary Python objects.',
                         'Use yaml.safe_load or Loader=yaml.SafeLoader.'),
    'permissive_cors': ('CWE-942', 'Permissive CORS policy', 'configuration', 'medium',
                        'Any origin may make cross-origin requests to this application.',
                        'List the trusted origins explicitly, especially when credentials are allowed.'),
    'jwt_signature_unverified': ('CWE-347', 'JWT signature not verified', 'cryptography', 'high',
                                 'Tokens are decoded without verifying their signature, so they can be forged.',
                                 'Verify signatures and pin the expected algorithms, e.g. algorithms=["HS256"].'),
    'weak_hash': ('CWE-328', 'Weak hash algorithm', 'cryptography', 'low',
                  'MD5/SHA-1 are broken for security purposes such as passwords or integrity checks.',
                  'Use hashlib.sha256 for integrity, and bcrypt/argon2/scrypt for passwords. Pass usedforsecurity=False if this is not security-relevant.'),
    'hardcoded_secret': ('CWE-798', 'Hardcoded secret', 'secrets', 'high',
                         'A credential-like value is assigned from a string literal in source code. The value is not stored by CyberScope.',
                         'Load secrets from environment variables or a secrets manager, and rotate this value.'),
    # Access-control rules, produced in vulnerabilities.py from the attack surface.
    'missing_auth_privileged': ('CWE-306', 'Privileged endpoint without authentication', 'access_control', 'high',
                                'An administrative-looking route has no recognized authentication guard.',
                                'Require authentication and an authorization check on this route or its router.'),
    'missing_auth_state_change': ('CWE-306', 'State-changing endpoint without authentication', 'access_control', 'medium',
                                  'A write endpoint reaches a data store or sensitive operation with no recognized authentication guard.',
                                  'Require authentication on this route or its router, or document why it is intentionally public.'),
}

REQUEST_NAMES = {'request', 'req'}
REQUEST_ATTRS = {'args', 'form', 'json', 'data', 'values', 'files', 'cookies', 'headers', 'GET', 'POST', 'FILES',
                 'COOKIES', 'body', 'query_params', 'path_params', 'get_json', 'get_data', 'stream',
                 'url', 'full_path', 'path', 'query_string', 'referrer', 'user_agent', 'base_url'}
REQUEST_GLOBALS = {'flask.request', 'quart.request', 'bottle.request'}
NON_INPUT_ANNOTATIONS = ('Request', 'Response', 'BackgroundTasks', 'WebSocket', 'Session', 'AsyncSession', 'HTTPConnection')
DEPENDENCY_CALLS = {'fastapi.Depends', 'fastapi.Security', 'Depends', 'Security'}

SANITIZERS = {
    'int', 'float', 'bool', 'len', 'abs', 'round', 'hash', 'ord', 'id',
    'shlex.quote', 'pipes.quote', 'werkzeug.utils.secure_filename', 'werkzeug.secure_filename',
    'os.path.basename', 'uuid.UUID', 'html.escape', 'markupsafe.escape', 'flask.escape', 'cgi.escape',
    'urllib.parse.quote', 'urllib.parse.quote_plus', 're.escape', 'bleach.clean', 'django.utils.html.escape',
    'ast.literal_eval', 'json.dumps', 'hashlib.sha256', 'hashlib.sha512', 'bcrypt.hashpw', 'secrets.compare_digest',
}

SQL_METHODS = {'execute', 'executemany', 'executescript', 'raw', 'extra'}
SQL_FUNCTIONS = {'sqlalchemy.text', 'sqlalchemy.sql.text', 'sqlalchemy.sql.expression.text',
                 'pandas.read_sql', 'pandas.read_sql_query'}
SHELL_FUNCTIONS = {'os.system', 'os.popen', 'subprocess.getoutput', 'subprocess.getstatusoutput',
                   'commands.getoutput', 'asyncio.create_subprocess_shell'}
SUBPROCESS_FUNCTIONS = {'subprocess.run', 'subprocess.Popen', 'subprocess.call', 'subprocess.check_output',
                        'subprocess.check_call', 'asyncio.create_subprocess_exec', 'os.execv', 'os.execvp', 'os.spawnv'}
CODE_FUNCTIONS = {'eval', 'exec', 'compile', 'builtins.eval', 'builtins.exec'}
DESERIALIZERS = {'pickle.loads', 'pickle.load', 'cPickle.loads', '_pickle.loads', 'marshal.loads', 'dill.loads',
                 'jsonpickle.decode', 'yaml.unsafe_load', 'yaml.full_load'}
PATH_FUNCTIONS = {'open', 'builtins.open', 'io.open', 'os.open', 'os.remove', 'os.unlink', 'os.rmdir', 'os.listdir',
                  'os.makedirs', 'shutil.rmtree', 'shutil.copy', 'shutil.copyfile', 'shutil.move',
                  'flask.send_file', 'fastapi.responses.FileResponse', 'starlette.responses.FileResponse',
                  'django.http.FileResponse', 'aiofiles.open'}
PATH_METHODS = {'read_text', 'read_bytes', 'write_text', 'write_bytes', 'unlink', 'rmdir', 'touch', 'open'}
PATH_CONSTRUCTORS = {'pathlib.Path', 'pathlib.PurePath', 'pathlib.PosixPath'}
HTTP_LIBS = {'requests', 'httpx'}
HTTP_VERBS = {'get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'request', 'stream'}
TEMPLATE_FUNCTIONS = {'flask.render_template_string', 'jinja2.Template', 'django.template.Template'}
HTML_FUNCTIONS = {'markupsafe.Markup', 'flask.Markup', 'django.utils.safestring.mark_safe',
                  'fastapi.responses.HTMLResponse', 'starlette.responses.HTMLResponse', 'django.http.HttpResponse'}
REDIRECTS = {'flask.redirect', 'fastapi.responses.RedirectResponse', 'starlette.responses.RedirectResponse',
             'django.shortcuts.redirect', 'django.http.HttpResponseRedirect'}

SQL_WORDS = re.compile(r'(?i)\b(select|insert|update|delete|where|from|into|values|drop|create|alter|order\s+by)\b')
FIXED_HOST = re.compile(r'^https?://[^/{}\s]+/')
SECRET_NAME = re.compile(r'(?i)(?:^|_)(?:secret|password|passwd|pwd|api_?key|apikey|access_?key|auth_?token|token|private_?key|client_secret|secret_key|signing_key)(?:$|_)')
SECRET_NAME_EXEMPT = re.compile(r'(?i)_(?:url|uri|name|field|header|type|path|file|env|length|len|expires?|expiry|prefix|endpoint|id|key_name|hint|label|regex|pattern|algorithm|alg|ttl|lifetime|minutes|seconds|days)$')
PLACEHOLDER = re.compile(r'(?i)(change.?me|your[-_ ]|example|dummy|placeholder|sample|xxx+|\*\*\*|<.*>|\$\{|\{\{|todo|replace|insert|test|fake|redacted|none|null|default)')
MAX_DEPTH = 8
MAX_ANALYSES = 4000
MAX_TRACE = 14


def _line(node):
    return getattr(node, 'lineno', 1)


def _clip(name):
    from cyberscope.analysis.discovery import safe
    return safe(name)[:80]


class Scope:
    """Taint state for one analysis of one function under one set of tainted inputs."""

    def __init__(self, engine, ctx, fn, node, taint, route, depth, seen, is_flask_handler):
        self.engine, self.ctx, self.fn, self.node = engine, ctx, fn, node
        self.taint, self.route, self.depth, self.seen = dict(taint), route, depth, seen
        self.is_flask_handler = is_flask_handler
        args = node.args
        self.params = {a.arg for a in [*args.posonlyargs, *args.args, *args.kwonlyargs]}
        self.params.update(a.arg for a in (args.vararg, args.kwarg) if a)
        self.locals = set(self.params)
        for item in ast.walk(node):
            if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Store):
                self.locals.add(item.id)

    # Name resolution: locals shadow imports, unknown globals are treated as builtins.
    def qualify(self, func):
        sym = symbol(func)
        if not sym:
            return ''
        head = sym.split('.')[0]
        if head in self.locals:
            return '!local.' + sym
        if head in self.ctx.aliases:
            return self.ctx.resolve(func)
        if f'{self.ctx.module_name}.{head}' in self.engine.functions:
            return f'{self.ctx.module_name}.{sym}'
        return sym

    def step(self, node, kind, description, asset=None):
        return TraceStep(path=self.ctx.path, line=_line(node), kind=kind, description=description, asset=asset)

    def is_request(self, node):
        if not isinstance(node, ast.Name) or node.id not in REQUEST_NAMES:
            return False
        return node.id in self.params or self.ctx.aliases.get(node.id, '') in REQUEST_GLOBALS

    # Expression taint: returns the trace that made the value tainted, or None.
    def expr(self, e):
        if e is None:
            return None
        if isinstance(e, ast.Name):
            return self.taint.get(e.id)
        if isinstance(e, ast.Attribute):
            if self.is_request(e.value) and e.attr in REQUEST_ATTRS:
                return [self.step(e, 'source', f'User input read from `{e.value.id}.{e.attr}`', self.route)]
            return self.expr(e.value)
        if isinstance(e, ast.Subscript):
            return self.expr(e.value)
        if isinstance(e, ast.JoinedStr):
            return next((t for t in (self.expr(v) for v in e.values) if t), None)
        if isinstance(e, ast.FormattedValue):
            return self.expr(e.value)
        if isinstance(e, ast.BinOp):
            return self.expr(e.left) or self.expr(e.right)
        if isinstance(e, ast.BoolOp):
            return next((t for t in (self.expr(v) for v in e.values) if t), None)
        if isinstance(e, ast.IfExp):
            return self.expr(e.body) or self.expr(e.orelse)
        if isinstance(e, (ast.List, ast.Tuple, ast.Set)):
            return next((t for t in (self.expr(v) for v in e.elts) if t), None)
        if isinstance(e, ast.Dict):
            return next((t for t in (self.expr(v) for v in e.values) if t), None)
        if isinstance(e, (ast.Starred, ast.Await)):
            return self.expr(e.value)
        if isinstance(e, ast.NamedExpr):
            t = self.expr(e.value)
            if t:
                self.taint[e.target.id] = t
            return t
        if isinstance(e, ast.Call):
            name = self.qualify(e.func)
            if name in SANITIZERS or name.rsplit('.', 1)[-1] in {'secure_filename', 'escape', 'quote'}:
                return None
            receiver = self.expr(e.func) if isinstance(e.func, ast.Attribute) else None
            if receiver:
                return receiver
            values = [*e.args, *(k.value for k in e.keywords)]
            return next((t for t in (self.expr(v) for v in values) if t), None)
        return None

    def assign(self, targets, value, stmt, strong):
        t = self.expr(value) if value is not None else None
        for target in targets:
            names = []
            if isinstance(target, ast.Name):
                names = [target.id]
            elif isinstance(target, (ast.Tuple, ast.List)):
                names = [n.id for n in target.elts if isinstance(n, ast.Name)]
            elif isinstance(target, (ast.Attribute, ast.Subscript)):
                base = target
                while isinstance(base, (ast.Attribute, ast.Subscript)):
                    base = base.value
                if isinstance(base, ast.Name) and t:
                    self.taint[base.id] = [*t, self.step(stmt, 'propagation', f'Stored in `{_clip(base.id)}`')][-MAX_TRACE:]
                continue
            for name in names:
                if t:
                    self.taint[name] = [*t, self.step(stmt, 'propagation', f'Flows into `{_clip(name)}`')][-MAX_TRACE:]
                elif strong:
                    self.taint.pop(name, None)

    def block(self, statements, strong=True):
        for stmt in statements:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            for expression in self.headers(stmt):
                self.scan(expression)
            if isinstance(stmt, ast.Assign):
                self.assign(stmt.targets, stmt.value, stmt, strong)
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                self.assign([stmt.target], stmt.value, stmt, strong)
            elif isinstance(stmt, ast.AugAssign):
                self.assign([stmt.target], stmt.value, stmt, False)
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                self.assign([stmt.target], stmt.iter, stmt, False)
                for _ in range(2):  # Second pass lets loop-carried taint reach earlier statements.
                    self.block(stmt.body, False)
                self.block(stmt.orelse, False)
            elif isinstance(stmt, ast.While):
                for _ in range(2):
                    self.block(stmt.body, False)
                self.block(stmt.orelse, False)
            elif isinstance(stmt, ast.If):
                self.block(stmt.body, False)
                self.block(stmt.orelse, False)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    if item.optional_vars is not None:
                        self.assign([item.optional_vars], item.context_expr, stmt, False)
                self.block(stmt.body, strong)
            elif isinstance(stmt, (ast.Try, getattr(ast, 'TryStar', ast.Try))):
                self.block(stmt.body, False)
                for handler in stmt.handlers:
                    self.block(handler.body, False)
                self.block(stmt.orelse, False)
                self.block(stmt.finalbody, False)
            elif isinstance(stmt, ast.Match):
                for case in stmt.cases:
                    self.block(case.body, False)
            elif isinstance(stmt, ast.Return) and stmt.value is not None and self.is_flask_handler:
                self.flask_return(stmt)

    @staticmethod
    def headers(stmt):
        if isinstance(stmt, (ast.If, ast.While)):
            return [stmt.test]
        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            return [stmt.iter]
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            return [i.context_expr for i in stmt.items]
        if isinstance(stmt, ast.Match):
            return [stmt.subject]
        if isinstance(stmt, (ast.Try, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) or type(stmt).__name__ == 'TryStar':
            return []
        return [stmt]

    def scan(self, expression):
        stack = [expression]
        while stack:
            item = stack.pop()
            if isinstance(item, ast.Lambda):
                continue
            if isinstance(item, ast.Call):
                self.check_call(item)
            stack.extend(ast.iter_child_nodes(item))

    def argument(self, call, index, *names):
        if len(call.args) > index and not isinstance(call.args[index], ast.Starred):
            return call.args[index]
        return next((k.value for k in call.keywords if k.arg in names), None)

    def report(self, rule, call, sink_label, trace, confidence=None):
        steps = [*trace, self.step(call, 'sink', f'Reaches {sink_label}', self.fn)][-MAX_TRACE:]
        interprocedural = any(s.kind == 'call' for s in steps)
        self.engine.add(rule, self.ctx.path, _line(call), steps, self.route,
                        confidence or ('medium' if interprocedural else 'high'),
                        [self.route, *[s.asset for s in steps if s.asset]])

    def check_call(self, call):
        name = self.qualify(call.func)
        attr = call.func.attr if isinstance(call.func, ast.Attribute) else ''
        label = _clip(name.removeprefix('!local.') or attr)
        head = name.split('.')[0]

        if attr in SQL_METHODS or name in SQL_FUNCTIONS:
            query = self.argument(call, 0, 'sql', 'query', 'statement', 'raw_query')
            t = self.expr(query)
            if t and (not looks_dynamic(query) or looks_like_sql(query)):
                self.report('sql_injection', call, f'SQL execution `{label}()`', t)
        if name in SHELL_FUNCTIONS:
            t = self.expr(self.argument(call, 0, 'cmd', 'command'))
            if t:
                self.report('command_injection', call, f'shell command `{label}()`', t)
        elif name in SUBPROCESS_FUNCTIONS:
            command = self.argument(call, 0, 'args')
            shell = keyword(call, 'shell')
            shell_on = isinstance(shell, ast.Constant) and shell.value is True
            t = self.expr(command)
            program = command.elts[0] if isinstance(command, (ast.List, ast.Tuple)) and command.elts else None
            if t and (shell_on or not isinstance(command, (ast.List, ast.Tuple)) or self.expr(program)):
                self.report('command_injection', call, f'process execution `{label}()`' + (' with shell=True' if shell_on else ''), t)
            elif t:
                self.report('argument_injection', call, f'process arguments of `{label}()`', t)
        if name in CODE_FUNCTIONS:
            t = self.expr(self.argument(call, 0, 'source'))
            if t:
                self.report('code_injection', call, f'`{label}()`', t)
        if name in DESERIALIZERS or (name == 'yaml.load' and not safe_loader(call)):
            t = self.expr(self.argument(call, 0, 'data', 'stream', 'file'))
            if t:
                self.report('unsafe_deserialization', call, f'deserializer `{label}()`', t)
        if name in PATH_FUNCTIONS or name == 'flask.send_from_directory':
            t = self.expr(self.argument(call, 0, 'file', 'path', 'filename', 'path_or_file', 'directory'))
            if t:
                self.report('path_traversal', call, f'filesystem access `{label}()`', t)
        elif attr in PATH_METHODS and is_path_expression(self, call.func.value):
            t = self.expr(call.func.value)
            if t:
                self.report('path_traversal', call, f'filesystem access `.{attr}()`', t)
        elif attr == 'save' and self.expr(call.func.value):
            # Uploaded file objects (werkzeug FileStorage) saved to a user-chosen path.
            t = self.expr(self.argument(call, 0, 'dst', 'path'))
            if t:
                self.report('path_traversal', call, 'uploaded file saved with `.save()`', t)
        if head in HTTP_LIBS and attr in HTTP_VERBS or name == 'urllib.request.urlopen':
            index = 1 if attr == 'request' else 0
            url = self.argument(call, index, 'url')
            t = self.expr(url)
            if t and not fixed_host(url):
                self.report('ssrf', call, f'outbound HTTP request `{label}()`', t)
        if name in TEMPLATE_FUNCTIONS or attr == 'from_string':
            t = self.expr(self.argument(call, 0, 'source', 'template_string'))
            if t:
                self.report('ssti', call, f'template compilation `{label}()`', t)
        if name in HTML_FUNCTIONS:
            t = self.expr(self.argument(call, 0, 'content', 'body'))
            if t:
                self.report('xss', call, f'unescaped HTML `{label}()`', t)
        if name in REDIRECTS:
            t = self.expr(self.argument(call, 0, 'location', 'url', 'to', 'redirect_to'))
            if t:
                self.report('open_redirect', call, f'redirect `{label}()`', t)
        if name in self.engine.functions:
            self.follow(call, name)

    def flask_return(self, stmt):
        value = stmt.value
        if isinstance(value, (ast.JoinedStr, ast.BinOp)) or (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr == 'format'):
            t = self.expr(value)
            if t:
                self.report('xss', stmt, 'an HTML response built from a string (Flask defaults to text/html)', t, 'medium')

    def follow(self, call, name):
        ctx, fn, node = self.engine.functions[name]
        params = [a.arg for a in [*node.args.posonlyargs, *node.args.args]]
        mapped = {}
        for index, value in enumerate(call.args):
            if isinstance(value, ast.Starred) or index >= len(params):
                continue
            t = self.expr(value)
            if t:
                mapped[params[index]] = t
        for kw in call.keywords:
            t = self.expr(kw.value) if kw.arg else None
            if t:
                mapped[kw.arg] = t
        if not mapped:
            return
        taint = {param: [*t, self.step(call, 'call', f'Passed to `{_clip(node.name)}()` as `{_clip(param)}`', fn)][-MAX_TRACE:]
                 for param, t in mapped.items()}
        self.engine.analyze(ctx, fn, node, taint, self.route, self.depth + 1, self.seen, False)


def looks_dynamic(node):
    return isinstance(node, (ast.JoinedStr, ast.BinOp)) or (
        isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'format')


def constant_text(node):
    parts = []
    for item in ast.walk(node):
        if isinstance(item, ast.Constant) and isinstance(item.value, str):
            parts.append(item.value)
    return ' '.join(parts)


def looks_like_sql(node):
    return bool(SQL_WORDS.search(constant_text(node)))


def fixed_host(node):
    """True when a literal scheme and host prefix the URL, so input only affects path or query."""
    if isinstance(node, ast.JoinedStr) and node.values and isinstance(node.values[0], ast.Constant):
        return bool(FIXED_HOST.match(str(node.values[0].value)))
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = node
        while isinstance(left, ast.BinOp):
            left = left.left
        return isinstance(left, ast.Constant) and bool(FIXED_HOST.match(str(left.value)))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'format':
        return isinstance(node.func.value, ast.Constant) and bool(FIXED_HOST.match(str(node.func.value.value)))
    return False


def safe_loader(call):
    loader = keyword(call, 'Loader') or (call.args[1] if len(call.args) > 1 else None)
    return loader is not None and 'Safe' in symbol(loader)


def is_path_expression(scope, node):
    if isinstance(node, ast.Call):
        return scope.qualify(node.func) in PATH_CONSTRUCTORS
    return isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div)


class Engine:
    def __init__(self, b):
        self.b = b
        self.contexts = [c for c in b.intelligence if getattr(c, 'kind', '') == 'python']
        self.functions, self.by_asset = {}, {}
        for c in self.contexts:
            for name, (fn, node) in c.functions.items():
                self.functions[f'{c.module_name}.{name}'] = (c, fn, node)
                self.by_asset[fn] = (c, fn, node)
        self.findings = {}
        self.budget = MAX_ANALYSES
        self.truncated = False

    def add(self, rule, path, line, trace, route, confidence, assets):
        key = (rule, path, line)
        finding = self.findings.get(key)
        if finding is None:
            cwe, title, category, severity, description, remediation = RULES[rule]
            from cyberscope.analysis.discovery import ident
            finding = Finding(id=ident('finding', rule, path, line), rule=rule, cwe=cwe, title=title, category=category,
                              severity=severity, confidence=confidence, status='inferred' if route else 'discovered',
                              description=description, remediation=remediation,
                              location=Evidence(path=path, line_start=line, line_end=line, rule=f'security.{rule}',
                                                description=f'{title} ({cwe})'),
                              trace=trace)
            self.findings[key] = finding
        if route and route not in finding.entry_points:
            finding.entry_points.append(route)
        for asset in assets:
            if asset and asset not in finding.assets:
                finding.assets.append(asset)
        if confidence == 'high' and finding.confidence != 'high':
            finding.confidence, finding.trace = 'high', trace
        return finding

    def analyze(self, ctx, fn, node, taint, route, depth, seen, is_flask_handler):
        key = (fn, frozenset(taint))
        if key in seen or depth > MAX_DEPTH:
            return
        if self.budget <= 0:
            self.truncated = True
            return
        seen.add(key)
        self.budget -= 1
        try:
            Scope(self, ctx, fn, node, taint, route, depth, seen, is_flask_handler).block(node.body)
        except RecursionError:
            self.truncated = True

    def handler_sources(self, ctx, fn, node, route_asset):
        """Route-handler parameters that carry request data (dependencies and framework objects excluded)."""
        args = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
        defaults = [None] * (len(node.args.posonlyargs) + len(node.args.args) - len(node.args.defaults)) + list(node.args.defaults) + list(node.args.kw_defaults)
        taint = {}
        for index, (arg, default) in enumerate(zip(args, defaults)):
            if arg.arg in {'self', 'cls', *REQUEST_NAMES}:
                continue
            if route_asset.subtype == 'url_pattern' and index == 0:
                continue  # Django views receive the HttpRequest first.
            annotation = ast.unparse(arg.annotation) if arg.annotation is not None else ''
            if isinstance(arg.annotation, (ast.Name, ast.Attribute)) and ctx.resolve(arg.annotation) in self.b.annotated_aliases:
                continue  # Injected dependency (e.g. CurrentUser), not request data.
            if any(word in annotation for word in NON_INPUT_ANNOTATIONS) or 'Depends' in annotation or 'Security' in annotation:
                continue
            if isinstance(default, ast.Call) and (ctx.resolve(default.func) in DEPENDENCY_CALLS or symbol(default.func) in DEPENDENCY_CALLS):
                continue
            kind = next((i.split('(')[-1].rstrip(')') for i in route_asset.attributes.get('inputs', []) if i.split()[0] == arg.arg), 'parameter')
            taint[arg.arg] = [TraceStep(path=ctx.path, line=node.lineno, kind='source', asset=route_asset.id,
                                        description=f'User-controlled {kind} `{_clip(arg.arg)}` of route `{_clip(route_asset.name)}`')]
        return taint

    def run_taint(self):
        handlers = []
        for o in self.b.result.observations:
            if o.type == 'handled_by' and o.target in self.by_asset and o.source in self.b.assets:
                handlers.append((o.source, o.target))
        for route_id, fn_id in dict.fromkeys(handlers):
            ctx, fn, node = self.by_asset[fn_id]
            route = self.b.assets[route_id]
            is_flask = 'flask' in {v.split('.')[0] for v in ctx.aliases.values()}
            self.analyze(ctx, fn, node, self.handler_sources(ctx, fn, node, route), route_id, 0, set(), is_flask)
        # Hooks and error handlers are not routes but still read the global request object.
        handled = {fn for _, fn in handlers}
        for ctx, fn, node in self.by_asset.values():
            if fn in handled or not any(v in REQUEST_GLOBALS for v in ctx.aliases.values()):
                continue
            hooks = {'errorhandler', 'before_request', 'after_request', 'before_app_request', 'app_errorhandler', 'register_error_handler'}
            hooked = any((d.func.attr if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) else getattr(d, 'attr', '')) in hooks
                         for d in node.decorator_list)
            if hooked:
                self.analyze(ctx, fn, node, {}, None, 0, set(), True)

    def run_patterns(self):
        tainted_lines = {(f.location.path, f.location.line_start, f.cwe) for f in self.findings.values()}
        for ctx in self.contexts:
            is_test = bool(re.search(r'(^|/)(tests?|testing|fixtures?)(/|$)|(^|/)test_[^/]*$|_test\.py$|conftest\.py$', ctx.path))
            for node in ast.walk(ctx.tree):
                if isinstance(node, ast.Call):
                    self.pattern_call(ctx, node, tainted_lines)
                    if not is_test:
                        for kw in node.keywords:
                            if kw.arg:
                                self.secret(ctx, kw.arg, kw.value, node)
                elif isinstance(node, (ast.Assign, ast.AnnAssign)) and not is_test:
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    for target in targets:
                        self.secret(ctx, target_name(target), node.value, node)
                    if (isinstance(node.value, ast.Constant) and node.value.value is True
                            and any(target_name(t) == 'DEBUG' for t in targets)
                            and re.search(r'(^|/)settings[^/]*\.py$', ctx.path)):
                        self.add('debug_enabled', ctx.path, node.lineno, [], None, 'high', [ctx.module])
                elif isinstance(node, ast.Dict) and not is_test:
                    for key, value in zip(node.keys, node.values):
                        if string(key):
                            self.secret(ctx, string(key), value, node)

    def pattern_call(self, ctx, call, tainted_lines):
        name = ctx.resolve(call.func) if symbol(call.func).split('.')[0] in ctx.aliases else symbol(call.func)
        attr = call.func.attr if isinstance(call.func, ast.Attribute) else ''
        line, path = _line(call), ctx.path

        def flag(rule, confidence='high'):
            if (path, line, RULES[rule][0]) not in tainted_lines:
                self.add(rule, path, line, [], None, confidence, [ctx.module])

        debug = keyword(call, 'debug')
        if attr == 'run' and isinstance(debug, ast.Constant) and debug.value is True:
            flag('debug_enabled')
        verify = keyword(call, 'verify')
        if isinstance(verify, ast.Constant) and verify.value is False and (name.split('.')[0] in HTTP_LIBS or attr in HTTP_VERBS):
            flag('tls_verification_disabled')
        if name == 'ssl._create_unverified_context':
            flag('tls_verification_disabled')
        if name == 'yaml.load' and not safe_loader(call):
            flag('unsafe_yaml_load')
        if name in {'hashlib.md5', 'hashlib.sha1'} or (name == 'hashlib.new' and string(call.args[0] if call.args else None) in {'md5', 'sha1'}):
            security = keyword(call, 'usedforsecurity')
            if not (isinstance(security, ast.Constant) and security.value is False):
                flag('weak_hash', 'medium')
        if name == 'jwt.decode':
            options = keyword(call, 'options')
            verify_kw = keyword(call, 'verify')
            algorithms = keyword(call, 'algorithms')
            unverified = isinstance(verify_kw, ast.Constant) and verify_kw.value is False
            if isinstance(options, ast.Dict):
                unverified |= any(string(k) == 'verify_signature' and isinstance(v, ast.Constant) and v.value is False
                                  for k, v in zip(options.keys, options.values))
            if isinstance(algorithms, (ast.List, ast.Tuple)):
                unverified |= any((string(a) or '').lower() == 'none' for a in algorithms.elts)
            if unverified:
                flag('jwt_signature_unverified')
        if attr == 'add_middleware' and call.args and symbol(call.args[0]).endswith('CORSMiddleware'):
            origins = keyword(call, 'allow_origins')
            credentials = keyword(call, 'allow_credentials')
            if isinstance(origins, (ast.List, ast.Tuple)) and any(string(o) == '*' for o in origins.elts):
                flag('permissive_cors', 'high' if isinstance(credentials, ast.Constant) and credentials.value is True else 'medium')
        if name in {'flask_cors.CORS', 'flask_cors.cross_origin'}:
            origins = keyword(call, 'origins') or keyword(call, 'resources')
            if origins is None or string(origins) == '*':
                flag('permissive_cors', 'medium')
        if attr in SQL_METHODS and call.args and looks_dynamic(call.args[0]) and looks_like_sql(call.args[0]):
            flag('dynamic_sql', 'medium')
        if name in SUBPROCESS_FUNCTIONS and call.args:
            shell = keyword(call, 'shell')
            if isinstance(shell, ast.Constant) and shell.value is True and not isinstance(call.args[0], ast.Constant):
                flag('shell_enabled', 'medium')

    def secret(self, ctx, name, value, node):
        if not name or not SECRET_NAME.search(name) or SECRET_NAME_EXEMPT.search(name):
            return
        text = value.value if isinstance(value, ast.Constant) and isinstance(value.value, str) else None
        if text is None or len(text) < 8 or PLACEHOLDER.search(text) or len(set(text)) < 4 or ' ' in text.strip():
            return
        finding = self.add('hardcoded_secret', ctx.path, _line(node), [], None, 'medium', [ctx.module])
        finding.location.description = f'Credential-like name `{_clip(name)}` assigned a string literal (value not stored)'


def target_name(target):
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    if isinstance(target, ast.Subscript):
        return string(target.slice) or ''
    return ''


def scan_security(b):
    engine = Engine(b)
    engine.run_taint()
    engine.run_patterns()
    b.cover('asset_type', 'Security analysis', True,
            'Python taint from route inputs to SQL, shell, code, deserialization, filesystem, HTTP, template, HTML and redirect sinks; configuration and secret patterns',
            'Class methods, return values of helpers, dynamic dispatch and JavaScript/TypeScript sinks are not traced; findings are static and unverified')
    if engine.truncated:
        b.cover('asset_type', 'Bounded taint analysis', False, f'At most {MAX_DEPTH} call levels and {MAX_ANALYSES} function analyses',
                'Taint analysis hit its limits; some flows may be unreported')
    return list(engine.findings.values())
