"""JavaScript/TypeScript syntax-tree extraction; no regex matching of source code."""
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from tree_sitter import Language, Parser
import tree_sitter_javascript
import tree_sitter_typescript

from cyberscope.analysis.intelligence import HTTP_METHODS, Request


@dataclass
class FrontendIntelligence:
    kind: str = 'frontend'
    path: str = ''
    module: str = ''
    clients: dict = field(default_factory=dict)
    imports: dict = field(default_factory=dict)
    exports: dict = field(default_factory=dict)
    pending: list = field(default_factory=list)
    requests: list = field(default_factory=list)


def walk(node):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.named_children))


def text(node):
    return node.text.decode('utf-8') if node is not None else ''


def literal(node):
    if node is None or node.type not in {'string', 'template_string'}:
        return None
    raw = text(node)
    # Escaped and interpolated strings are deliberately unresolved.
    if '\\' in raw or any(c.type == 'template_substitution' for c in node.named_children):
        return None
    return raw[1:-1]


def property_value(node, key):
    if node is None or node.type != 'object':
        return None, False
    if any(c.type != 'pair' for c in node.named_children if c.type != 'comment'):
        return None, False
    values = [c.child_by_field_name('value') for c in node.named_children
              if c.type == 'pair' and (text(c.child_by_field_name('key')) == key or literal(c.child_by_field_name('key')) == key)]
    return (values[-1] if values else None), True


FUNCTIONS = {'function_declaration', 'function_expression', 'arrow_function', 'method_definition', 'generator_function_declaration'}


def top_level(node):
    parent = node.parent
    while parent is not None:
        if parent.type in FUNCTIONS or parent.type in {'statement_block', 'class_body'}:
            return False
        parent = parent.parent
    return True


def shadowed(name, node):
    parent = node.parent
    while parent is not None:
        if parent.type in FUNCTIONS:
            params = parent.child_by_field_name('parameters') or parent.child_by_field_name('parameter')
            if params and any(n.type == 'identifier' and text(n) == name for n in walk(params)):
                return True
        if parent.type in FUNCTIONS or parent.type == 'statement_block':
            stack = list(parent.named_children)
            while stack:
                child = stack.pop()
                if child.type in FUNCTIONS:
                    if text(child.child_by_field_name('name')) == name:
                        return True
                    continue
                if child.type == 'variable_declarator' and text(child.child_by_field_name('name')) == name:
                    return True
                stack.extend(child.named_children)
        parent = parent.parent
    return False


def parse_frontend(b, path, source):
    suffix = PurePosixPath(path).suffix
    capsule = tree_sitter_typescript.language_tsx() if suffix == '.tsx' else tree_sitter_typescript.language_typescript() if suffix == '.ts' else tree_sitter_javascript.language()
    root = Parser(Language(capsule)).parse(source.encode('utf-8')).root_node
    if root.has_error:
        raise ValueError('Malformed JavaScript/TypeScript')
    ev = b.evidence(path, 'frontend.module', description='JavaScript/TypeScript source module')
    module = b.asset('frontend:' + path, path, 'application', 'frontend_module', ev,
                     ['TypeScript' if suffix in {'.ts', '.tsx'} else 'JavaScript'])
    context = FrontendIntelligence(path=path, module=module)
    nodes = list(walk(root))
    axios_names, constants = set(), {}
    mutated = set()
    for node in nodes:
        if node.type in {'assignment_expression', 'augmented_assignment_expression', 'update_expression'}:
            left = node.child_by_field_name('left') or node.child_by_field_name('argument')
            # Mutating a member also invalidates that client's static configuration.
            while left is not None and left.type == 'member_expression':
                left = left.child_by_field_name('object')
            mutated.add(text(left))
    for node in root.named_children:
        if node.type == 'import_statement':
            origin = literal(node.child_by_field_name('source'))
            clause = next((c for c in node.named_children if c.type == 'import_clause'), None)
            if not clause or not origin:
                continue
            ie = b.evidence(path, 'frontend.import', node.start_point.row + 1, 'Explicit frontend import binding')
            for child in clause.named_children:
                if child.type == 'identifier':
                    name = text(child)
                    if origin == 'axios':
                        axios_names.add(name)
                        context.clients[name] = ('', [ie])
                    elif origin.startswith('.'):
                        context.imports[name] = (origin, 'default', ie)
                elif child.type == 'named_imports' and origin.startswith('.'):
                    for spec in child.named_children:
                        if spec.type == 'import_specifier':
                            original = text(spec.child_by_field_name('name'))
                            local = text(spec.child_by_field_name('alias')) or original
                            context.imports[local] = (origin, original, ie)
    for node in nodes:
        if node.type == 'variable_declarator' and top_level(node):
            name = text(node.child_by_field_name('name'))
            declaration = node.parent
            if text(declaration).lstrip().startswith('const ') and name not in mutated:
                value = literal(node.child_by_field_name('value'))
                if value is not None:
                    constants[name] = value

    def value(node):
        return constants.get(text(node)) if node is not None and node.type == 'identifier' else literal(node)

    def make_client(call):
        fn = call.child_by_field_name('function')
        if fn is None or fn.type != 'member_expression' or text(fn.child_by_field_name('property')) != 'create':
            return None
        owner = text(fn.child_by_field_name('object'))
        if owner not in axios_names:
            return None
        args = call.child_by_field_name('arguments').named_children
        prop, valid = property_value(args[0], 'baseURL') if args else (None, True)
        base = value(prop) if prop is not None else ''
        ce = b.evidence(path, 'frontend.axios_client', call.start_point.row + 1, 'Imported Axios client with a literal base URL')
        return (base if valid else None, [*context.clients[owner][1], ce])

    for node in nodes:
        if node.type == 'variable_declarator' and top_level(node):
            name, val = text(node.child_by_field_name('name')), node.child_by_field_name('value')
            if val is not None and val.type == 'call_expression' and name not in mutated:
                client = make_client(val)
                if client is not None:
                    context.clients[name] = client
            parent = node.parent.parent
            if parent is not None and parent.type == 'export_statement':
                context.exports[name] = name
        if node.type == 'export_statement':
            val = node.child_by_field_name('value')
            if val is not None and text(node).lstrip().startswith('export default'):
                if val.type == 'identifier':
                    context.exports['default'] = text(val)
                elif val.type == 'call_expression':
                    client = make_client(val)
                    if client is not None:
                        context.clients['@default'] = client
                        context.exports['default'] = '@default'
    for node in nodes:
        if node.type != 'call_expression':
            continue
        fn, arg_node = node.child_by_field_name('function'), node.child_by_field_name('arguments')
        if fn is None or arg_node is None:
            continue
        args = [n for n in arg_node.named_children if n.type != 'comment']
        if not args:
            continue
        client, method, base, support = None, None, '', []
        if fn.type == 'identifier' and text(fn) == 'fetch' and 'fetch' not in mutated and not shadowed('fetch', node):
            # A module-level declaration/import named fetch replaces the browser API.
            if any(n.type == 'variable_declarator' and text(n.child_by_field_name('name')) == 'fetch' and top_level(n) for n in nodes):
                continue
            if any(n.type in FUNCTIONS and text(n.child_by_field_name('name')) == 'fetch' and top_level(n) for n in nodes):
                continue
            if any(n.type == 'import_statement' and any(text(c) == 'fetch' for c in walk(n)) for n in root.named_children):
                continue
            prop, valid = property_value(args[1], 'method') if len(args) > 1 else (None, True)
            method = (value(prop) if prop is not None else 'GET') if valid else None
        elif fn.type == 'member_expression':
            client = text(fn.child_by_field_name('object'))
            method = text(fn.child_by_field_name('property')).upper()
            if method not in HTTP_METHODS or client not in {*context.clients, *context.imports} or client in mutated or shadowed(client, node):
                continue
            config_index = 2 if method in {'POST', 'PUT', 'PATCH'} else 1
            override, valid = property_value(args[config_index], 'baseURL') if len(args) > config_index else (None, True)
            if not valid:
                method = None
            if override is not None:
                base = value(override)
            elif client in context.clients:
                base, support = context.clients[client]
            else:
                base = None  # Resolved after all frontend files are parsed.
        else:
            continue
        url = value(args[0])
        if not method or method.upper() not in HTTP_METHODS or url is None:
            b.cover('asset_type', 'Unresolved frontend HTTP calls', False, 'Literal request URLs and methods', 'Dynamic request arguments could not be resolved')
            continue
        method = method.upper()
        ev = b.evidence(path, 'frontend.http_request', node.start_point.row + 1, 'Syntax-tree HTTP call; URL and method are literal or immutable local constants')
        asset = b.asset(f'frontend_request:{path}:{node.start_byte}', f'{method} HTTP request', 'network', 'http_request', ev, method=method, resolution='unresolved', is_security_asset=True, is_entry_point=True, attack_surface_role='frontend_entry_point')
        b.link(module, asset, 'makes_request', ev.rule, ev)
        req = Request(asset, url, method, ev, support, base)
        if client in context.imports and base is None:
            context.pending.append((req, client))
        else:
            if base is None:
                b.cover('asset_type', 'Unresolved frontend HTTP calls', False, 'Literal client base URLs', 'Client configuration is dynamic')
            else:
                context.requests.append(req)
    b.intelligence.append(context)


def resolve_frontend(b):
    contexts = {c.path: c for c in b.intelligence if getattr(c, 'kind', '') == 'frontend'}
    for context in contexts.values():
        for req, client in context.pending:
            spec, export, ev = context.imports[client]
            raw = PurePosixPath(context.path).parent / spec
            parts = []
            for part in raw.parts:
                if part == '..':
                    if parts:
                        parts.pop()
                elif part != '.':
                    parts.append(part)
            stem = '/'.join(parts)
            candidates = [stem] if stem in contexts else [stem + ext for ext in ('.js', '.jsx', '.ts', '.tsx')] + [stem + '/index' + ext for ext in ('.js', '.jsx', '.ts', '.tsx')]
            candidates = [contexts[p] for p in candidates if p in contexts]
            if len(candidates) == 1:
                other = candidates[0]
                name = other.exports.get(export)
                if name in other.clients and other.clients[name][0] is not None:
                    req.base, support = other.clients[name]
                    req.supporting.extend([ev, *support])
                    context.requests.append(req)
                    b.link(context.module, other.module, 'imports', 'frontend.local_import', ev)
                    continue
            b.cover('asset_type', 'Unresolved frontend client imports', False, 'Explicit relative imports of exported Axios clients', 'An imported client could not be uniquely resolved')
