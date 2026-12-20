"""Deterministic static attack surface mapping and execution path tracing. No AI/LLMs."""
import hashlib
from collections import deque
from typing import Any


def _id(x: Any) -> str:
    return x.id if hasattr(x, 'id') else x.get('id', '')


def _name(x: Any) -> str:
    return x.name if hasattr(x, 'name') else x.get('name', '')


def _category(x: Any) -> str:
    return x.category if hasattr(x, 'category') else x.get('category', '')


def _subtype(x: Any) -> str:
    return x.subtype if hasattr(x, 'subtype') else x.get('subtype', '')


def _attrs(x: Any) -> dict:
    return x.attributes if hasattr(x, 'attributes') else x.get('attributes', {})


def _evidence(x: Any) -> list:
    return x.evidence if hasattr(x, 'evidence') else x.get('evidence', [])


def _ev_dict(ev: Any) -> dict:
    if hasattr(ev, 'model_dump'):
        return ev.model_dump()
    if isinstance(ev, dict):
        return ev
    return {
        'path': getattr(ev, 'path', ''),
        'line_start': getattr(ev, 'line_start', 1),
        'line_end': getattr(ev, 'line_end', 1),
        'rule': getattr(ev, 'rule', ''),
        'description': getattr(ev, 'description', '')
    }


def _profile(asset: Any) -> dict:
    attrs = _attrs(asset)
    evs = [_ev_dict(e) for e in _evidence(asset)]
    primary_ev = evs[0] if evs else {'path': '', 'line_start': 1, 'rule': '', 'description': ''}
    return {
        'id': _id(asset),
        'name': _name(asset),
        'category': _category(asset),
        'subtype': _subtype(asset),
        'role': attrs.get('attack_surface_role', _subtype(asset)),
        'is_security_asset': attrs.get('is_security_asset', False),
        'is_entry_point': attrs.get('is_entry_point', False),
        'is_sensitive': attrs.get('is_sensitive', False),
        'auth_status': attrs.get('auth_status', 'unverified'),
        'attributes': attrs,
        'evidence': evs,
        'primary_location': f"{primary_ev.get('path', '')}:{primary_ev.get('line_start', 1)}"
    }


def analyze(assets, relationships):
    asset_map = {_id(a): a for a in assets}

    # Classify assets
    entry_points = []
    auth_boundaries = []
    data_stores = []
    external_services = []
    sensitive_operations = []
    infrastructure = []

    for a in assets:
        attrs = _attrs(a)
        role = attrs.get('attack_surface_role', '')
        subtype = _subtype(a)
        cat = _category(a)

        if attrs.get('is_entry_point') or subtype in {'api_route', 'url_pattern', 'configured_published_port'} or role in {'entry_point', 'frontend_entry_point'}:
            entry_points.append(a)
        elif cat == 'identity' or subtype in {'authentication_guard', 'authentication_scheme', 'authentication_middleware'} or role == 'auth_boundary':
            auth_boundaries.append(a)
        elif subtype == 'database' or role == 'data_store':
            data_stores.append(a)
        elif subtype == 'external_service' or role == 'external_service':
            external_services.append(a)
        elif subtype == 'sensitive_operation' or role == 'sensitive_sink':
            sensitive_operations.append(a)
        elif cat == 'infrastructure' or subtype in {'container_service', 'declared_port'}:
            infrastructure.append(a)

    sensitive_sinks = data_stores + external_services + sensitive_operations
    sensitive_sink_ids = {_id(s) for s in sensitive_sinks}

    # Build directed graph edges
    forward = {}
    backward = {}
    for r in relationships:
        src = r.source if hasattr(r, 'source') else r['source']
        tgt = r.target if hasattr(r, 'target') else r['target']
        kind = r.type if hasattr(r, 'type') else r['type']
        forward.setdefault(src, []).append((tgt, kind, r))
        backward.setdefault(tgt, []).append((src, kind, r))

    # Allowed edge types for tracing execution paths from entry points to sinks
    TRAVERSAL_EDGES = {
        'handled_by', 'calls', 'depends_on', 'uses_database',
        'connects_to_database', 'calls_external_service', 'executes_command',
        'handles_file_upload', 'serves_file', 'makes_request', 'calls_api'
    }
    SHORTCUT_EDGES = {'connects_to_database', 'executes_command', 'handles_file_upload', 'serves_file'}

    attack_paths = []
    seen_path_hashes = set()

    for ep in entry_points:
        ep_id = _id(ep)
        ep_attrs = _attrs(ep)
        ep_auth = ep_attrs.get('auth_status', 'authenticated' if ep_attrs.get('authentication') == 'required_by_declaration' else 'public_unauthenticated')

        # If frontend caller, check if target API route is authenticated
        if _subtype(ep) == 'http_request' or ep_attrs.get('attack_surface_role') == 'frontend_entry_point':
            for tgt_id, kind, _ in forward.get(ep_id, []):
                if kind == 'calls_api' and tgt_id in asset_map:
                    target_route = asset_map[tgt_id]
                    if _attrs(target_route).get('auth_status') == 'authenticated':
                        ep_auth = 'authenticated'
                        break

        # Breadth-first search with a visited set: every reachable sink is found once, via its
        # shortest evidence chain, in O(V + E) per entry point. Enumerating every simple path
        # instead grows exponentially with shared helpers and silently dropped sinks at a cap.
        parents = {ep_id: None}
        queue = deque([ep_id])
        reached = []
        while queue:
            curr_id = queue.popleft()
            if curr_id in sensitive_sink_ids and curr_id != ep_id:
                reached.append(curr_id)
            curr_edges = forward.get(curr_id, [])
            # For routes with a handler, trace through the handler rather than the shortcut edges.
            has_handler = any(k == 'handled_by' for _, k, _ in curr_edges)
            for next_id, edge_kind, edge_obj in curr_edges:
                if has_handler and edge_kind in SHORTCUT_EDGES:
                    continue
                if edge_kind in TRAVERSAL_EDGES and next_id not in parents and next_id in asset_map:
                    parents[next_id] = (curr_id, edge_kind, edge_obj)
                    queue.append(next_id)

        for curr_id in reached:
            path_nodes, edge_types, edge_recs = [curr_id], [], []
            while parents[path_nodes[-1]] is not None:
                prev_id, edge_kind, edge_obj = parents[path_nodes[-1]]
                path_nodes.append(prev_id)
                edge_types.append(edge_kind)
                edge_recs.append(edge_obj)
            path_nodes.reverse(); edge_types.reverse(); edge_recs.reverse()
            path_hash = hashlib.sha256('->'.join(path_nodes).encode()).hexdigest()[:16]
            if path_hash not in seen_path_hashes:
                seen_path_hashes.add(path_hash)
                sink_asset = asset_map[curr_id]
                sink_role = _attrs(sink_asset).get('attack_surface_role', _subtype(sink_asset))
                is_unprotected = (ep_auth == 'public_unauthenticated')

                # Build hop list
                hops = []
                for idx, node_id in enumerate(path_nodes):
                    node_asset = asset_map.get(node_id)
                    if not node_asset:
                        continue
                    node_attrs = _attrs(node_asset)
                    evs = _evidence(node_asset)
                    first_ev = _ev_dict(evs[0]) if evs else {'path': '', 'line_start': 1}
                    next_edge = edge_types[idx] if idx < len(edge_types) else None
                    hops.append({
                        'id': node_id,
                        'name': _name(node_asset),
                        'category': _category(node_asset),
                        'subtype': _subtype(node_asset),
                        'role': node_attrs.get('attack_surface_role', _subtype(node_asset)),
                        'file': first_ev.get('path', ''),
                        'line': first_ev.get('line_start', 1),
                        'edge_to_next': next_edge
                    })

                # Path summary
                hop_labels = []
                for h in hops:
                    role_tag = f" [{h['role']}]" if h['role'] in {'data_store', 'sensitive_sink', 'external_service'} else ""
                    hop_labels.append(f"{h['name']}{role_tag}")
                summary_str = " → ".join(hop_labels)

                # Deduplicate evidence along path
                path_evs = []
                for edge in edge_recs:
                    evs = _evidence(edge)
                    for ev in evs:
                        ed = _ev_dict(ev)
                        if ed not in path_evs:
                            path_evs.append(ed)

                attack_paths.append({
                    'id': path_hash,
                    'entry_point_id': ep_id,
                    'entry_point_name': _name(ep),
                    'entry_point_path': ep_attrs.get('declared_path', ep_attrs.get('path', _name(ep))),
                    'methods': ep_attrs.get('methods', []),
                    'auth_status': ep_auth,
                    'is_unprotected_sensitive': is_unprotected,
                    'sink_id': curr_id,
                    'sink_name': _name(sink_asset),
                    'sink_type': _subtype(sink_asset),
                    'sink_role': sink_role,
                    'hops': hops,
                    'summary': summary_str,
                    'evidence': path_evs
                })

    # Compile entry point profiles with connection summaries
    paths_by_entry = {}
    for p in attack_paths:
        paths_by_entry.setdefault(p['entry_point_id'], []).append(p)
    entry_point_profiles = []
    for ep in entry_points:
        ep_id = _id(ep)
        ep_attrs = _attrs(ep)
        ep_auth = ep_attrs.get('auth_status', 'authenticated' if ep_attrs.get('authentication') == 'required_by_declaration' else 'public_unauthenticated')

        if _subtype(ep) == 'http_request' or ep_attrs.get('attack_surface_role') == 'frontend_entry_point':
            for tgt_id, kind, _ in forward.get(ep_id, []):
                if kind == 'calls_api' and tgt_id in asset_map:
                    target_route = asset_map[tgt_id]
                    if _attrs(target_route).get('auth_status') == 'authenticated':
                        ep_auth = 'authenticated'
                        break

        prof = _profile(ep)

        # Incoming callers (frontend or clients)
        callers = []
        for src_id, kind, _ in backward.get(ep_id, []):
            if kind == 'calls_api' and src_id in asset_map:
                callers.append(_profile(asset_map[src_id]))

        # Connected auth guards
        guards = []
        for tgt_id, kind, _ in forward.get(ep_id, []):
            if kind in {'requires_authentication', 'uses_optional_authentication'} and tgt_id in asset_map:
                guards.append(_profile(asset_map[tgt_id]))

        # Connected sinks for this entry point
        paths_for_ep = paths_by_entry.get(ep_id, [])
        sinks_reached = list({p['sink_name']: p['sink_type'] for p in paths_for_ep}.items())

        prof.update({
            'auth_status': ep_auth,
            'incoming_callers': callers,
            'auth_guards': guards,
            'connected_sinks': [{'name': name, 'type': stype} for name, stype in sinks_reached],
            'inputs': ep_attrs.get('inputs', []),
            'has_user_input': ep_attrs.get('has_user_input', False),
            'privileged': ep_attrs.get('privileged', False),
            'effective_paths': ep_attrs.get('effective_paths', [ep_attrs.get('path', _name(ep))]),
            'methods': ep_attrs.get('methods', []),
            'attack_path_count': len(paths_for_ep),
            'has_unprotected_path': any(p['is_unprotected_sensitive'] for p in paths_for_ep)
        })
        entry_point_profiles.append(prof)

    unprotected_paths = [p for p in attack_paths if p['is_unprotected_sensitive']]

    summary = {
        'total_entry_points': len(entry_points),
        'public_entry_points': len([e for e in entry_points if _attrs(e).get('auth_status') == 'public_unauthenticated']),
        'authenticated_entry_points': len([e for e in entry_points if _attrs(e).get('auth_status') == 'authenticated']),
        'data_stores': len(data_stores),
        'external_services': len(external_services),
        'sensitive_operations': len(sensitive_operations),
        'attack_paths': len(attack_paths),
        'unprotected_sensitive_paths': len(unprotected_paths),
    }

    return {
        'status': 'completed',
        'version': '1.0',
        'scope': 'Deterministic static attack surface mapping and execution path tracing',
        'summary': summary,
        'entry_points': entry_point_profiles,
        'attack_paths': attack_paths,
        'unprotected_sensitive_paths': unprotected_paths,
        'sensitive_sinks': [_profile(s) for s in sensitive_sinks],
        'auth_boundaries': [_profile(a) for a in auth_boundaries],
        'infrastructure': [_profile(i) for i in infrastructure],
        'disclaimer': 'Static code declarations and AST traversal only. Does not assert runtime reachability or exploitable vulnerabilities.'
    }
