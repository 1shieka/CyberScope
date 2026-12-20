"""Rank static security findings by graph reachability and add access-control findings.

A taint finding starts at a route handler, so its exposure is that route's declared authentication:
input that reaches a sink from a public route keeps its base severity, one behind a recognized
authentication guard drops a level. Findings are static and do not prove exploitability.
"""
import re

from cyberscope.analysis.discovery import ident
from cyberscope.analysis.security import RULES
from cyberscope.models import Evidence, Finding, TraceStep

LEVELS = ['low', 'medium', 'high', 'critical']
WRITE_METHODS = {'POST', 'PUT', 'PATCH', 'DELETE'}
INTENTIONALLY_PUBLIC = re.compile(r'(?i)(log-?in|sign-?in|sign-?up|register|token|oauth|auth|callback|webhook|health|ready|live|forgot|reset|verify|confirm|password)')


def _downgrade(severity):
    return LEVELS[max(0, LEVELS.index(severity) - 1)]


def detect(findings, assets, relationships, surface):
    assets_by_id = {a.id: a for a in assets}
    callers = {}
    for r in relationships:
        if r.type == 'calls_api' and r.source in assets_by_id:
            source = assets_by_id[r.source]
            location = f'{source.evidence[0].path}:{source.evidence[0].line_start}'
            callers.setdefault(r.target, []).append(location)

    results = []
    for finding in findings:
        finding = finding.model_copy(deep=True)
        routes = [assets_by_id[r] for r in finding.entry_points if r in assets_by_id]
        if routes:
            public = any(r.attributes.get('auth_status') == 'public_unauthenticated' for r in routes)
            finding.exposure = 'public' if public else 'authenticated'
            if not public:
                finding.severity = _downgrade(finding.severity)
            finding.callers = sorted({c for r in routes for c in callers.get(r.id, [])})[:10]
        results.append(finding)

    has_auth = bool(surface.get('auth_boundaries'))
    for profile in surface.get('entry_points', []):
        if profile.get('subtype') not in {'api_route', 'url_pattern'} or profile.get('auth_status') != 'public_unauthenticated':
            continue
        asset = assets_by_id.get(profile['id'])
        if asset is None:
            continue
        paths = profile.get('effective_paths') or [profile.get('name', '')]
        label = f"{'/'.join(profile.get('methods', []))} {paths[0]}"
        sinks = [s for s in profile.get('connected_sinks', []) if s['type'] in {'database', 'sensitive_operation'}]
        rule = None
        if profile.get('privileged'):
            rule = 'missing_auth_privileged'
        elif (profile.get('subtype') == 'api_route' and WRITE_METHODS & set(profile.get('methods', []))
              and sinks and not INTENTIONALLY_PUBLIC.search(' '.join(paths))):
            rule = 'missing_auth_state_change'
        if rule is None:
            continue
        cwe, title, category, severity, description, remediation = RULES[rule]
        ev = asset.evidence[0]
        detail = f' It reaches: {", ".join(s["name"] for s in sinks[:4])}.' if sinks else ''
        caveat = '' if has_auth else ' No recognized authentication mechanism exists anywhere in this repository, so it may use a custom scheme CyberScope does not detect.'
        results.append(Finding(
            id=ident('finding', rule, asset.id), rule=rule, cwe=cwe, title=title, category=category, severity=severity,
            confidence='medium' if has_auth else 'low', status='inferred', description=description + detail + caveat,
            remediation=remediation,
            location=Evidence(path=ev.path, line_start=ev.line_start, line_end=ev.line_end, rule=f'security.{rule}', description=f'{title} ({cwe})'),
            trace=[TraceStep(path=ev.path, line=ev.line_start, kind='source', asset=asset.id,
                             description=f'Route `{label}` has no recognized authentication guard')],
            entry_points=[asset.id], assets=[asset.id], exposure='public', callers=sorted(callers.get(asset.id, []))[:10]))

    order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
    exposure_order = {'public': 0, 'authenticated': 1, 'not_traced': 2}
    results.sort(key=lambda f: (order[f.severity], exposure_order[f.exposure], f.location.path, f.location.line_start))
    summary = {level: sum(f.severity == level for f in results) for level in ('critical', 'high', 'medium', 'low')}
    summary['total'] = len(results)
    summary['publicly_reachable'] = sum(f.exposure == 'public' for f in results)
    summary['by_category'] = {}
    for f in results:
        summary['by_category'][f.category] = summary['by_category'].get(f.category, 0) + 1
    return {
        'status': 'completed',
        'version': '1.0',
        'scope': 'Static Python taint analysis from route inputs to dangerous sinks, configuration/secret patterns and declared-authentication gaps',
        'summary': summary,
        'findings': [f.model_dump(mode='json') for f in results],
        'disclaimer': 'Findings are static and unverified: they show code paths that look exploitable, not confirmed vulnerabilities. Custom sanitizers, validation and authentication may not be recognized.',
    }
