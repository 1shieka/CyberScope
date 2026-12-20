'use strict';
const $ = id => document.getElementById(id);
let current = null, cy = null, polling = null, generation = 0, securityOnly = true;

const CATEGORIES = ['application', 'infrastructure', 'dependency', 'network', 'data', 'identity', 'sensitive'];
const css = name => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
const colors = {};
function readTokens() {
  for (const c of CATEGORIES) colors[c] = css(`--${c}`);
  for (const t of ['bg', 'panel', 'line', 'line-strong', 'text', 'muted', 'faint', 'accent', 'warn', 'danger']) colors[t] = css(`--${t}`);
}
const human = value => String(value ?? '').replaceAll('_', ' ');

const shapes = {
  application: 'round-rectangle',
  infrastructure: 'hexagon',
  dependency: 'ellipse',
  network: 'round-rectangle',
  data: 'barrel',
  identity: 'pentagon',
  sensitive: 'diamond'
};

function node(tag, text, className) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (className) e.className = className;
  return e;
}

function message(text = '') {
  $('message').textContent = text;
  $('message').hidden = !text;
}

// Demo mode: a static build (scripts/build_demo.py) serves precomputed scans as JSON, with no backend.
const DEMO = document.documentElement.dataset.mode === 'demo';
const REPO_URL = 'https://github.com/1shieka/CyberScope';

async function api(path, options) {
  if (DEMO) {
    if (options?.method && options.method !== 'GET') throw new Error('This is a read-only demo. Run CyberScope locally to scan your own code.');
    path = path === '/api/scans' ? '/demo/scans.json' : path.replace(/^\/api\/scans\/([\w-]+)$/, '/demo/scans/$1.json');
  }
  const response = await fetch(path, options);
  const data = await response.json();
  if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : 'Request could not be completed');
  return data;
}

function busy(value) {
  document.querySelectorAll('.submission button,.submission input').forEach(el => el.disabled = value || DEMO);
}

function evidence(parent, item) {
  for (const ev of item.evidence) {
    const block = node('div', undefined, 'evidence');
    block.append(
      node('strong', `${ev.path}:${ev.line_start}${ev.line_end !== ev.line_start ? `–${ev.line_end}` : ''}`),
      node('code', ev.rule),
      node('p', ev.description)
    );
    parent.append(block);
  }
}

function authTag(status, long = false) {
  if (status === 'authenticated') return node('span', long ? 'auth declared' : 'auth', 'tag badge-auth');
  if (status === 'public_unauthenticated') return node('span', long ? 'public / no auth' : 'public', 'tag badge-public');
  return null;
}

function categoryTag(category) {
  const tag = node('span', category, 'tag');
  tag.dataset.category = category;
  return tag;
}

function section(parent, title) {
  parent.append(node('h4', title, 'section-title'));
}

function isSecurityAsset(asset) {
  if (asset.attributes?.is_security_asset !== undefined) {
    return asset.attributes.is_security_asset;
  }
  const role = asset.attributes?.attack_surface_role;
  if (role && role !== 'internal_component') return true;
  if (['api_route', 'url_pattern', 'database', 'external_service', 'sensitive_operation', 'authentication_guard', 'authentication_scheme', 'authentication_middleware', 'configured_published_port'].includes(asset.subtype)) return true;
  if (asset.category === 'identity' || asset.category === 'data') return true;
  return false;
}

function assetLabel(asset) {
  if (asset.attributes?.effective_paths?.length) {
    const methods = asset.attributes.methods?.join('/') || 'API';
    return `${methods} ${asset.attributes.effective_paths[0]}`;
  }
  return asset.name;
}

function filteredAssets() {
  if (!current?.result) return [];
  const query = $('search').value.toLowerCase();
  const category = $('category').value;
  return current.result.assets.filter(a => {
    if (securityOnly && !isSecurityAsset(a)) return false;
    if (category && a.category !== category) return false;
    if (query) {
      const matchText = `${a.name} ${a.subtype} ${a.technologies.join(' ')} ${JSON.stringify(a.attributes)}`.toLowerCase();
      if (!matchText.includes(query)) return false;
    }
    return true;
  });
}

function filteredEdges(assets) {
  const ids = new Set(assets.map(a => a.id));
  const type = $('relationship-type').value;
  return current.result.relationships.filter(e => ids.has(e.source) && ids.has(e.target) && (!type || e.type === type));
}

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low'];

function vulnerabilities() {
  return current?.result?.modules?.vulnerabilities?.findings || [];
}

function findingsFor(assetId) {
  return vulnerabilities().filter(f => f.assets?.includes(assetId));
}

function worstSeverity(findings) {
  return SEVERITY_ORDER.find(level => findings.some(f => f.severity === level));
}

function severityTag(severity) {
  return node('span', severity, `tag severity severity-${severity}`);
}

function exposureTag(exposure) {
  if (exposure === 'public') return node('span', 'publicly reachable', 'tag badge-public');
  if (exposure === 'authenticated') return node('span', 'behind auth', 'tag badge-auth');
  return node('span', 'not route-traced', 'tag');
}

function highlightFinding(finding) {
  switchTab('graph');
  inspectFinding(finding);
  if (!cy) return;
  const nodes = cy.collection();
  for (const id of finding.assets || []) {
    const target = cy.getElementById(id);
    if (target.length) nodes.merge(target);
  }
  if (!nodes.length) {
    message('The components of this finding are hidden by the current graph filter. Switch to "all components" to see them.');
    return;
  }
  cy.batch(() => {
    cy.elements().removeClass('highlighted highlighted-edge dimmed').addClass('dimmed');
    // Show the components named in the trace and the shortest graph connections between them.
    const path = cy.collection().merge(nodes);
    const list = nodes.toArray();
    for (let i = 0; i + 1 < list.length; i++) {
      const route = cy.elements().aStar({ root: list[i], goal: list[i + 1], directed: true });
      if (route.found) path.merge(route.path);
    }
    path.removeClass('dimmed');
    path.nodes().addClass('highlighted');
    path.edges().addClass('highlighted-edge');
  });
  cy.fit(nodes, 80);
}

function inspectFinding(finding) {
  const root = $('inspection');
  root.replaceChildren(node('h2', finding.title));
  const tags = node('div', undefined, 'tags');
  tags.append(severityTag(finding.severity), node('span', finding.cwe, 'tag'), exposureTag(finding.exposure),
    node('span', `${finding.confidence} confidence`, 'tag'), node('span', finding.status, 'tag'));
  root.append(tags, node('p', finding.description, 'finding-text'));
  if (finding.trace?.length) {
    section(root, `data flow · ${finding.trace.length} step${finding.trace.length === 1 ? '' : 's'}`);
    root.append(traceList(finding.trace));
  }
  if (finding.callers?.length) {
    section(root, 'called from the frontend');
    const list = node('ul', undefined, 'kv');
    for (const caller of finding.callers) list.append(node('li', caller));
    root.append(list);
  }
  section(root, 'remediation');
  root.append(node('p', finding.remediation, 'finding-text'));
  section(root, 'evidence');
  evidence(root, { evidence: [finding.location] });
}

function traceList(steps) {
  const list = node('ol', undefined, 'trace finding-trace');
  for (const step of steps) {
    const li = node('li');
    li.dataset.kind = step.kind;
    li.append(node('span', step.description), node('span', `${step.kind} · ${step.path}:${step.line}`, 'meta'));
    if (step.asset) {
      const btn = node('button', 'focus', 'link');
      btn.addEventListener('click', () => focusNodeInGraph(step.asset));
      li.append(btn);
    }
    list.append(li);
  }
  return list;
}

function renderFindings() {
  const root = $('findings-view');
  root.replaceChildren();
  const module = current?.result?.modules?.vulnerabilities;
  if (!module || module.status !== 'completed') {
    root.append(node('p', 'This scan predates security analysis. Rescan the repository to detect vulnerabilities.', 'empty'));
    return;
  }
  const summary = module.summary || {};
  const stats = node('div', undefined, 'stats');
  for (const level of SEVERITY_ORDER) {
    const card = node('div', undefined, `stat-${level}`);
    card.append(node('span', level), node('strong', String(summary[level] ?? 0)));
    stats.append(card);
  }
  const reach = node('div');
  reach.append(node('span', 'publicly reachable'), node('strong', String(summary.publicly_reachable ?? 0)));
  stats.append(reach);
  root.append(stats);

  const query = $('search').value.trim().toLowerCase();
  const items = (module.findings || []).filter(f => !query || [f.title, f.cwe, f.rule, f.location.path, f.description].join(' ').toLowerCase().includes(query));
  if (!items.length) {
    root.append(node('p', module.findings?.length ? 'No findings match the filter.' : 'No security findings were detected in the analyzed code.', 'empty'));
  }
  for (const f of items) {
    const card = node('article', undefined, `card finding finding-${f.severity}`), head = node('div', undefined, 'card-head'), title = node('div');
    title.append(severityTag(f.severity), node('h3', f.title), node('span', f.cwe, 'tag'), exposureTag(f.exposure));
    const actions = node('div');
    const details = node('button', 'details', 'small-btn');
    details.addEventListener('click', () => inspectFinding(f));
    const show = node('button', 'show in graph', 'small-btn');
    show.addEventListener('click', () => highlightFinding(f));
    actions.append(details, show);
    head.append(title, actions);
    card.append(head, node('p', `${f.location.path}:${f.location.line_start} · ${f.confidence} confidence`, 'loc-line'), node('p', f.description));
    const source = f.trace?.find(s => s.kind === 'source'), sink = f.trace?.[f.trace.length - 1];
    if (source && sink && sink !== source) card.append(node('div', `${source.description}  →  ${f.trace.length - 2 > 0 ? `${f.trace.length - 2} step${f.trace.length === 3 ? '' : 's'}  →  ` : ''}${sink.description}`, 'chain'));
    root.append(card);
  }
  root.append(node('p', module.disclaimer, 'note'));
}

function highlightTrace(targetNode) {
  if (!cy) return;
  cy.batch(() => {
    cy.elements().removeClass('highlighted highlighted-edge dimmed');
    const allConnected = targetNode.collection().union(targetNode);

    let outgoing = targetNode;
    for (let i = 0; i < 6; i++) {
      const edges = outgoing.outgoers('edge');
      const nodes = outgoing.outgoers('node');
      if (!nodes.length) break;
      allConnected.merge(edges).merge(nodes);
      outgoing = nodes;
    }

    let incoming = targetNode;
    for (let i = 0; i < 6; i++) {
      const edges = incoming.incomers('edge');
      const nodes = incoming.incomers('node');
      if (!nodes.length) break;
      allConnected.merge(edges).merge(nodes);
      incoming = nodes;
    }

    cy.elements().addClass('dimmed');
    allConnected.removeClass('dimmed');
    allConnected.nodes().addClass('highlighted');
    allConnected.edges().addClass('highlighted-edge');
  });
}

function focusNodeInGraph(nodeId) {
  switchTab('graph');
  if (!cy) return;
  const target = cy.getElementById(nodeId);
  if (target && target.length > 0) {
    highlightTrace(target);
    cy.center(target);
    const asset = current?.result?.assets?.find(a => a.id === nodeId);
    if (asset) inspect(asset);
  }
}

function inspect(item, edge = false) {
  const root = $('inspection');
  root.replaceChildren();
  root.append(node('h2', edge ? human(item.type) : assetLabel(item)));

  const tags = node('div', undefined, 'tags');
  root.append(tags);

  if (edge) {
    tags.append(node('span', 'relationship', 'tag'), node('span', item.status, 'tag'));
    const names = new Map(current.result.assets.map(a => [a.id, assetLabel(a)]));
    root.append(node('p', `${names.get(item.source)} → ${names.get(item.target)}`, 'edge-line'));
  } else {
    const sensitive = item.subtype === 'sensitive_operation' || item.attributes?.is_sensitive;
    tags.append(categoryTag(sensitive ? 'sensitive' : item.category), node('span', human(item.attributes?.attack_surface_role || item.subtype), 'tag'), node('span', item.status, 'tag'));
    const auth = authTag(item.attributes?.auth_status, true);
    if (auth) tags.append(auth);

    if (item.attributes?.inputs?.length) {
      section(root, 'user inputs');
      const list = node('ul', undefined, 'kv');
      for (const inp of item.attributes.inputs) list.append(node('li', inp));
      root.append(list);
    }

    const related = findingsFor(item.id);
    if (related.length) {
      section(root, `security findings · ${related.length}`);
      const wrap = node('div', undefined, 'conn');
      for (const f of related) {
        const btn = node('button', undefined, 'link');
        btn.append(severityTag(f.severity), node('span', f.title), node('span', `${f.location.path}:${f.location.line_start}`, 'rel'));
        btn.addEventListener('click', () => highlightFinding(f));
        wrap.append(btn);
      }
      root.append(wrap);
    }

    const surfPaths = current.result.modules?.attack_surface?.attack_paths || [];
    const matchingPaths = surfPaths.filter(p => p.entry_point_id === item.id || p.hops.some(h => h.id === item.id));
    if (matchingPaths.length) {
      section(root, `execution trace${matchingPaths.length > 1 ? ` · 1 of ${matchingPaths.length}` : ''}`);
      const list = node('ol', undefined, 'trace');
      const p = matchingPaths[0];
      p.hops.forEach((hop, idx) => {
        const li = node('li');
        const btn = node('button', hop.name, 'link');
        btn.title = `Focus ${hop.name}`;
        btn.addEventListener('click', () => focusNodeInGraph(hop.id));
        li.append(btn, node('span', `${human(hop.role)}${hop.file ? ` · ${hop.file}:${hop.line}` : ''}`, 'meta'));
        if (idx < p.hops.length - 1 && hop.edge_to_next) li.append(node('span', human(hop.edge_to_next), 'via'));
        list.append(li);
      });
      root.append(list);
    }

    if (item.technologies?.length) {
      section(root, 'technologies');
      root.append(node('p', item.technologies.join(', '), 'sub'));
    }
  }

  section(root, `evidence · ${item.evidence.length}`);
  evidence(root, item);
  if (edge) root.append(node('p', `rule: ${item.rule}`, 'sub'));

  if (!edge) {
    const groups = [
      ['incoming', '←', current.result.relationships.filter(e => e.target === item.id), 'source'],
      ['outgoing', '→', current.result.relationships.filter(e => e.source === item.id), 'target']
    ];
    for (const [title, arrow, links, key] of groups) {
      if (!links.length) continue;
      section(root, `${title} · ${links.length}`);
      const wrap = node('div', undefined, 'conn');
      for (const link of links) {
        const other = current.result.assets.find(a => a.id === link[key]);
        if (!other) continue;
        const btn = node('button', undefined, 'link');
        btn.append(node('span', arrow, 'dir'), node('span', assetLabel(other)), node('span', human(link.type), 'rel'));
        btn.addEventListener('click', () => focusNodeInGraph(other.id));
        wrap.append(btn);
      }
      root.append(wrap);
    }
  }
}

function renderRelationships(assets) {
  const root = $('relationships-view');
  root.replaceChildren();
  const edges = filteredEdges(assets), names = new Map(current.result.assets.map(a => [a.id, assetLabel(a)]));
  root.append(node('p', 'Inferred edges are derived from the evidence chain. Declared authentication is not verified enforcement.', 'intro-line'));
  if (!edges.length) {
    root.append(node('p', 'No relationships match these filters.', 'empty'));
    return;
  }
  const table = node('table', undefined, 'data-table'), head = node('tr');
  for (const t of ['source → target', 'type', 'status', 'evidence']) head.append(node('th', t));
  table.append(node('thead'));
  table.firstChild.append(head);
  const body = node('tbody');
  for (const edge of edges) {
    const row = node('tr'), cell = node('td'), button = node('button', `${names.get(edge.source)} → ${names.get(edge.target)}`, 'link');
    button.addEventListener('click', () => inspect(edge, true));
    cell.append(button);
    const status = node('td'); status.append(node('span', edge.status, 'tag'));
    row.append(cell, node('td', human(edge.type), 'loc'), status, node('td', String(edge.evidence.length), 'loc'));
    body.append(row);
  }
  table.append(body);
  root.append(table);
}

function renderGraph(assets) {
  const edges = filteredEdges(assets);
  $('graph-empty').hidden = assets.length > 0;
  if (!window.cytoscape) {
    message('The local graph library could not load. The asset inventory remains available.');
    return;
  }
  if (cy) cy.destroy();

  const elements = [
    ...assets.map(a => {
      let cat = a.category;
      if (a.subtype === 'sensitive_operation' || a.attributes?.is_sensitive) cat = 'sensitive';
      const authStatus = a.attributes?.auth_status;
      let borderColor = colors.bg;
      let borderWidth = 0;
      if ((a.attributes?.is_entry_point || a.subtype === 'api_route') && authStatus === 'public_unauthenticated') {
        borderWidth = 2;
        borderColor = colors.warn;
      }
      const severity = worstSeverity(findingsFor(a.id));
      if (severity === 'critical' || severity === 'high') {
        borderWidth = 3;
        borderColor = colors.danger;
      } else if (severity) {
        borderWidth = 2;
        borderColor = colors.warn;
      }
      return {
        data: {
          id: a.id,
          label: assetLabel(a),
          category: cat,
          subtype: a.subtype,
          borderColor: borderColor,
          borderWidth: borderWidth
        }
      };
    }),
    ...edges.map(e => ({
      data: {
        id: e.id,
        source: e.source,
        target: e.target,
        label: e.type.replaceAll('_', ' '),
        status: e.status
      }
    }))
  ];

  cy = cytoscape({
    container: $('graph'),
    elements: elements,
    style: [
      {
        selector: 'node',
        style: {
          'background-color': e => colors[e.data('category')] || colors.muted,
          'shape': e => shapes[e.data('category')] || 'round-rectangle',
          'label': 'data(label)',
          'color': colors.text,
          'font-family': css('--mono'),
          'font-size': 11,
          'text-valign': 'bottom',
          'text-margin-y': 6,
          'text-max-width': 160,
          'text-wrap': 'ellipsis',
          'text-outline-color': colors.panel,
          'text-outline-width': 2,
          'min-zoomed-font-size': 7,
          'width': 16,
          'height': 16,
          'border-width': 'data(borderWidth)',
          'border-color': 'data(borderColor)',
          'transition-property': 'opacity, border-width',
          'transition-duration': '0.15s'
        }
      },
      {
        selector: 'edge',
        style: {
          'width': 1,
          'line-color': colors['line-strong'],
          'target-arrow-color': colors['line-strong'],
          'target-arrow-shape': 'triangle',
          'arrow-scale': 0.8,
          'curve-style': 'bezier',
          'label': '',
          'font-family': css('--mono'),
          'font-size': 9,
          'color': colors.muted,
          'text-background-color': colors.panel,
          'text-background-opacity': 1,
          'text-background-padding': '2px',
          'text-rotation': 'autorotate',
          'transition-property': 'line-color, target-arrow-color, width, opacity',
          'transition-duration': '0.15s'
        }
      },
      {
        selector: 'edge[status = "inferred"]',
        style: { 'line-style': 'dashed', 'line-dash-pattern': [4, 4] }
      },
      {
        selector: 'node:selected, .highlighted',
        style: { 'border-width': 2, 'border-color': colors.text, 'z-index': 999 }
      },
      {
        selector: '.highlighted-edge',
        style: {
          'width': 1.6,
          'line-color': colors.accent,
          'target-arrow-color': colors.accent,
          'label': 'data(label)',
          'z-index': 998
        }
      },
      {
        selector: '.dimmed',
        style: { 'opacity': 0.12 }
      }
    ],
    layout: { name: 'preset' },
    minZoom: 0.15,
    maxZoom: 3
  });

  // Layered, left-to-right: entry points on the left, sinks on the right.
  cy.layout({
    name: 'breadthfirst',
    directed: true,
    roots: cy.nodes().roots(),
    spacingFactor: 0.9,
    avoidOverlap: true,
    nodeDimensionsIncludeLabels: true,
    animate: false,
    padding: 40,
    transform: (_node, pos) => ({ x: pos.y * 2.2, y: pos.x * 0.5 })
  }).run();
  if (cy.zoom() > 1.4) { cy.zoom(1.4); cy.center(); }

  const assetMap = new Map(assets.map(a => [a.id, a]));
  const edgeMap = new Map(edges.map(e => [e.id, e]));

  cy.on('tap', 'node', evt => {
    const a = assetMap.get(evt.target.id());
    if (a) {
      highlightTrace(evt.target);
      inspect(a);
    }
  });

  cy.on('tap', 'edge', evt => {
    const e = edgeMap.get(evt.target.id());
    if (e) inspect(e, true);
  });

  cy.on('tap', evt => {
    if (evt.target === cy) {
      cy.elements().removeClass('highlighted highlighted-edge dimmed');
    }
  });
}

function renderInventory(assets) {
  const root = $('inventory-view');
  root.replaceChildren();
  if (!assets.length) {
    root.append(node('p', 'No assets match this view.', 'empty'));
    return;
  }
  const table = node('table', undefined, 'data-table'), head = node('thead'), header = node('tr');
  for (const title of ['asset', 'category', 'auth', 'source']) header.append(node('th', title));
  head.append(header);
  table.append(head);
  const body = node('tbody');
  for (const asset of assets) {
    const row = node('tr'), name = node('td'), button = node('button', assetLabel(asset), 'link');
    button.addEventListener('click', () => focusNodeInGraph(asset.id));
    name.append(button, node('div', human(asset.attributes?.attack_surface_role || asset.subtype), 'sub'));
    const cat = node('td');
    cat.append(categoryTag(asset.subtype === 'sensitive_operation' || asset.attributes?.is_sensitive ? 'sensitive' : asset.category));
    const authTd = node('td');
    authTd.append(authTag(asset.attributes?.auth_status) || node('span', '—', 'sub'));
    row.append(name, cat, authTd, node('td', `${asset.evidence[0].path}:${asset.evidence[0].line_start}`, 'loc'));
    body.append(row);
  }
  table.append(body);
  root.append(table);
}

function traceButton(id, label = 'trace') {
  const btn = node('button', label, 'small-btn');
  btn.addEventListener('click', () => focusNodeInGraph(id));
  return btn;
}

function renderAttackPaths() {
  const root = $('paths-view');
  root.replaceChildren();
  const paths = current?.result?.modules?.attack_surface?.attack_paths || [];
  if (!paths.length) {
    root.append(node('p', 'No end-to-end paths to sensitive operations or data stores were found.', 'empty'));
    return;
  }
  root.append(node('p', `${paths.length} static execution path${paths.length === 1 ? '' : 's'} from external entry points to data stores, external services and sensitive sinks.`, 'intro-line'));
  for (const path of paths) {
    const card = node('article', undefined, 'card'), header = node('div', undefined, 'card-head'), title = node('div');
    title.append(node('h3', path.entry_point_name));
    const auth = authTag(path.auth_status);
    if (auth) title.append(auth);
    title.append(node('span', `→ ${path.sink_name}`, 'tag badge-sensitive'));
    header.append(title, traceButton(path.entry_point_id));
    card.append(header, node('div', path.summary, 'chain'));
    if (path.evidence?.length) card.append(node('p', path.evidence.map(e => `${e.path}:${e.line_start}`).slice(0, 4).join('  ·  ')));
    root.append(card);
  }
}

function renderSecurityChecks() {
  const root = $('checks-view');
  root.replaceChildren();
  const surf = current?.result?.modules?.attack_surface;
  const summary = surf?.summary || {};

  const stats = node('div', undefined, 'stats');
  for (const [title, value] of [
    ['public entry points', summary.public_entry_points],
    ['authenticated routes', summary.authenticated_entry_points],
    ['data stores', summary.data_stores],
    ['external services', summary.external_services],
    ['sensitive sinks', summary.sensitive_operations],
    ['attack paths', summary.attack_paths],
    ['security findings', current?.result?.modules?.vulnerabilities?.summary?.total]
  ]) {
    const card = node('div');
    card.append(node('span', title), node('strong', String(value ?? '—')));
    stats.append(card);
  }
  root.append(stats);

  const unprot = surf?.unprotected_sensitive_paths || [];
  if (unprot.length) {
    const alert = node('div', undefined, 'card alert');
    alert.append(
      node('h3', `${unprot.length} unprotected path${unprot.length === 1 ? '' : 's'} to sensitive operations`),
      node('p', 'These entry points have no declared authentication but reach data stores, external APIs, or sensitive operations.')
    );
    for (const p of unprot) {
      const row = node('div', undefined, 'alert-row'), text = node('div');
      text.append(node('strong', p.entry_point_name), node('span', p.summary, 'sub'));
      row.append(text, traceButton(p.entry_point_id));
      alert.append(row);
    }
    root.append(alert);
  }

  const notice = node('div', undefined, 'note');
  notice.append(
    node('p', 'CyberScope extracts entry points, authentication boundaries and execution paths with AST parsing and configuration analysis, then traces user input to dangerous sinks. No code is executed and no external AI services are called.'),
    node('p', 'Paths are statically traceable code connections. They do not assert runtime reachability or exploitability.')
  );
  root.append(notice);
}

function renderCoverage() {
  const root = $('coverage-view');
  root.replaceChildren();
  root.append(node('p', 'Coverage describes the bounded parser scope. Partial coverage leaves unsupported behavior unresolved.', 'intro-line'));
  for (const c of current.result.coverage) {
    const card = node('article', undefined, 'card'), head = node('div', undefined, 'card-head'), title = node('div');
    title.append(node('h3', c.technology), node('span', human(c.status), 'tag'), node('span', human(c.dimension), 'tag'));
    head.append(title);
    card.append(head, node('p', c.scope));
    if (c.files_seen) card.append(node('p', `${c.files_analyzed} / ${c.files_seen} file observations processed`));
    for (const limitation of c.limitations) card.append(node('p', `– ${limitation}`));
    root.append(card);
  }
  const skipped = current.result.files.filter(f => f.status !== 'analyzed');
  if (skipped.length) {
    section(root, `outside analysis · ${skipped.length}`);
    const table = node('table', undefined, 'data-table'), body = node('tbody');
    for (const f of skipped) {
      const row = node('tr');
      row.append(node('td', f.path), node('td', f.reason, 'loc'));
      body.append(row);
    }
    table.append(body);
    root.append(table);
  }
}

function renderFiltered() {
  if (!current?.result) return;
  const assets = filteredAssets();
  renderInventory(assets);
  renderGraph(assets);
  renderRelationships(assets);
  renderAttackPaths();
  renderSecurityChecks();
  renderFindings();
}

function renderResult() {
  const result = current.result;
  const surf = result.modules?.attack_surface;
  $('asset-count').textContent = result.assets.length;
  $('edge-count').textContent = result.relationships.length;
  $('route-count').textContent = result.assets.filter(a => ['api_route', 'url_pattern'].includes(a.subtype)).length;
  $('path-count').textContent = surf?.summary?.attack_paths ?? '—';
  const vulnSummary = result.modules?.vulnerabilities?.summary;
  $('finding-count').textContent = vulnSummary ? vulnSummary.total : '—';
  const urgent = vulnSummary ? (vulnSummary.critical || 0) + (vulnSummary.high || 0) : 0;
  $('finding-tab-count').textContent = urgent;
  $('finding-tab-count').hidden = !urgent;
  $('sink-count').textContent = (surf?.summary?.data_stores || 0) + (surf?.summary?.external_services || 0);
  $('file-count').textContent = result.files.filter(f => f.status === 'analyzed').length;

  const selected = $('relationship-type').value;
  $('relationship-type').replaceChildren(node('option', 'all relationships'));
  $('relationship-type').firstChild.value = '';
  for (const type of [...new Set(result.relationships.map(e => e.type))].sort()) {
    const option = node('option', type.replaceAll('_', ' '));
    option.value = type;
    $('relationship-type').append(option);
  }
  $('relationship-type').value = selected;
  renderFiltered();
  renderCoverage();
}

function scanLabel(scan) {
  if (scan.source_kind === 'github') return scan.source.replace('https://github.com/', '').replace(/\.git$/, '');
  return scan.source_kind === 'zip' ? 'uploaded.zip' : scan.source;
}

async function recent() {
  const list = await api('/api/scans');
  const selected = current?.id;
  $('recent-scans').replaceChildren(node('option', list.length ? 'recent scans' : 'no scans yet'));
  $('recent-scans').firstChild.value = '';
  for (const scan of list) {
    const option = node('option', `${scanLabel(scan)} · ${scan.status}`);
    option.value = scan.id;
    $('recent-scans').append(option);
  }
  if (selected) $('recent-scans').value = selected;
}

function clearResult() {
  if (cy) { cy.destroy(); cy = null; }
  $('graph-empty').hidden = false;
  for (const id of ['asset-count', 'edge-count', 'route-count', 'finding-count', 'path-count', 'sink-count', 'file-count']) $(id).textContent = '—';
  $('finding-tab-count').hidden = true;
  for (const id of ['inventory-view', 'relationships-view', 'coverage-view', 'findings-view', 'paths-view', 'checks-view']) $(id).replaceChildren(node('p', 'Results will appear when analysis completes.', 'empty'));
  $('inspection').replaceChildren(node('p', 'Select a node, edge, or path to inspect its evidence.', 'inspector-empty'));
}

async function load(id, version = ++generation) {
  clearTimeout(polling);
  try {
    const scan = await api(`/api/scans/${id}`);
    if (version !== generation) return;
    const changed = current?.id !== id;
    current = scan;
    if (changed) clearResult();
    $('scan-name').textContent = scanLabel(scan);
    $('scan-meta').textContent = `${scan.status} · ${new Date(scan.created_at).toLocaleString()}`;
    const running = ['queued', 'ingesting', 'analyzing', 'mapping'].includes(scan.status);
    busy(running);
    $('progress-panel').hidden = !running;
    $('progress-stage').textContent = scan.stage;
    $('progress').value = scan.progress;
    $('progress-value').textContent = `${scan.progress}%`;
    if (scan.error) message(scan.error);
    if (scan.result) renderResult();
    if (running) polling = setTimeout(() => load(id, version), 700);
    else await recent();
  } catch (error) {
    message(error.message);
    busy(false);
  }
}

async function submit(path, options) {
  message();
  busy(true);
  try {
    const scan = await api(path, options);
    $('search').value = '';
    $('category').value = '';
    await load(scan.id);
    await recent();
  } catch (error) {
    message(error.message);
    busy(false);
  }
}

function switchTab(viewName) {
  for (const b of document.querySelectorAll('[data-view]')) {
    b.setAttribute('aria-selected', String(b.dataset.view === viewName));
  }
  for (const view of ['graph', 'findings', 'paths', 'inventory', 'relationships', 'coverage', 'checks']) {
    const el = $(view + '-view');
    if (el) el.hidden = (view !== viewName);
  }
  if (viewName === 'graph' && cy) {
    cy.resize();
    cy.fit(undefined, 40);
  }
}

$('github-form').addEventListener('submit', event => {
  event.preventDefault();
  submit('/api/scans/github', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url: $('repo-url').value }) });
});

$('zip-input').addEventListener('change', event => {
  const file = event.target.files[0];
  if (!file) return;
  if (!file.name.toLowerCase().endsWith('.zip') || file.size > 25 * 1024 * 1024) {
    message('Choose a ZIP file up to 25 MiB.');
    event.target.value = '';
    return;
  }
  submit('/api/scans/zip', { method: 'POST', headers: { 'Content-Type': 'application/zip' }, body: file });
  event.target.value = '';
});

$('recent-scans').addEventListener('change', event => {
  if (event.target.value) {
    message();
    load(event.target.value);
  }
});

$('toggle-security-filter').addEventListener('click', () => {
  securityOnly = !securityOnly;
  $('toggle-security-filter').classList.toggle('active', securityOnly);
  $('toggle-security-filter').setAttribute('aria-pressed', String(securityOnly));
  $('toggle-security-filter').textContent = securityOnly ? 'security only' : 'all components';
  renderFiltered();
});

$('reset-highlight').addEventListener('click', () => {
  cy?.elements().removeClass('highlighted highlighted-edge dimmed');
});

$('search').addEventListener('input', renderFiltered);
$('category').addEventListener('change', renderFiltered);
$('relationship-type').addEventListener('change', renderFiltered);

for (const button of document.querySelectorAll('[data-view]')) {
  button.addEventListener('click', () => switchTab(button.dataset.view));
}

$('fit').addEventListener('click', () => cy?.fit(undefined, 40));
$('zoom-in').addEventListener('click', () => cy?.zoom(cy.zoom() * 1.25));
$('zoom-out').addEventListener('click', () => cy?.zoom(cy.zoom() / 1.25));

function enableDemo() {
  for (const el of document.querySelectorAll('.submission input, .submission button')) el.disabled = true;
  $('repo-url').placeholder = 'read-only demo · run locally to scan your repo';
  const banner = node('a', 'demo · run it locally →', 'demo-banner');
  banner.href = REPO_URL;
  banner.target = '_blank';
  banner.rel = 'noopener';
  document.querySelector('.topbar').append(banner);
}

readTokens();
if (DEMO) {
  enableDemo();
  api('/api/scans')
    .then(list => list[0] && load(list[0].id))
    .catch(error => message(error.message));
} else {
  recent().catch(error => message(error.message));
}
