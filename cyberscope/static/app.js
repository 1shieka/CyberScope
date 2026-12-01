'use strict';
const $ = id => document.getElementById(id);
let current = null, cy = null, polling = null, generation = 0, securityOnly = true;

const colors = {
  application: '#818cf8',
  infrastructure: '#c8a1ed',
  dependency: '#e5bb7d',
  network: '#38bdf8',
  data: '#ec4899',
  identity: '#eab308',
  sensitive: '#ef4444'
};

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

async function api(path, options) {
  const response = await fetch(path, options);
  const data = await response.json();
  if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : 'Request could not be completed');
  return data;
}

function busy(value) {
  document.querySelectorAll('.submission button,.submission input').forEach(el => el.disabled = value);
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
  root.append(node('h3', edge ? item.type.replaceAll('_', ' ') : item.name));

  const tag = node('span', edge ? 'relationship' : item.category, 'tag');
  if (!edge) tag.dataset.category = item.category;
  root.append(tag, node('span', item.status, 'tag'));

  if (edge) {
    const names = new Map(current.result.assets.map(a => [a.id, assetLabel(a)]));
    root.append(node('p', `${names.get(item.source)} → ${names.get(item.target)}`), node('code', item.rule));
  } else {
    const role = item.attributes?.attack_surface_role || item.subtype;
    root.append(node('span', role.replaceAll('_', ' '), 'tag'));

    if (item.attributes?.auth_status === 'authenticated') {
      root.append(node('span', 'AUTHENTICATED', 'tag badge-auth'));
    } else if (item.attributes?.auth_status === 'public_unauthenticated') {
      root.append(node('span', 'PUBLIC / UNAUTHENTICATED', 'tag badge-public'));
    }

    if (item.attributes?.inputs?.length) {
      const inputWrap = node('div', undefined, 'trace-box');
      inputWrap.append(node('h4', 'Accepted User Inputs'));
      const list = node('ul');
      for (const inp of item.attributes.inputs) {
        list.append(node('li', inp));
      }
      inputWrap.append(list);
      root.append(inputWrap);
    }

    const surfPaths = current.result.modules?.attack_surface?.attack_paths || [];
    const matchingPaths = surfPaths.filter(p => p.entry_point_id === item.id || p.hops.some(h => h.id === item.id));

    if (matchingPaths.length) {
      const traceBox = node('div', undefined, 'trace-box');
      traceBox.append(node('h4', `Execution Path Trace (${matchingPaths.length})`));
      const p = matchingPaths[0];

      const stepsWrap = node('div', undefined, 'trace-steps');
      p.hops.forEach((hop, idx) => {
        const step = node('div', undefined, 'trace-step');
        step.append(node('span', String(idx + 1), 'trace-step-num'));

        const content = node('div', undefined, 'trace-step-content');
        const btn = node('button', hop.name, 'trace-step-btn');
        btn.title = `Focus ${hop.name}`;
        btn.addEventListener('click', () => focusNodeInGraph(hop.id));

        const metaText = `${hop.role.replaceAll('_', ' ')}${hop.file ? ` · ${hop.file}:${hop.line}` : ''}`;
        content.append(btn, node('div', metaText, 'trace-step-meta'));
        step.append(content);
        stepsWrap.append(step);

        if (idx < p.hops.length - 1) {
          stepsWrap.append(node('div', `↓ ${hop.edge_to_next ? hop.edge_to_next.replaceAll('_', ' ') : ''}`, 'trace-arrow'));
        }
      });
      traceBox.append(stepsWrap);
      root.append(traceBox);
    }

    if (item.technologies?.length) {
      root.append(node('p', `Technologies: ${item.technologies.join(', ')}`));
    }
  }

  root.append(node('p', `${item.evidence.length} supporting evidence record${item.evidence.length === 1 ? '' : 's'}`));
  evidence(root, item);

  if (!edge) {
    const incoming = current.result.relationships.filter(e => e.target === item.id);
    const outgoing = current.result.relationships.filter(e => e.source === item.id);

    if (incoming.length) {
      root.append(node('h3', 'Incoming Callers'));
      for (const link of incoming) {
        const other = current.result.assets.find(a => a.id === link.source);
        if (other) {
          const btn = node('button', `← ${link.type.replaceAll('_', ' ')} · ${assetLabel(other)}`, 'asset-button');
          btn.addEventListener('click', () => focusNodeInGraph(other.id));
          const p = node('p');
          p.append(btn);
          root.append(p);
        }
      }
    }

    if (outgoing.length) {
      root.append(node('h3', 'Outgoing Connections'));
      for (const link of outgoing) {
        const other = current.result.assets.find(a => a.id === link.target);
        if (other) {
          const btn = node('button', `→ ${link.type.replaceAll('_', ' ')} · ${assetLabel(other)}`, 'asset-button');
          btn.addEventListener('click', () => focusNodeInGraph(other.id));
          const p = node('p');
          p.append(btn);
          root.append(p);
        }
      }
    }
  }
}

function renderRelationships(assets) {
  const root = $('relationships-view');
  root.replaceChildren();
  const edges = filteredEdges(assets), names = new Map(current.result.assets.map(a => [a.id, assetLabel(a)]));
  root.append(node('p', 'Dashed graph connections are inferred from the evidence chain. Authentication declarations do not verify enforcement.', 'coverage-intro'));
  if (!edges.length) {
    root.append(node('p', 'No relationships match these filters.', 'empty'));
    return;
  }
  for (const edge of edges) {
    const card = node('article', undefined, 'coverage-card'), button = node('button', `${names.get(edge.source)} → ${names.get(edge.target)}`, 'asset-button');
    button.addEventListener('click', () => inspect(edge, true));
    card.append(button, node('p', edge.type.replaceAll('_', ' ')), node('span', edge.status, 'tag'), node('span', `${edge.evidence.length} evidence records`, 'tag'));
    root.append(card);
  }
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
      let authStatus = a.attributes?.auth_status;
      let borderColor = '#293142';
      let borderWidth = 2;
      if (a.attributes?.is_entry_point || a.subtype === 'api_route') {
        borderWidth = 3.5;
        borderColor = (authStatus === 'public_unauthenticated') ? '#f59e0b' : '#38bdf8';
      } else if (cat === 'identity') {
        borderWidth = 3;
        borderColor = '#fef08a';
      } else if (cat === 'sensitive' || a.subtype === 'sensitive_operation') {
        borderWidth = 3;
        borderColor = '#fca5a5';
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
          'background-color': e => colors[e.data('category')] || '#64748b',
          'shape': e => shapes[e.data('category')] || 'round-rectangle',
          'label': 'data(label)',
          'color': '#f1f5f9',
          'font-size': 11,
          'font-weight': 600,
          'text-valign': 'bottom',
          'text-margin-y': 8,
          'text-max-width': 150,
          'text-wrap': 'ellipsis',
          'width': 36,
          'height': 36,
          'border-width': 'data(borderWidth)',
          'border-color': 'data(borderColor)',
          'transition-property': 'background-color, border-color, border-width, opacity',
          'transition-duration': '0.18s'
        }
      },
      {
        selector: 'edge',
        style: {
          'width': 1.6,
          'line-color': '#475569',
          'target-arrow-color': '#64748b',
          'target-arrow-shape': 'triangle',
          'arrow-scale': 1.1,
          'curve-style': 'bezier',
          'control-point-step-size': 55,
          'label': 'data(label)',
          'font-size': 8.5,
          'color': '#94a3b8',
          'text-background-color': '#0f172a',
          'text-background-opacity': 0.9,
          'text-background-padding': '3px',
          'text-rotation': 'autorotate',
          'transition-property': 'line-color, target-arrow-color, width, opacity',
          'transition-duration': '0.18s'
        }
      },
      {
        selector: 'edge[status = "inferred"]',
        style: {
          'line-style': 'dashed',
          'line-dash-pattern': [6, 4],
          'line-color': '#818cf8',
          'target-arrow-color': '#818cf8'
        }
      },
      {
        selector: '.highlighted',
        style: {
          'border-width': 4.5,
          'border-color': '#ffffff',
          'opacity': 1,
          'z-index': 999
        }
      },
      {
        selector: '.highlighted-edge',
        style: {
          'width': 3.2,
          'line-color': '#38bdf8',
          'target-arrow-color': '#38bdf8',
          'color': '#e2e8f0',
          'opacity': 1,
          'z-index': 998
        }
      },
      {
        selector: '.dimmed',
        style: {
          'opacity': 0.12
        }
      }
    ],
    layout: {
      name: 'cose',
      animate: false,
      randomize: false,
      nodeDimensionsIncludeLabels: true,
      nodeRepulsion: () => 120000,
      nodeOverlap: 40,
      idealEdgeLength: () => 280,
      edgeElasticity: () => 100,
      gravity: 0.25,
      numIter: 1500,
      componentSpacing: 160,
      padding: 70
    },
    minZoom: 0.08,
    maxZoom: 3,
    wheelSensitivity: 0.22
  });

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
  const table = node('table', undefined, 'inventory-table'), head = node('thead'), header = node('tr');
  for (const title of ['Asset', 'Category / Role', 'Auth', 'Source']) header.append(node('th', title));
  head.append(header);
  table.append(head);
  const body = node('tbody');
  for (const asset of assets) {
    const row = node('tr'), name = node('td'), button = node('button', assetLabel(asset), 'asset-button');
    button.addEventListener('click', () => focusNodeInGraph(asset.id));
    name.append(button, node('div', (asset.attributes?.attack_surface_role || asset.subtype).replaceAll('_', ' ')));
    const authTd = node('td');
    if (asset.attributes?.auth_status === 'authenticated') {
      authTd.append(node('span', 'Declared Auth', 'tag badge-auth'));
    } else if (asset.attributes?.auth_status === 'public_unauthenticated') {
      authTd.append(node('span', 'Public', 'tag badge-public'));
    } else {
      authTd.append(node('span', '—', 'tag'));
    }
    row.append(name, node('td', asset.category), authTd, node('td', `${asset.evidence[0].path}:${asset.evidence[0].line_start}`));
    body.append(row);
  }
  table.append(body);
  root.append(table);
}

function renderAttackPaths() {
  const root = $('paths-view');
  root.replaceChildren();
  const surf = current?.result?.modules?.attack_surface;
  const paths = surf?.attack_paths || [];

  if (!paths.length) {
    root.append(node('p', 'No end-to-end paths to sensitive operations or data stores were found.', 'empty'));
    return;
  }

  root.append(node('p', `Discovered ${paths.length} static execution paths from external entry points to data stores, external services, and sensitive sinks.`, 'coverage-intro'));

  for (const path of paths) {
    const card = node('article', undefined, 'path-card');
    const header = node('div', undefined, 'path-card-header');

    const titleDiv = node('div');
    titleDiv.append(node('strong', path.entry_point_name));
    if (path.auth_status === 'authenticated') {
      titleDiv.append(node('span', 'AUTHENTICATED', 'tag badge-auth'));
    } else if (path.auth_status === 'public_unauthenticated') {
      titleDiv.append(node('span', 'PUBLIC / UNAUTHENTICATED', 'tag badge-public'));
    }
    titleDiv.append(node('span', `Target: ${path.sink_name} (${path.sink_role})`, 'tag badge-sensitive'));
    header.append(titleDiv);

    const actions = node('div', undefined, 'path-actions');
    const btn = node('button', 'Trace in graph', 'action-btn primary');
    btn.addEventListener('click', () => focusNodeInGraph(path.entry_point_id));
    actions.append(btn);
    header.append(actions);

    const chain = node('div', path.summary, 'path-chain');
    card.append(header, chain);

    if (path.evidence?.length) {
      const evP = node('p', `Evidence at: ${path.evidence.map(e => `${e.path}:${e.line_start}`).slice(0, 4).join(', ')}`, 'relationship-note');
      card.append(evP);
    }

    root.append(card);
  }
}

function renderSecurityChecks() {
  const root = $('checks-view');
  root.replaceChildren();
  const surf = current?.result?.modules?.attack_surface;
  const summary = surf?.summary || {};

  const stats = node('div', undefined, 'stats-grid');
  stats.append(
    statCard('Public Entry Points', summary.public_entry_points ?? '—'),
    statCard('Authenticated Routes', summary.authenticated_entry_points ?? '—'),
    statCard('Data Stores', summary.data_stores ?? '—'),
    statCard('External Services', summary.external_services ?? '—'),
    statCard('Sensitive Sinks', summary.sensitive_operations ?? '—'),
    statCard('Attack Paths', summary.attack_paths ?? '—')
  );
  root.append(stats);

  const unprot = surf?.unprotected_sensitive_paths || [];
  if (unprot.length) {
    const alert = node('div', undefined, 'path-card');
    alert.style.borderColor = '#ef4444';
    alert.append(
      node('h3', `⚠️ ${unprot.length} Unprotected Path${unprot.length === 1 ? '' : 's'} to Sensitive Operations`),
      node('p', 'These entry points lack declared authentication but reach data stores, external APIs, or sensitive operations.')
    );
    for (const p of unprot) {
      const row = node('div', undefined, 'path-card-header');
      row.append(node('strong', p.entry_point_name), node('span', p.summary, 'relationship-note'));
      const btn = node('button', 'Trace in graph', 'action-btn');
      btn.addEventListener('click', () => focusNodeInGraph(p.entry_point_id));
      row.append(btn);
      alert.append(row);
    }
    root.append(alert);
  }

  const notice = node('div', undefined, 'notice');
  notice.append(
    node('p', 'DETERMINISTIC ARCHITECTURE ASSESSMENT', 'eyebrow'),
    node('h3', 'Static Attack Surface Discovery'),
    node('p', 'CyberScope extracts API entry points, authentication boundaries, and execution paths using AST parsing and configuration analysis. No code is executed, and no external AI services are invoked.'),
    node('p', 'Discovered paths represent statically traceable code connections; they do not assert runtime reachability or exploitable vulnerabilities.')
  );
  root.append(notice);
}

function statCard(title, count) {
  const card = node('div', undefined, 'stat-card');
  card.append(node('span', title), node('strong', String(count)));
  return card;
}

function renderCoverage() {
  const root = $('coverage-view');
  root.replaceChildren();
  root.append(node('p', 'Coverage describes the bounded parser scope. Partial coverage leaves unsupported behavior unresolved.', 'coverage-intro'));
  for (const c of current.result.coverage) {
    const card = node('article', undefined, 'coverage-card');
    card.append(node('h3', c.technology), node('span', c.status.replaceAll('_', ' '), 'tag'), node('span', c.dimension.replaceAll('_', ' '), 'tag'), node('p', c.scope));
    if (c.files_seen) card.append(node('p', `${c.files_analyzed} of ${c.files_seen} encountered file observations processed`));
    for (const limitation of c.limitations) card.append(node('p', limitation));
    root.append(card);
  }
  const skipped = current.result.files.filter(f => f.status !== 'analyzed');
  if (skipped.length) {
    root.append(node('h3', 'Files and directories outside analysis'));
    for (const f of skipped) {
      const card = node('div', undefined, 'coverage-card');
      card.append(node('strong', f.path), node('p', f.reason));
      root.append(card);
    }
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
}

function renderResult() {
  const result = current.result;
  const surf = result.modules?.attack_surface;
  $('asset-count').textContent = result.assets.length;
  $('edge-count').textContent = result.relationships.length;
  $('route-count').textContent = result.assets.filter(a => ['api_route', 'url_pattern'].includes(a.subtype)).length;
  $('path-count').textContent = surf?.summary?.attack_paths ?? '—';
  $('sink-count').textContent = (surf?.summary?.data_stores || 0) + (surf?.summary?.external_services || 0);
  $('file-count').textContent = result.files.filter(f => f.status === 'analyzed').length;

  const selected = $('relationship-type').value;
  $('relationship-type').replaceChildren(node('option', 'All relationships'));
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

async function recent() {
  const list = await api('/api/scans');
  const selected = current?.id;
  $('recent-scans').replaceChildren(node('option', 'Select a scan'));
  $('recent-scans').firstChild.value = '';
  for (const scan of list) {
    const option = node('option', `${scan.source_kind === 'github' ? scan.source.replace('https://github.com/', '').replace(/\.git$/, '') : 'Uploaded ZIP'} · ${scan.status}`);
    option.value = scan.id;
    $('recent-scans').append(option);
  }
  if (selected) $('recent-scans').value = selected;
}

function clearResult() {
  if (cy) { cy.destroy(); cy = null; }
  $('graph-empty').hidden = false;
  for (const id of ['asset-count', 'edge-count', 'route-count', 'path-count', 'sink-count', 'file-count']) $(id).textContent = '—';
  for (const id of ['inventory-view', 'relationships-view', 'coverage-view', 'paths-view', 'checks-view']) $(id).replaceChildren(node('p', 'Results will appear when analysis completes.', 'empty'));
  $('inspection').replaceChildren(node('p', 'Select an endpoint or connection to inspect its evidence.'));
}

async function load(id, version = ++generation) {
  clearTimeout(polling);
  try {
    const scan = await api(`/api/scans/${id}`);
    if (version !== generation) return;
    const changed = current?.id !== id;
    current = scan;
    if (changed) clearResult();
    $('scan-name').textContent = scan.source_kind === 'github' ? scan.source.replace('https://github.com/', '').replace(/\.git$/, '') : 'Uploaded application';
    $('scan-meta').textContent = `${scan.status} · ${new Date(scan.created_at).toLocaleString()} · Static architecture & attack surface analysis`;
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
  for (const view of ['graph', 'paths', 'inventory', 'relationships', 'coverage', 'checks']) {
    const el = $(view + '-view');
    if (el) el.hidden = (view !== viewName);
  }
  if (viewName === 'graph' && cy) {
    cy.resize();
    cy.fit(undefined, 55);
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
  $('toggle-security-filter').textContent = securityOnly ? 'Security assets only' : 'All components';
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

$('fit').addEventListener('click', () => cy?.fit(undefined, 55));
$('zoom-in').addEventListener('click', () => cy?.zoom(cy.zoom() * 1.25));
$('zoom-out').addEventListener('click', () => cy?.zoom(cy.zoom() / 1.25));

recent().catch(error => message(error.message));
