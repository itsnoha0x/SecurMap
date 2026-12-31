import React, { useCallback, useEffect, useMemo, useState } from 'react';
import cytoscape from 'cytoscape';

const API = import.meta.env.VITE_API_URL || 'http://localhost:8000/api/v1';
const tabs = ['Overview', 'Targets', 'Assets', 'Attack graph', 'Findings', 'Alerts & changes'];
const request = async (path, options) => {
  const response = await fetch(`${API}${path}`, { headers: { 'Content-Type': 'application/json' }, ...options });
  if (!response.ok) { const error = await response.json(); throw new Error(error.detail?.detail || error.detail || `Erreur API ${response.status}`); }
  return response.status === 204 ? null : response.json();
};
const rows = (value) => value?.items || [];
const shortId = (value = '') => value.slice(0, 8);
const date = (value) => value ? new Date(value).toLocaleString('fr-FR') : '—';

function Graph({ graph }) {
  const container = useMemo(() => ({ current: null }), []);
  useEffect(() => {
    if (!container.current || !graph) return;
    const cy = cytoscape({
      container: container.current,
      elements: [...(graph.nodes || []), ...(graph.edges || [])],
      layout: { name: 'cose', animate: false, padding: 36 },
      style: [
        { selector: 'node', style: { 'background-color': '#20b89a', label: 'data(label)', color: '#dce8f5', 'font-size': 10, 'text-wrap': 'wrap', 'text-max-width': 100, width: 32, height: 32, 'border-width': 2, 'border-color': '#a9f2df' } },
        { selector: 'edge', style: { width: 2, 'line-color': '#52647a', 'target-arrow-color': '#52647a', 'target-arrow-shape': 'triangle', 'curve-style': 'bezier', label: 'data(label)', color: '#90a4b9', 'font-size': 8 } },
      ],
    });
    return () => cy.destroy();
  }, [container, graph]);
  return <div className="graph-canvas" ref={(node) => { container.current = node; }} />;
}

function App() {
  const [active, setActive] = useState('Overview');
  const [targets, setTargets] = useState([]);
  const [scans, setScans] = useState([]);
  const [assets, setAssets] = useState([]);
  const [findings, setFindings] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [changes, setChanges] = useState([]);
  const [graph, setGraph] = useState(null);
  const [form, setForm] = useState({ name: '', domain: '' });
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(async () => {
    try {
      const [t, s, a, f, al, ch, g] = await Promise.all([
        request('/targets?limit=100'), request('/scans?limit=100'), request('/assets?limit=250'),
        request('/findings?limit=100'), request('/alerts?limit=100'), request('/changes?limit=100'), request('/graph?limit=300'),
      ]);
      setTargets(rows(t)); setScans(rows(s)); setAssets(rows(a)); setFindings(rows(f)); setAlerts(rows(al)); setChanges(rows(ch)); setGraph(g);
      setError('');
    } catch (e) { setError(`${e.message}. Vérifiez que l’API est démarrée.`); }
  }, []);

  useEffect(() => { refresh(); const timer = setInterval(refresh, 7000); return () => clearInterval(timer); }, [refresh]);

  const addTarget = async (event) => {
    event.preventDefault(); setBusy(true);
    try {
      await request('/targets', { method: 'POST', body: JSON.stringify({ name: form.name, authorized_domains: [form.domain] }) });
      setForm({ name: '', domain: '' }); await refresh();
    } catch (e) { setError(e.message); } finally { setBusy(false); }
  };

  const startScan = async (targetId) => {
    setBusy(true);
    try { await request('/scans', { method: 'POST', body: JSON.stringify({ target_id: targetId }) }); await refresh(); }
    catch (e) { setError(e.message); } finally { setBusy(false); }
  };

  const acknowledge = async (alertId) => {
    try { await request(`/alerts/${alertId}`, { method: 'PATCH', body: JSON.stringify({ status: 'acknowledged' }) }); await refresh(); }
    catch (e) { setError(e.message); }
  };

  const synthetic = (item) => /synthetic|demo only/i.test(JSON.stringify(item));
  const card = (label, value, detail, icon) => <div className="stat-card" key={label}><span className="stat-icon">{icon}</span><span className="stat-label">{label}</span><strong>{value}</strong><small>{detail}</small></div>;
  const table = (columns, data, empty = 'Rien à afficher pour le moment.') => data.length ? <div className="table-wrap"><table><thead><tr>{columns.map((c) => <th key={c.label}>{c.label}</th>)}</tr></thead><tbody>{data.map((item, index) => <tr key={item.asset_id || item.scan_id || item.finding_id || item.alert_id || item.event_id || index}>{columns.map((c) => <td key={c.label}>{c.render ? c.render(item) : item[c.key] ?? '—'}</td>)}</tr>)}</tbody></table></div> : <div className="empty"><span>⌁</span><b>{empty}</b><small>Ajoutez une cible ou importez le jeu de démonstration.</small></div>;

  const view = () => {
    if (active === 'Targets') return <><div className="section-heading"><div><p className="eyebrow">PÉRIMÈTRE AUTORISÉ</p><h2>Targets</h2></div><span className="count-pill">{targets.length} cibles</span></div><form className="add-form" onSubmit={addTarget}><input required placeholder="Nom de l’organisation" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /><input required placeholder="Domaine autorisé (ex. example.com)" value={form.domain} onChange={(e) => setForm({ ...form, domain: e.target.value })} /><button className="primary" disabled={busy}>Ajouter une cible <span>＋</span></button></form>{table([{ label: 'CIBLE', render: (x) => <b>{x.name}</b> }, { label: 'DOMAINES AUTORISÉS', render: (x) => x.authorized_domains?.join(', ') }, { label: 'ÉTAT', render: (x) => <span className={`badge ${x.enabled ? 'green' : 'muted'}`}>{x.enabled ? 'Activée' : 'Désactivée'}</span> }, { label: '', render: (x) => <button className="text-button" disabled={busy || !x.enabled} onClick={() => startScan(x.target_id)}>Lancer une recherche →</button> }], targets)}</>;
    if (active === 'Assets') return <><div className="section-heading"><div><p className="eyebrow">INVENTAIRE</p><h2>Assets découverts</h2></div><span className="count-pill">{assets.length} assets</span></div>{table([{ label: 'TYPE', render: (x) => <span className="type-chip">{x.asset_type}</span> }, { label: 'VALEUR', render: (x) => <b className="mono">{x.value}</b> }, { label: 'PREMIÈRE OBSERVATION', render: (x) => date(x.first_seen) }, { label: 'DERNIÈRE OBSERVATION', render: (x) => date(x.last_seen) }], assets)}</>;
    if (active === 'Attack graph') return <><div className="section-heading"><div><p className="eyebrow">CARTOGRAPHIE</p><h2>Graphe de la surface externe</h2></div><span className="count-pill">{graph?.nodes?.length || 0} nœuds · {graph?.edges?.length || 0} liens</span></div><Graph graph={graph} /></>;
    if (active === 'Findings') return <><div className="section-heading"><div><p className="eyebrow">ANALYSE PASSIVE</p><h2>Vulnerability findings</h2></div><span className="count-pill">{findings.length} résultats</span></div>{table([{ label: 'SÉVÉRITÉ', render: (x) => <span className={`badge ${x.severity}`}>{x.severity}</span> }, { label: 'RÉSULTAT', render: (x) => <b>{x.title}</b> }, { label: 'CVE', render: (x) => <span className="mono">{x.vulnerability?.cve_id || '—'}</span> }, { label: 'STATUT', render: (x) => <span className="badge muted">{x.status}</span> }, { label: 'SOURCE', render: (x) => x.source?.name || '—' }, { label: 'DONNÉE', render: (x) => synthetic(x) ? <span className="badge demo">Démo synthétique</span> : <span className="badge green">Observée</span> }], findings)}</>;
    if (active === 'Alerts & changes') return <><div className="section-heading"><div><p className="eyebrow">SURVEILLANCE</p><h2>Alertes & changements</h2></div><span className="count-pill">{alerts.length + changes.length} événements</span></div><h3 className="subheading">Alertes</h3>{table([{ label: 'SÉVÉRITÉ', render: (x) => <span className={`badge ${x.severity}`}>{x.severity}</span> }, { label: 'ALERTE', render: (x) => <b>{x.title}</b> }, { label: 'STATUT', render: (x) => <span className="badge muted">{x.status}</span> }, { label: 'ORIGINE', render: (x) => synthetic(x) ? <span className="badge demo">Démo synthétique</span> : 'Pipeline' }, { label: '', render: (x) => x.status === 'new' ? <button className="text-button" onClick={() => acknowledge(x.alert_id)}>Marquer comme vue</button> : '—' }], alerts, 'Aucune alerte. Une absence de finding est normale si aucune vulnérabilité potentielle n’a été observée.') }<h3 className="subheading">Changements détectés</h3>{table([{ label: 'TYPE', render: (x) => x.event_type }, { label: 'DESCRIPTION', render: (x) => x.description }, { label: 'SÉVÉRITÉ', render: (x) => <span className={`badge ${x.severity}`}>{x.severity}</span> }, { label: 'DATE', render: (x) => date(x.detected_at) }], changes)}</>;
    return <><div className="welcome"><div><p className="eyebrow">VUE D’ENSEMBLE</p><h2>Bonjour, voici votre surface externe.</h2><p>Les données passives, leur provenance et leur fraîcheur réunies au même endroit.</p></div><button className="outline" onClick={refresh}>⟳ &nbsp;Actualiser</button></div><div className="stats">{card('Cibles suivies', targets.length, 'domaines autorisés', '◎')}{card('Assets découverts', assets.length, 'dans le périmètre', '⌘')}{card('Findings potentiels', findings.length, 'à examiner', '◇')}{card('Alertes nouvelles', alerts.filter((x) => x.status === 'new').length, 'nécessitent votre attention', '◉')}</div><div className="two-columns"><section className="panel"><div className="panel-title"><div><p className="eyebrow">DERNIÈRES EXÉCUTIONS</p><h3>Historique des recherches</h3></div><button className="text-button" onClick={() => setActive('Targets')}>Voir les cibles →</button></div>{table([{ label: 'CIBLE', render: (x) => targets.find((t) => t.target_id === x.target_id)?.name || shortId(x.organization_id) }, { label: 'DATE', render: (x) => date(x.started_at) }, { label: 'STATUT', render: (x) => <span className={`badge ${x.status === 'completed' ? 'green' : x.status === 'running' ? 'blue' : 'muted'}`}>{x.status}</span> }], scans.slice(0, 6), 'Aucune recherche lancée.')}</section><section className="panel"><div className="panel-title"><div><p className="eyebrow">RELATIONS</p><h3>Carte des assets</h3></div><button className="text-button" onClick={() => setActive('Attack graph')}>Ouvrir le graphe →</button></div><Graph graph={graph} /></section></div><div className="note"><span>ⓘ</span><div><b>Résultats interprétés avec prudence</b><p>Une correspondance passive peut être potentielle ou non vérifiée. Les données synthétiques de démonstration sont signalées séparément.</p></div></div></>;
  };

  return <div className="app-shell"><aside className="sidebar"><a className="brand" href="#top"><span className="brand-mark">S</span><span>secur<span>map</span><small>EXTERNAL SURFACE</small></span></a><div className="workspace"><span className="workspace-dot" />Espace de travail <span className="chevron">⌄</span></div><p className="nav-label">PLATEFORME</p><nav>{tabs.map((tab, i) => <button key={tab} className={active === tab ? 'nav-item selected' : 'nav-item'} onClick={() => setActive(tab)}><span className="nav-icon">{['◫', '◎', '⌘', '◉', '◇', '↗'][i]}</span>{tab}{tab === 'Alerts & changes' && alerts.filter((a) => a.status === 'new').length > 0 && <span className="nav-count">{alerts.filter((a) => a.status === 'new').length}</span>}</button>)}</nav><div className="sidebar-bottom"><div className="api-state"><span className={error ? 'state-dot offline' : 'state-dot'} />{error ? 'API non connectée' : 'API connectée'}<button onClick={refresh} aria-label="Actualiser la connexion">⟳</button></div><div className="user-card"><div className="avatar">SM</div><div><b>Équipe SecurMap</b><small>Workspace local</small></div><span>•••</span></div></div></aside><main className="main"><header className="topbar"><div className="breadcrumbs">SecurMap <span>/</span> <b>{active}</b></div><div className="top-actions"><span className="passive"><span />Collecte passive</span><button className="icon-button" onClick={refresh} title="Actualiser">⟳</button><div className="avatar small-avatar">SM</div></div></header><div className="content">{error && <div className="error-banner"><span>!</span>{error}<button onClick={() => setError('')}>×</button></div>}{view()}</div><footer>SECURMAP <span>·</span> Données de reconnaissance passive <span>·</span> <a href="http://localhost:8000/docs" target="_blank" rel="noreferrer">Documentation API ↗</a></footer></main></div>;
}

export default App;
