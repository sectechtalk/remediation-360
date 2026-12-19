// Favorite pages and a hideable rail (the same feature as Entity 360's public/favorites.js).
//  - A star next to each page title adds the page to Favorites (or takes it off again).
//  - Favorites show as a bar of links at the top of the page, so every favorite stays one click away when the rail is hidden.
//  - The "Hide menu" button at the left of that bar hides the rail and gives the page the full width; the choice is
//    remembered. At phone width the rail is already a drawer behind the Menu button, so the hide button is not shown there.
// Both settings live in this browser only (localStorage), like the open rail sections. Every button here changes the
// page at once (the star fills, the bar redraws, the rail goes), which is its feedback, plus installPressFeedback's press.
export const FAVORITES_STORE = 'r360.favorites';
export const RAIL_HIDDEN_STORE = 'r360.rail.hidden';

const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const VIEW_RE = /^[a-z0-9-]+$/;

export function readFavorites(storage) {
  try {
    const value = JSON.parse(storage?.getItem(FAVORITES_STORE) || '[]');
    return Array.isArray(value) ? [...new Set(value.filter(v => typeof v === 'string' && VIEW_RE.test(v)))] : [];
  } catch { return []; }
}

// Adds the page at the end, or removes it if it is already a favorite.
export function toggleFavorite(list, view) {
  return list.includes(view) ? list.filter(v => v !== view) : [...list, view];
}

// "MY ACCOUNT" -> "My account"
const sectionName = text => { const t = String(text || '').trim().toLowerCase(); return t.charAt(0).toUpperCase() + t.slice(1); };

// Name and icon of every page in the rail. Pages whose names repeat (Summary, PIM) get their section added.
export function railPages(nav) {
  const pages = new Map();
  for (const el of nav?.querySelectorAll('a[data-view]') || []) {
    const view = el.dataset.view;
    if (!VIEW_RE.test(view)) continue;
    const section = sectionName(el.closest('.nav-group')?.querySelector('.nav-label')?.textContent);
    pages.set(view, { view, name: el.textContent.trim(), section, icon: el.querySelector('svg')?.outerHTML || '' });
  }
  const counts = {};
  for (const p of pages.values()) counts[p.name] = (counts[p.name] || 0) + 1;
  for (const p of pages.values()) p.label = counts[p.name] > 1 && p.section ? `${p.name} (${p.section})` : p.name;
  return pages;
}

export function favoritesBarHtml(favorites, pages, current) {
  const items = favorites.filter(v => pages.has(v)).map(v => {
    const p = pages.get(v);
    const here = v === current ? ' aria-current="page"' : '';
    return `<li class="fav-item"><a class="fav-link" href="#${esc(v)}" data-fav-view="${esc(v)}"${here} title="${esc(p.section ? `${p.section} · ${p.name}` : p.name)}">${p.icon}<span>${esc(p.label)}</span></a>`
      + `<button type="button" class="fav-remove" data-fav-remove="${esc(v)}" data-busy="none" title="Remove ${esc(p.label)} from favorites" aria-label="Remove ${esc(p.label)} from favorites">×</button></li>`;
  }).join('');
  if (items) return `<span class="fav-heading" aria-hidden="true">★ Favorites</span><ul class="fav-list">${items}</ul>`;
  return '<span class="fav-heading" aria-hidden="true">★ Favorites</span><span class="fav-empty">Select ☆ next to a page title to pin that page here.</span>';
}

const STAR = '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3.5l2.6 5.3 5.8.8-4.2 4.1 1 5.8-5.2-2.7-5.2 2.7 1-5.8-4.2-4.1 5.8-.8z"/></svg>';
const PANEL = '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16"/></svg>';

export function installFavorites(doc = document, { storage } = {}) {
  if (storage === undefined) { try { storage = doc.defaultView.localStorage; } catch { storage = null; } }
  const nav = doc.getElementById('nav');
  const view = doc.getElementById('view');
  const main = view?.parentElement;
  if (!nav || !view || !main) return null;
  const pages = railPages(nav);
  let favorites = readFavorites(storage).filter(v => pages.has(v));
  const save = (key, value) => { try { storage?.setItem(key, value); } catch { /* storage unavailable */ } };
  const currentView = () => nav.querySelector('a[aria-current="page"]')?.dataset.view || null;

  // The strip at the top of the page: Hide menu, then the favorites.
  const strip = doc.createElement('div'); strip.className = 'fav-strip';
  const hide = doc.createElement('button');
  hide.type = 'button'; hide.id = 'rail-hide'; hide.className = 'btn rail-hide';
  hide.setAttribute('aria-controls', 'rail');
  hide.innerHTML = `${PANEL}<span class="rail-hide-label"></span>`;
  const bar = doc.createElement('nav');
  bar.id = 'favorites-bar'; bar.className = 'favorites-bar'; bar.setAttribute('aria-label', 'Favorite pages');
  strip.append(hide, bar);
  main.insertBefore(strip, doc.getElementById('banners') || view);

  const setHidden = hidden => {
    doc.body.classList.toggle('rail-hidden', hidden);
    hide.setAttribute('aria-pressed', String(hidden));
    hide.setAttribute('aria-expanded', String(!hidden));
    hide.querySelector('.rail-hide-label').textContent = hidden ? 'Show menu' : 'Hide menu';
    hide.title = hidden ? 'Show the left menu' : 'Hide the left menu (your favorites stay in the bar at the top)';
  };
  hide.addEventListener('click', () => { const next = !doc.body.classList.contains('rail-hidden'); save(RAIL_HIDDEN_STORE, next ? '1' : '0'); setHidden(next); });

  // The star sits inside each page's first <h1> (some pages wrap it in a div), which every page draws afresh, so it is put back after each redraw.
  const star = doc.createElement('button');
  star.type = 'button'; star.id = 'favorite-toggle'; star.className = 'fav-star';
  star.innerHTML = STAR;
  function placeStar() {
    const h1 = view.querySelector('h1');
    const v = currentView();
    if (!h1 || !v || !pages.has(v)) { star.remove(); return; }
    if (star.parentElement !== h1) h1.append(star);
    const on = favorites.includes(v);
    const label = pages.get(v).label;
    star.setAttribute('aria-pressed', String(on));
    star.classList.toggle('is-on', on);
    star.title = on ? `Remove ${label} from favorites` : `Add ${label} to favorites`;
    star.setAttribute('aria-label', star.title);
  }
  function renderBar() { bar.innerHTML = favoritesBarHtml(favorites, pages, currentView()); }
  const update = next => { favorites = next; save(FAVORITES_STORE, JSON.stringify(favorites)); placeStar(); renderBar(); };
  star.addEventListener('click', () => { const v = currentView(); if (v) update(toggleFavorite(favorites, v)); star.focus(); });
  bar.addEventListener('click', e => {
    const remove = e.target.closest('[data-fav-remove]');
    if (remove) update(favorites.filter(x => x !== remove.dataset.favRemove));
    // Chips are plain #page links: the app's hashchange router opens the page.
  });
  const W = doc.defaultView;
  new W.MutationObserver(() => { placeStar(); renderBar(); }).observe(nav, { subtree: true, attributes: true, attributeFilter: ['aria-current'] });
  new W.MutationObserver(placeStar).observe(view, { childList: true, subtree: true });
  W.addEventListener('storage', e => {
    if (e.key === FAVORITES_STORE) { favorites = readFavorites(storage).filter(v => pages.has(v)); placeStar(); renderBar(); }
    if (e.key === RAIL_HIDDEN_STORE) setHidden(e.newValue === '1');
  });

  let hidden = false; try { hidden = storage?.getItem(RAIL_HIDDEN_STORE) === '1'; } catch { /* storage unavailable */ }
  setHidden(hidden);
  renderBar();
  placeStar();
  return { favorites: () => [...favorites], setHidden };
}
