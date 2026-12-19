// Favorite pages and the Hide menu button (public/favorites.js): the same feature as Entity 360.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { JSDOM } from 'jsdom';
import { readFavorites, toggleFavorite, favoritesBarHtml, railPages, FAVORITES_STORE } from '../public/favorites.js';

const html = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
const store = value => ({ getItem: k => (k === FAVORITES_STORE ? value : null) });
const tick = () => new Promise(r => setTimeout(r, 0));

test('readFavorites keeps unique page ids and survives junk or blocked storage', () => {
  assert.deepEqual(readFavorites(store('["fleet","audit","fleet"]')), ['fleet', 'audit']);
  assert.deepEqual(readFavorites(store('["ok", 3, "<x>"]')), ['ok']);
  assert.deepEqual(readFavorites(store('{bad')), []);
  assert.deepEqual(readFavorites(null), []);
  assert.deepEqual(readFavorites({ getItem() { throw new Error('blocked'); } }), []);
});

test('toggleFavorite adds at the end and removes again', () => {
  assert.deepEqual(toggleFavorite(['a'], 'b'), ['a', 'b']);
  assert.deepEqual(toggleFavorite(['a', 'b'], 'a'), ['b']);
});

test('railPages reads every r360 page with its section; the bar links pages, marks the current one and hints when empty', () => {
  const { document } = new JSDOM(html).window;
  const pages = railPages(document.getElementById('nav'));
  assert.equal(pages.size, 22);
  assert.deepEqual(pages.get('fleet'), { view: 'fleet', name: 'Fleet', section: 'Roll out', icon: '', label: 'Fleet' });
  const out = favoritesBarHtml(['fleet', 'gone', 'audit'], pages, 'audit');
  assert.match(out, /href="#fleet" data-fav-view="fleet" title="Roll out · Fleet"><span>Fleet<\/span>/);
  assert.match(out, /href="#audit" data-fav-view="audit" aria-current="page"/);
  assert.doesNotMatch(out, /gone/);
  assert.match(favoritesBarHtml([], pages, null), /Select ☆ next to a page title/);
});

test('page: the star rides each redrawn <h1>, pins pages to the bar, and Hide menu is remembered', async () => {
  const dom = new JSDOM(html, { url: 'http://localhost:3660/#fleet' });
  const { window } = dom; const { document } = window;
  globalThis.MutationObserver ??= window.MutationObserver;
  const { installFavorites } = await import('../public/favorites.js');
  const saved = {};
  const storage = { getItem: k => saved[k] ?? null, setItem: (k, v) => { saved[k] = v; } };
  const view = document.getElementById('view');
  const go = (v, title) => {
    document.querySelectorAll('#nav a').forEach(a => { if (a.dataset.view === v) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); });
    view.replaceChildren(Object.assign(document.createElement('h1'), { textContent: title }));
  };
  installFavorites(document, { storage });
  go('fleet', 'Fleet'); await tick();
  const star = () => document.querySelector('#view h1 > #favorite-toggle');
  assert.ok(star(), 'star sits in the page title');
  assert.equal(star().getAttribute('aria-pressed'), 'false');
  star().click();
  assert.equal(saved[FAVORITES_STORE], '["fleet"]');
  assert.equal(star().getAttribute('aria-pressed'), 'true');
  go('audit', 'Audit'); await tick();
  assert.equal(star().getAttribute('aria-pressed'), 'false', 'star follows the page after a redraw');
  star().click();
  // New hire pages wrap the title: <div class="guide"><h1>
  view.replaceChildren(Object.assign(document.createElement('div'), { className: 'guide' }));
  view.firstChild.append(Object.assign(document.createElement('h1'), { textContent: 'Audit again' })); await tick();
  assert.ok(document.querySelector('#view .guide > h1 > #favorite-toggle'), 'star finds a wrapped title too');
  assert.deepEqual([...document.querySelectorAll('#favorites-bar [data-fav-view]')].map(a => a.dataset.favView), ['fleet', 'audit']);
  assert.equal(document.querySelector('#favorites-bar [aria-current="page"]').dataset.favView, 'audit');
  document.querySelector('#favorites-bar [data-fav-remove="fleet"]').click();
  assert.equal(saved[FAVORITES_STORE], '["audit"]');

  const hide = document.getElementById('rail-hide');
  assert.equal(hide.textContent, 'Hide menu');
  hide.click();
  assert.ok(document.body.classList.contains('rail-hidden'));
  assert.equal(hide.textContent, 'Show menu');
  assert.equal(saved['r360.rail.hidden'], '1');
  hide.click();
  assert.equal(saved['r360.rail.hidden'], '0');
});

test('CSS: hiding the menu drops the rail column on wider screens only; phone keeps the Menu drawer', () => {
  const css = readFileSync(new URL('../public/style.css', import.meta.url), 'utf8');
  assert.match(css, /@media \(min-width: 681px\) \{ body\.rail-hidden \.shell \{ grid-template-columns: minmax\(0, 1fr\); \} body\.rail-hidden \.rail \{ display: none; \} \}/);
  assert.match(css, /@media \(max-width: 680px\) \{ \.rail-hide, \.fav-heading \{ display: none; \}/);
});
