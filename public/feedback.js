// New hire > Feature requests (#feedback): any signed-in person files a feature request or bug report as an R360-CHG
// change request, with no role and no PIM activation (Aaron, 2026-12-04: add Entity 360's Feature requests page to every
// 360 app). It is for r360 itself, or for a 360 app that links here as #feedback/<app name> because it has no token for
// r360's API (Certificates 360, Federation 360, HeatMap 360). The form is the same shared module the other apps load.
import { mountTicketForm } from './widgets/ticket-form.js';

export const FEEDBACK_VIEW = 'feedback';
export const DRAFT_KEY = 'r360.feedback.draft';
export const OWN_APP = 'Remediation 360';

// The app the page opens on: the one named in the link if r360 knows it, else r360 itself.
export function pickApp(apps, wanted) {
  const w = String(wanted || '').trim().toLowerCase();
  return apps.find(a => a.toLowerCase() === w) || (apps.includes(OWN_APP) ? OWN_APP : apps[0]);
}

// What the shared form shows for r360's answer (or an error thrown by api()).
export function resultOf(r, origin) {
  if (r?.changeNumber) return { status: 'filed', message: `Filed ${r.changeNumber}.`, changeNumber: r.changeNumber, r360Requests: `${origin}/#requests` };
  return { status: 'unreachable', message: 'r360 did not return a change number. What you typed is still here.' };
}
export function failureOf(e) {
  if (e?.status === 400) return { status: 'invalid', message: e.message };
  if (e?.status === 503) return { status: 'notConfigured', message: `${e.message} What you typed is still here.` };
  return { status: 'unreachable', message: `${e?.message || 'r360 did not answer.'} What you typed is still here; try again.` };
}

// r360's own menu pages, for "Page it is about" when the ticket is about r360.
export function menuPages(doc) {
  const out = [];
  for (const g of doc.querySelectorAll('#nav .nav-group')) {
    const section = g.querySelector('.nav-label span')?.textContent.trim() || '';
    for (const a of g.querySelectorAll('a[data-view]')) out.push(section ? `${section} > ${a.textContent.trim()}` : a.textContent.trim());
  }
  return [...new Set(out.filter(Boolean))];
}

export function createFeedbackUi({ el, api, view, doc = globalThis.document, storage = globalThis.localStorage, origin = globalThis.location?.origin || '' }) {
  async function page(wanted) {
    const slot = el('div', { id: 'feedback-slot' }, el('p', { className: 'muted', textContent: 'Loading the ticket form...' }));
    const appSelect = el('select', { id: 'r360-ticket-app' });
    const appRow = el('label', { className: 'r360-ticket-app', htmlFor: 'r360-ticket-app' }, 'App it is about', appSelect);
    view().replaceChildren(
      el('h1', { textContent: 'Feature requests' }),
      el('p', { className: 'muted', textContent: 'Ask for a new feature or report a bug in r360 or another 360 app. Anyone signed in can file one: no r360 role and no PIM activation. It becomes an R360-CHG change request filed with your own sign-in, and what you type is kept in this browser until it is filed.' }),
      appRow, slot);
    let apps = [OWN_APP];
    try { const d = await api('/api/feedback/apps'); if (Array.isArray(d.apps) && d.apps.length) apps = d.apps.map(String); }
    catch { /* r360 itself answered the page, so offer r360 at least */ }
    appSelect.replaceChildren(...apps.map(a => el('option', { value: a, textContent: a })));
    appSelect.value = pickApp(apps, wanted);
    const mount = () => mountTicketForm({
      root: slot, appName: 'r360', doc, storage, draftKey: DRAFT_KEY, buttonClass: 'btn', noteClass: 'r360-ticket-note',
      pages: appSelect.value === OWN_APP ? menuPages(doc) : [],
      file: async body => { try { return resultOf(await api('/api/feedback/tickets', false, { method: 'POST', body: { ...body, app: appSelect.value } }), origin); } catch (e) { return failureOf(e); } },
    });
    appSelect.onchange = mount;
    mount();
  }
  return { page };
}
