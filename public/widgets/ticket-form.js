// Shared "File a ticket" form for every 360 app (Aaron, 2026-12-04: make the Feature requests form portable between
// the 360 projects; chose "Shared form served by r360"). r360 serves this module at /widgets/ticket-form.js and the
// host app imports it into its own page, so the person never leaves the app, signs in again, or elevates.
// The host keeps the token: it passes file(body), which posts to its own server, and its server calls r360
// POST /api/tickets with the person's delegated token (Tickets.Create). Styling comes from the host page's CSS:
// this module adds no inline style, so the host's CSP (style-src 'self') is unchanged. Class names start r360-ticket-.
export const WIDGET_VERSION = 1;
export const KINDS = [['feature', 'Feature request'], ['bug', 'Bug report']];
export const LIMITS = { title: 180, summary: 300, description: 3800, page: 120 };

const clip = (v, n) => String(v || '').slice(0, n);
export function readDraft(storage, key) {
  try {
    const d = JSON.parse(storage?.getItem(key) || 'null');
    if (!d || typeof d !== 'object') return null;
    return { kind: KINDS.some(([k]) => k === d.kind) ? d.kind : 'feature', title: clip(d.title, LIMITS.title), summary: clip(d.summary, LIMITS.summary), description: clip(d.description, LIMITS.description), page: clip(d.page, LIMITS.page) };
  } catch { return null; }
}
export function saveDraft(storage, key, d) { try { storage?.setItem(key, JSON.stringify(d)); } catch { /* private window: the form still works */ } }
export function clearDraft(storage, key) { try { storage?.removeItem(key); } catch { /* ignore */ } }

// Same rules r360 enforces on POST /api/tickets, checked first so the person gets the message without a round trip.
export function validate(t) {
  const bad = [];
  if (!KINDS.some(([k]) => k === t.kind)) bad.push('Choose Feature request or Bug report.');
  const title = String(t.title || '').trim(); const description = String(t.description || '').trim();
  if (title.length < 4 || title.length > LIMITS.title) bad.push(`Title must be 4 to ${LIMITS.title} characters.`);
  if (String(t.summary || '').trim().length > LIMITS.summary) bad.push(`Short description must be at most ${LIMITS.summary} characters.`);
  if (description.length < 10 || description.length > LIMITS.description) bad.push(`Details must be 10 to ${LIMITS.description} characters.`);
  return bad;
}

// status: filed | invalid | notConfigured | notConnected | unreachable | refused (anything else reads as a failure).
export function resultText(r) {
  const tone = r?.status === 'filed' ? 'ok' : ['invalid', 'notConfigured', 'notConnected'].includes(r?.status) ? 'warn' : 'bad';
  return { tone, text: String(r?.message || 'The ticket was not filed. What you typed is still here.') };
}

/**
 * Renders the form into root and returns { form, value }.
 * file(body) -> Promise<{ status, message, changeNumber?, r360Requests? }>; it should not throw, but a throw reads as unreachable.
 * pages: the host's menu pages for "Page it is about". draftKey: where the unsent draft is kept in storage.
 */
export function mountTicketForm({ root, appName = 'this app', file, pages = [], storage = globalThis.localStorage, draftKey, doc = globalThis.document, buttonClass = 'btn', noteClass = 'r360-ticket-note', onFiled = () => {} }) {
  if (!root || typeof file !== 'function' || !draftKey) throw new Error('mountTicketForm needs root, file and draftKey.');
  const el = (tag, props = {}, ...kids) => { const n = doc.createElement(tag); Object.assign(n, props); for (const k of kids) if (k != null) n.append(k); return n; };
  const draft = readDraft(storage, draftKey) || { kind: 'feature', title: '', summary: '', description: '', page: '' };
  let busy = false;
  const status = el('p', { className: noteClass, id: 'r360-ticket-status' });
  status.setAttribute('role', 'status');
  const kind = el('fieldset', { className: 'r360-ticket-kind' }, el('legend', { textContent: 'Type' }),
    ...KINDS.map(([v, label]) => el('label', {}, el('input', { type: 'radio', name: 'r360-ticket-kind', value: v, checked: draft.kind === v }), ` ${label}`)));
  const title = el('input', { type: 'text', id: 'r360-ticket-title', maxLength: LIMITS.title, value: draft.title, placeholder: 'For example: Export this table to CSV', required: true });
  const summary = el('input', { type: 'text', id: 'r360-ticket-summary', maxLength: LIMITS.summary, value: draft.summary, placeholder: 'One line on why it matters' });
  const description = el('textarea', { id: 'r360-ticket-details', rows: 7, maxLength: LIMITS.description, value: draft.description, placeholder: 'What should happen, or what went wrong and how to make it happen again.', required: true });
  const page = el('select', { id: 'r360-ticket-page' }, el('option', { value: '', textContent: 'Not about one page' }),
    ...[...new Set(pages.map(p => clip(p, LIMITS.page)).filter(Boolean))].map(p => el('option', { value: p, textContent: p, selected: p === draft.page })));
  const submit = el('button', { type: 'submit', className: buttonClass, id: 'r360-ticket-submit', textContent: 'File ticket' });
  const form = el('form', { className: 'r360-ticket-form', id: 'r360-ticket-form', noValidate: true }, kind,
    el('label', { htmlFor: 'r360-ticket-title' }, 'Title', title),
    el('label', { htmlFor: 'r360-ticket-summary' }, 'Short description (optional)', summary),
    el('label', { htmlFor: 'r360-ticket-details' }, 'Details', description),
    el('label', { htmlFor: 'r360-ticket-page' }, 'Page it is about', page),
    el('div', { className: 'r360-ticket-actions' }, submit), status);
  const value = () => ({ kind: form.querySelector('input[name="r360-ticket-kind"]:checked')?.value || 'feature', title: title.value, summary: summary.value, description: description.value, page: page.value });
  const show = (tone, text) => { status.className = `${noteClass} r360-ticket-${tone}`; status.textContent = text; };
  const keep = () => { saveDraft(storage, draftKey, value()); if (status.classList.contains('r360-ticket-warn')) show('', ''); };
  form.addEventListener('input', keep);
  form.addEventListener('change', keep);
  form.addEventListener('submit', async e => {
    e.preventDefault();
    if (busy) return;
    const problems = validate(value());
    if (problems.length) { show('warn', problems.join(' ')); return; }
    busy = true; submit.disabled = true; show('', 'Filing in r360...');
    let r;
    try { r = await file(value()); } catch (err) { r = { status: 'unreachable', message: `${err?.message || `${appName} did not answer.`} What you typed is still here.` }; }
    const m = resultText(r);
    show(m.tone, m.text);
    if (r?.status === 'filed') {
      clearDraft(storage, draftKey); title.value = ''; summary.value = ''; description.value = ''; page.value = '';
      if (/^https?:\/\//.test(r.r360Requests || '')) status.append(' ', el('a', { href: r.r360Requests, target: '_blank', rel: 'noopener', textContent: 'Open r360 Change requests' }));
      onFiled(r);
    }
    busy = false; submit.disabled = false;
  });
  root.replaceChildren(form);
  return { form, value, show };
}
