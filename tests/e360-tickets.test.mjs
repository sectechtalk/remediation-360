// Entity 360 > Feature requests files an R360-CHG ticket here, with the person's own Entra token (scope Tickets.Create).
import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { generateKeyPairSync, createSign } from 'node:crypto';
import { createTokenVerifier } from '../server/ex360-snapshots.mjs';
import { createE360Tickets, TICKET_SCOPE, E360_CLIENT_ID, WIDGET_PATH, ticketSettings } from '../server/e360-tickets.mjs';
import { JSDOM } from 'jsdom';
import { createRequests, CHANGE_LABEL, validateAppTicket } from '../server/requests.mjs';
import { loadConfig } from '../server/config.mjs';
import { ENV } from './fixtures.mjs';

const TENANT = '11111111-1111-4111-8111-111111111111';
const WEB = '22222222-2222-4222-8222-222222222222';
const OID = '33333333-3333-4333-8333-333333333333';
const NOW = Date.parse('2026-12-04T06:00:00Z');
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', use: 'sig' };
const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
function token(claims = {}) {
  const body = { tid: TENANT, iss: `https://login.microsoftonline.com/${TENANT}/v2.0`, aud: `api://${WEB}`, scp: TICKET_SCOPE, oid: OID, preferred_username: 'aaron@contoso.com', name: 'Aaron', exp: NOW / 1000 + 600, ...claims };
  const input = `${b64({ alg: 'RS256', kid: 'k1', typ: 'JWT' })}.${b64(body)}`;
  return `${input}.${createSign('RSA-SHA256').update(input).sign(privateKey).toString('base64url')}`;
}
const verify = createTokenVerifier({ tenantId: TENANT, audiences: [`api://${WEB}`], fetcher: async () => ({ ok: true, json: async () => ({ keys: [jwk] }) }), now: () => NOW, scope: TICKET_SCOPE, app: 'Entity 360' });

function world(env = { R360_CHANGE_MAILBOX: 'changes@contoso.example' }, settings = ticketSettings({ R360_TICKET_APPS: '{"44444444-4444-4444-8444-444444444444":"Exchange 360"}' })) {
  const w = { events: [], issues: new Map(), next: 70 };
  const config = loadConfig({ ...ENV, ...env });
  const github = {
    createIssue: async ({ title, body, labels }) => { const n = w.next++; const i = { number: n, title, body, labels, url: `https://github.com/your-org/r360/issues/${n}`, githubRequestId: 'G1' }; w.issues.set(n, i); return i; },
    updateIssue: async ({ number, title, body }) => Object.assign(w.issues.get(number), { title, body }),
  };
  const requests = createRequests({ config, github, audit: { record: async e => { w.events.push(e); } }, mailbox: {}, llm: {}, now: () => NOW, log: { error() {} } });
  const app = express();
  app.use(createE360Tickets({ requests, verify, settings, log: { error() {} } }));
  w.serve = async fn => { const server = app.listen(0); try { return await fn(`http://127.0.0.1:${server.address().port}`); } finally { server.close(); } };
  w.post = async (body, auth = `Bearer ${token()}`, path = '/api/e360/tickets') => {
    const server = app.listen(0);
    try {
      const r = await fetch(`http://127.0.0.1:${server.address().port}${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json', ...(auth ? { Authorization: auth } : {}) }, body: JSON.stringify(body) });
      return { status: r.status, body: await r.json() };
    } finally { server.close(); }
  };
  return w;
}
const good = { kind: 'bug', title: 'Exchange tab text overlaps', summary: 'Role group text bleeds into the next cell', description: 'Long role group descriptions run into the next column.', page: 'Access > Exchange & Purview' };

test('a signed-in person files an R360-CHG ticket; it is audited and tracked like any change request', async () => {
  const w = world();
  const r = await w.post(good);
  assert.equal(r.status, 200);
  assert.equal(r.body.changeNumber, 'R360-CHG-70');
  const issue = w.issues.get(70);
  assert.deepEqual(issue.labels, [CHANGE_LABEL]);
  assert.equal(issue.title, '[R360-CHG-70] Entity 360 bug: Exchange tab text overlaps');
  assert.match(issue.body, /Opened by \| Aaron \(aaron@contoso\.com\) in Entity 360/);
  assert.match(issue.body, /Type: Bug report\nPage: Access &gt; Exchange & Purview\nShort description: Role group text bleeds into the next cell/);
  assert.match(issue.body, /Requesting organization \| Entity 360/);
  assert.deepEqual(w.events.map(e => e.result), ['intent', 'ok']);
  assert.equal(w.events[1].actorOid, OID);
});

test('no token, a wrong scope or another tenant: refused, nothing filed', async () => {
  const w = world();
  assert.equal((await w.post(good, '')).status, 401);
  const scope = await w.post(good, `Bearer ${token({ scp: 'Snapshots.ReadWrite' })}`);
  assert.equal(scope.status, 403); assert.match(scope.body.message, /Tickets\.Create.*Entity 360 app registration/);
  assert.equal((await w.post(good, `Bearer ${token({ tid: '44444444-4444-4444-8444-444444444444' })}`)).status, 403);
  assert.equal(w.issues.size, 0); assert.equal(w.events.length, 0);
});

test('bad input says what to fix; change requests off says so', async () => {
  const w = world();
  const bad = await w.post({ kind: 'idea', title: 'x', summary: 'y'.repeat(301), description: 'short' });
  assert.equal(bad.status, 400); assert.match(bad.body.message, /Type must be feature or bug.*Title must be 4 to 180.*Short description must be at most 300.*Details must be 10/);
  const off = await world({}).post(good);
  assert.equal(off.status, 503); assert.match(off.body.message, /Change requests are off/);
  assert.deepEqual(validateAppTicket(good).kind, 'bug');
});

test('mounted before the browser sign-in, with its own scope', async () => {
  const { readFileSync } = await import('node:fs');
  const src = readFileSync(new URL('../server/app.mjs', import.meta.url), 'utf8');
  assert.ok(src.indexOf('createE360Tickets({') < src.indexOf("app.get('/auth/signin'"));
  assert.match(src, /scope: TICKET_SCOPE, app: 'the calling app'/);
});

test('POST /api/tickets names the app from the token\'s client ID; an app that is not set up is refused', async () => {
  const w = world();
  const e3 = await w.post(good, `Bearer ${token({ azp: E360_CLIENT_ID })}`, '/api/tickets');
  assert.equal(e3.status, 200); assert.equal(e3.body.app, 'Entity 360');
  assert.match(w.issues.get(70).title, /^\[R360-CHG-70\] Entity 360 bug: /);
  const ex = await w.post({ ...good, kind: 'feature' }, `Bearer ${token({ azp: '44444444-4444-4444-8444-444444444444' })}`, '/api/tickets');
  assert.equal(ex.body.app, 'Exchange 360'); assert.match(w.issues.get(71).title, /Exchange 360 feature: /);
  const other = await w.post(good, `Bearer ${token({ azp: '55555555-5555-4555-8555-555555555555' })}`, '/api/tickets');
  assert.equal(other.status, 403); assert.match(other.body.message, /R360_TICKET_APPS/);
  assert.equal(w.issues.size, 2);
  assert.throws(() => ticketSettings({ R360_TICKET_APPS: '{"not-a-guid":"X"}' }), /bad entry/);
  assert.throws(() => ticketSettings({ R360_WIDGET_ORIGINS: 'http://localhost:3600/path' }), /bad origin/);
});

test('the shared form is served with CORS for the allowed app origins only', async () => {
  const w = world();
  await w.serve(async base => {
    const ok = await fetch(base + WIDGET_PATH, { headers: { Origin: 'http://localhost:3600' } });
    assert.equal(ok.status, 200); assert.match(ok.headers.get('content-type'), /javascript/);
    assert.equal(ok.headers.get('access-control-allow-origin'), 'http://localhost:3600');
    assert.match(await ok.text(), /export function mountTicketForm/);
    const no = await fetch(base + WIDGET_PATH, { headers: { Origin: 'https://evil.example' } });
    assert.equal(no.headers.get('access-control-allow-origin'), null);
  });
});

test('the shared form: checks first, keeps the draft, clears a warning on typing, and resets once filed', async () => {
  const dom = new JSDOM('<div id="root"></div>');
  const { document } = dom.window;
  const { mountTicketForm, readDraft } = await import('../public/widgets/ticket-form.js');
  const m = new Map(); const storage = { getItem: k => m.get(k) ?? null, setItem: (k, v) => m.set(k, v), removeItem: k => m.delete(k) };
  const sent = [];
  const ui = mountTicketForm({ root: document.getElementById('root'), appName: 'Entity 360', doc: document, storage, draftKey: 'e360.feedback.draft', pages: ['NEW HIRE > Start here', 'NEW HIRE > Start here'], file: async b => { sent.push(b); return { status: 'filed', message: 'Filed R360-CHG-9.', r360Requests: 'http://localhost:3660/#requests' }; } });
  assert.deepEqual([...document.querySelectorAll('form > label')].map(l => l.firstChild.textContent), ['Title', 'Short description (optional)', 'Details', 'Page it is about']);
  assert.equal(document.querySelectorAll('#r360-ticket-page option').length, 2);
  const submit = () => ui.form.dispatchEvent(new dom.window.Event('submit', { cancelable: true }));
  submit();
  assert.match(document.getElementById('r360-ticket-status').textContent, /Title must be 4 to 180/);
  assert.equal(sent.length, 0);
  const title = document.getElementById('r360-ticket-title');
  title.value = 'First bug report'; ui.form.dispatchEvent(new dom.window.Event('input'));
  assert.equal(document.getElementById('r360-ticket-status').textContent, '');
  assert.equal(readDraft(storage, 'e360.feedback.draft').title, 'First bug report');
  document.getElementById('r360-ticket-details').value = 'Steps to make it happen again.';
  submit(); await new Promise(r => setTimeout(r, 0));
  assert.equal(sent[0].title, 'First bug report');
  assert.match(document.getElementById('r360-ticket-status').textContent, /Filed R360-CHG-9\. Open r360 Change requests/);
  assert.equal(readDraft(storage, 'e360.feedback.draft'), null);
  assert.equal(title.value, '');
});

// r360's own Feature requests page (#feedback): files with the r360 session, for r360 or a linked 360 app.
import { fileOwnTicket, ticketAppNames, OWN_APP, LINKED_APPS } from '../server/e360-tickets.mjs';
import { createFeedbackUi, pickApp, failureOf, resultOf } from '../public/feedback.js';

test('the #feedback page offers r360 first, then token apps, then the linked apps; the app named in a link is chosen', () => {
  const apps = ticketAppNames(ticketSettings({ R360_TICKET_APPS: '{"44444444-4444-4444-8444-444444444444":"Exchange 360"}' }));
  assert.deepEqual(apps, [OWN_APP, 'Entity 360', 'Exchange 360', ...LINKED_APPS]);
  assert.equal(pickApp(apps, 'certificates 360'), 'Certificates 360');
  assert.equal(pickApp(apps, 'Active Directory 360'), 'Active Directory 360');
  assert.equal(pickApp(apps, 'Not an app'), OWN_APP);
  assert.equal(failureOf({ status: 400, message: 'Title must be 4 to 180 characters.' }).status, 'invalid');
  assert.equal(failureOf({ status: 503, message: 'Change requests are off.' }).status, 'notConfigured');
  assert.equal(failureOf(new Error('The request timed out. Try again.')).status, 'unreachable');
  assert.deepEqual(resultOf({ changeNumber: 'R360-CHG-80' }, 'http://localhost:3660'), { status: 'filed', message: 'Filed R360-CHG-80.', changeNumber: 'R360-CHG-80', r360Requests: 'http://localhost:3660/#requests' });
});

test('a signed-in r360 user files for r360 or a linked app with no role; an unknown app is refused before anything is filed', async () => {
  const w = world();
  const config = loadConfig({ ...ENV, R360_CHANGE_MAILBOX: 'changes@contoso.example' });
  const github = { createIssue: async ({ title, body, labels }) => { const n = w.next++; const i = { number: n, title, body, labels, url: `https://github.com/x/${n}` }; w.issues.set(n, i); return i; }, updateIssue: async ({ number, title, body }) => Object.assign(w.issues.get(number), { title, body }) };
  const requests = createRequests({ config, github, audit: { record: async e => { w.events.push(e); } }, mailbox: {}, llm: {}, now: () => NOW, log: { error() {} } });
  const user = { oid: OID, upn: 'pat@contoso.com', name: 'Pat' };
  const apps = ticketAppNames(ticketSettings({}));
  const own = await fileOwnTicket(requests, user, good, apps);
  assert.equal(own.app, 'Remediation 360');
  assert.equal(w.issues.get(own.number).title, `[R360-CHG-${own.number}] Remediation 360 bug: Exchange tab text overlaps`);
  const linked = await fileOwnTicket(requests, user, { ...good, app: 'Certificates 360' }, apps);
  assert.match(w.issues.get(linked.number).body, /Opened by \| Pat \(pat@contoso\.com\) in Remediation 360/);
  assert.match(w.issues.get(linked.number).title, /Certificates 360 bug:/);
  await assert.rejects(fileOwnTicket(requests, user, { ...good, app: 'Evil 360' }, apps), e => e.status === 400 && e.expose && /Choose which app/.test(e.message));
  assert.equal(w.issues.size, 2);
});

test('#feedback/<app> draws the shared form with that app chosen and posts the ticket with the app name', async () => {
  const dom = new JSDOM('<div id="nav"><div class="nav-group"><button class="nav-label"><span>New hire</span></button><a data-view="overview">Overview</a></div></div><main id="view"></main>', { url: 'http://localhost:3660/' });
  const { document } = dom.window;
  const el = (tag, props = {}, ...kids) => { const e = Object.assign(document.createElement(tag), props); e.append(...kids.filter(k => k != null)); return e; };
  const store = new Map(); const storage = { getItem: k => store.get(k) ?? null, setItem: (k, v) => store.set(k, v), removeItem: k => store.delete(k) };
  const posted = [];
  const api = async (path, refresh, init) => { if (path === '/api/feedback/apps') return { apps: ticketAppNames(ticketSettings({})) }; posted.push(init.body); return { ok: true, changeNumber: 'R360-CHG-81' }; };
  const ui = createFeedbackUi({ el, api, view: () => document.getElementById('view'), doc: document, storage, origin: 'http://localhost:3660' });
  await ui.page('HeatMap 360');
  assert.equal(document.getElementById('r360-ticket-app').value, 'HeatMap 360');
  assert.ok(document.getElementById('r360-ticket-form'));
  document.getElementById('r360-ticket-title').value = 'Show patch age';
  document.getElementById('r360-ticket-details').value = 'Add a column with days since the last patch.';
  document.getElementById('r360-ticket-form').dispatchEvent(new dom.window.Event('submit', { cancelable: true }));
  await new Promise(r => setTimeout(r, 10));
  assert.equal(posted[0].app, 'HeatMap 360');
  assert.match(document.getElementById('r360-ticket-status').textContent, /Filed R360-CHG-81/);
});
