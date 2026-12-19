import test from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../server/app.mjs';
import { SessionStore, SESSION_COOKIE } from '../server/auth.mjs';
import { loadConfig } from '../server/config.mjs';
import { createGroupRequests, createBody, foldGroups, checkSpec, retrying, issueBody, createGroupWriter, GROUP_GRAPH_SCOPES, GRAPH } from '../server/groups.mjs';
import { createExchangeRunner } from '../server/exchange-groups.mjs';
import { buildSpec, cleanSpec } from '../public/widgets/group-builder.js';
import { ENV } from './fixtures.mjs';

// Group requests: the decision tree's spec, filed from Entity 360 or r360, approved by a groupApprover, made as the approver.
const AARON = { oid: '94540000-0000-4000-8000-0000000000c3', upn: 'admin@contoso.com' };
const USER1 = { oid: '0d000000-0000-4000-8000-0000000000c4', upn: 'user1@contoso.com' };
const EXCH = '29232cdf-9323-42fd-ade2-1d097af3e4de';
const base = { owners: 'one@contoso.com two@contoso.com', reason: 'Needed for the finance close process' };
const spec = (answers, d) => cleanSpec(buildSpec(answers, { ...base, ...d }));
const SG = () => spec({ privileged: 'no', mail: 'no', resources: 'cloud' }, { name: 'SG-Finance', members: 'm1@contoso.com' });
const PIM = () => spec({ privileged: 'yes', holds: 'entraRole' }, { name: 'PIM-Exchange-Admins', roleId: EXCH, members: 'm1@contoso.com m2@contoso.com' });
const M365 = () => spec({ privileged: 'no', mail: 'yes', m365: ['teams', 'planner'], external: 'external' }, { name: 'M365-Project-X' });
const DL = () => spec({ privileged: 'no', mail: 'yes', m365: [], mailResources: 'no', external: 'internal' }, { name: 'DL-Vendors', members: 'm1@contoso.com' });
const AD = () => spec({ privileged: 'no', mail: 'no', resources: 'onprem' }, { name: 'AD-Finance', ou: 'OU=Groups,DC=sec,DC=local' });

function world({ fourEyes = 'testing' } = {}) {
  const w = { t: Date.parse('2026-12-12T21:00:00Z'), seq: 0, events: [], calls: [], issues: [], comments: [], closed: [] };
  w.config = loadConfig({ ...ENV, R360_FOUR_EYES: fourEyes });
  w.audit = {
    record: async e => { if (w.auditDown) throw new Error('down'); w.events.push({ ...e, detail: e.detail ? JSON.stringify(e.detail) : undefined, at: new Date(w.t + (++w.seq) * 1000).toISOString() }); return e; },
    list: async ({ actions } = {}) => ({ rows: w.events.filter(e => !actions || actions.includes(e.action)).reverse() }),
  };
  w.github = {
    createIssue: async b => { if (w.githubDown) throw new Error('GitHub 502'); w.issues.push(b); return { number: 400 + w.issues.length, url: `https://github.com/o/r/issues/${400 + w.issues.length}` }; },
    updateIssue: async b => { w.issues.push({ update: b }); return {}; },
    commentOnIssue: async b => { w.comments.push(b); return {}; },
    closeIssue: async b => { w.closed.push(b); return {}; },
  };
  w.users = new Set(['one@contoso.com', 'two@contoso.com', 'm1@contoso.com', 'm2@contoso.com']);
  w.existing = [];
  w.pimNotReady = 0;
  const id = upn => `id-${upn.split('@')[0]}`;
  w.entra = {
    user: async (t, upn) => { w.calls.push(['user', t, upn]); if (!w.users.has(upn)) throw Object.assign(new Error('Graph 404 Request_ResourceNotFound'), { status: 404 }); return { id: id(upn) }; },
    groupsNamed: async (t, name, nick) => { w.calls.push(['named', t, name, nick]); return w.existing.filter(g => g.displayName === name); },
    create: async (t, body) => { w.calls.push(['create', t, body]); w.created = body; return { id: 'g-1' }; },
    patch: async (t, gid, body) => { w.calls.push(['patch', t, gid, body]); },
    team: async (t, gid) => { w.calls.push(['team', t, gid]); if (w.teamNotReady-- > 0) throw Object.assign(new Error('Graph 404 NotFound'), { status: 404 }); return { status: 202 }; },
    assignRole: async (t, gid, role) => { w.calls.push(['role', t, gid, role]); },
    policyId: async (t, gid) => { w.calls.push(['policy', t, gid]); if (w.pimNotReady-- > 0) throw Object.assign(new Error('PIM has no policy'), { status: 404 }); return 'pol-1'; },
    patchRule: async (t, pid, rule) => { w.calls.push(['rule', t, pid, rule.id]); },
    schedule: async (t, kind, body) => { w.calls.push(['schedule', t, kind, body.accessId, body.principalId]); },
    get: async (t, gid) => { w.calls.push(['get', t, gid]); return { id: gid, displayName: w.created?.displayName || 'DL-Vendors', groupTypes: w.created?.groupTypes || [], isAssignableToRole: w.created?.isAssignableToRole === true, mail: w.created?.mailEnabled ? 'x@contoso.com' : '' }; },
    findSynced: async (t, name) => { w.calls.push(['synced', t, name]); return w.synced ? [{ id: 'ad-1', displayName: name, onPremisesSyncEnabled: true }] : []; },
  };
  w.exchange = { create: async (token, s, upn) => { w.calls.push(['exo', token, s.name, upn]); if (w.exoFails) throw new Error('Exchange Online refused: denied'); return { id: 'e0000000-0000-4000-8000-000000000001', mail: 'dl-vendors@contoso.com' }; } };
  return w;
}
const gr = w => createGroupRequests({ config: w.config, audit: w.audit, github: w.github, entra: w.entra, exchange: w.exchange, now: () => w.t, log: { error() {} }, sleep: async () => {}, waitMs: 1 });
const tokens = { graphToken: async () => 'GT', exoToken: async () => 'XT' };
const acts = w => w.events.map(e => e.action);
const VIA = { via: 'Entity 360' };

test('checkSpec runs the shared rules and keeps only known fields', () => {
  assert.equal(checkSpec({ spec: { ...SG(), extra: 1 } }).extra, undefined);
  assert.throws(() => checkSpec({ spec: { ...SG(), name: 'x' } }), /Name/);
  assert.throws(() => checkSpec({}), /group type|another version/);
});

test('file: audited first, an R360-CHG issue carries the PowerShell, the request waits for approval', async () => {
  const w = world();
  const r = await gr(w).file(USER1, { spec: SG() }, VIA);
  assert.match(r.id, /^GRP-[0-9a-f]{8}$/);
  assert.equal(r.changeNumber, 'R360-CHG-401');
  assert.deepEqual(acts(w), ['group.requested', 'group.step']);
  assert.equal(w.issues[0].labels[0], 'r360-change');
  assert.match(w.issues[1].update.title, /^\[R360-CHG-401\] Create Security group: SG-Finance/);
  assert.match(w.issues[1].update.body, /```powershell\n# R360-CHG-401: create Security group SG-Finance/);
  const [g] = (await gr(w).list(USER1, [])).items;
  assert.equal(g.state, 'pending'); assert.equal(g.changeNumber, 'R360-CHG-401'); assert.equal(g.via, 'Entity 360');
  assert.match(g.powershell, /New-|POST/); assert.ok(g.about.length >= 2);
  await assert.rejects(gr(w).file(USER1, { spec: SG() }, VIA), /already asks for a group named SG-Finance/);
  assert.equal((await gr(w).mine(USER1)).items.length, 1);
  assert.equal((await gr(w).mine(AARON)).items.length, 0);
});

test('file still records the request when GitHub is down, and refuses when the audit trail is down', async () => {
  const w = world();
  w.githubDown = true;
  const r = await gr(w).file(USER1, { spec: SG() }, VIA);
  assert.equal(r.changeNumber, '');
  assert.match(r.message, /could not be filed/);
  w.auditDown = true;
  await assert.rejects(gr(w).file(USER1, { spec: DL() }, VIA), /audit trail is unavailable/);
});

test('approve: only groupApprover/admin; enforced four-eyes refuses the requester; testing allows and records it', async () => {
  const w = world({ fourEyes: 'enforced' });
  const { id } = await gr(w).file(AARON, { spec: SG() }, VIA);
  await assert.rejects(gr(w).approve(USER1, ['author'], id, tokens), /groupApprover/);
  await assert.rejects(gr(w).approve(AARON, ['admin'], id, tokens), /different approver/);
  assert.equal(acts(w).at(-1), 'group.denied');
  const t = world({ fourEyes: 'testing' });
  const a = await gr(t).file(AARON, { spec: SG() }, VIA);
  const r = await gr(t).approve(AARON, ['admin'], a.id, tokens);
  assert.equal(r.state, 'running');
  await gr(t).idle();
  assert.equal(t.events.find(e => e.action === 'group.approved').selfApproved, true);
});

test('security group: check, create with owners and members bound, read back, close the issue; every call uses the approver token', async () => {
  const w = world();
  const g = gr(w);
  const { id } = await g.file(USER1, { spec: SG() }, VIA);
  await g.approve(AARON, ['groupApprover'], id, tokens);
  await g.idle();
  const [item] = (await g.list(AARON, ['groupApprover'])).items;
  assert.equal(item.state, 'done', JSON.stringify(item.steps));
  assert.deepEqual(item.steps.map(s => `${s.step}:${s.result}`), ['check:ok', 'create:ok', 'verify:ok']);
  assert.equal(item.groupId, 'g-1');
  assert.deepEqual(w.created['owners@odata.bind'], [`${GRAPH}/users/id-one`, `${GRAPH}/users/id-two`]);
  assert.deepEqual(w.created['members@odata.bind'], [`${GRAPH}/users/id-m1`]);
  assert.equal(w.created.securityEnabled, true); assert.equal(w.created.mailEnabled, false);
  assert.ok(w.calls.every(c => c[1] === 'GT'));
  assert.equal(w.closed[0].number, 401); assert.match(w.closed[0].comment, /Created/);
});

test('the pre-check stops everything when a person is missing or the name is taken', async () => {
  const w = world();
  w.users.delete('two@contoso.com');
  w.existing = [{ displayName: 'SG-Finance' }];
  const g = gr(w);
  const { id } = await g.file(USER1, { spec: SG() }, VIA);
  await g.approve(AARON, ['admin'], id, tokens);
  await g.idle();
  const [item] = (await g.list(AARON, ['admin'])).items;
  assert.equal(item.state, 'failed');
  assert.match(item.steps[0].text, /two@contoso.com/);
  assert.match(item.steps[0].text, /already uses this name/);
  assert.ok(!w.calls.some(c => c[0] === 'create'), 'nothing was made');
});

test('PIM group: role-assignable, holds the role, policy rules with owner approvers, members eligible, retries while PIM catches up', async () => {
  const w = world();
  w.pimNotReady = 2;
  const g = gr(w);
  const { id } = await g.file(USER1, { spec: PIM() }, VIA);
  await g.approve(AARON, ['admin'], id, tokens);
  await g.idle();
  const [item] = (await g.list(AARON, ['admin'])).items;
  assert.equal(item.state, 'done', JSON.stringify(item.steps));
  assert.deepEqual(item.steps.map(s => s.step), ['check', 'create', 'role', 'pim-policy', 'pim-members', 'verify']);
  assert.equal(w.created.isAssignableToRole, true);
  assert.equal(w.created['members@odata.bind'], undefined, 'PIM members are eligible, not direct');
  assert.deepEqual(w.calls.find(c => c[0] === 'role').slice(2), ['g-1', EXCH]);
  assert.deepEqual(w.calls.filter(c => c[0] === 'rule').map(c => c[3]), ['Expiration_EndUser_Assignment', 'Enablement_EndUser_Assignment', 'Approval_EndUser_Assignment', 'Expiration_Admin_Eligibility']);
  assert.deepEqual(w.calls.filter(c => c[0] === 'schedule').map(c => c.slice(2)), [['eligible', 'member', 'id-m1'], ['eligible', 'member', 'id-m2']]);
  assert.equal(w.calls.filter(c => c[0] === 'policy').length, 3, 'two 404s, then the policy');
});

test('Microsoft 365 group: Unified, outside senders allowed, a Team added after Teams catches up', async () => {
  const w = world();
  w.teamNotReady = 1;
  const g = gr(w);
  const { id } = await g.file(USER1, { spec: M365() }, VIA);
  await g.approve(AARON, ['admin'], id, tokens);
  await g.idle();
  const [item] = (await g.list(AARON, ['admin'])).items;
  assert.equal(item.state, 'done', JSON.stringify(item.steps));
  assert.deepEqual(w.created.groupTypes, ['Unified']);
  assert.deepEqual(w.calls.find(c => c[0] === 'patch')[3], { allowExternalSenders: true });
  assert.equal(w.calls.filter(c => c[0] === 'team').length, 2);
});

test('distribution list: made by Exchange Online with the approver\'s Exchange token; a refusal fails the request', async () => {
  const w = world();
  const g = gr(w);
  const { id } = await g.file(USER1, { spec: DL() }, VIA);
  await g.approve(AARON, ['admin'], id, tokens);
  await g.idle();
  const [item] = (await g.list(AARON, ['admin'])).items;
  assert.equal(item.state, 'done', JSON.stringify(item.steps));
  assert.deepEqual(w.calls.find(c => c[0] === 'exo'), ['exo', 'XT', 'DL-Vendors', 'admin@contoso.com']);
  assert.ok(!w.calls.some(c => c[0] === 'create'));
  const f = world();
  f.exoFails = true;
  const g2 = gr(f);
  const r = await g2.file(USER1, { spec: DL() }, VIA);
  await g2.approve(AARON, ['admin'], r.id, tokens);
  await g2.idle();
  assert.equal((await g2.list(AARON, ['admin'])).items[0].state, 'failed');
});

test('AD group: approval hands off to a domain admin; Confirm synced completes it once Entra has the synced group', async () => {
  const w = world();
  const g = gr(w);
  const { id } = await g.file(USER1, { spec: AD() }, VIA);
  const r = await g.approve(AARON, ['admin'], id, tokens);
  assert.equal(r.state, 'handoff');
  assert.ok(!w.calls.some(c => c[0] === 'create'));
  await assert.rejects(g.confirmSynced(AARON, ['admin'], id, tokens), /No synced group named AD-Finance/);
  w.synced = true;
  assert.equal((await g.confirmSynced(AARON, ['admin'], id, tokens)).state, 'done');
  assert.equal((await g.list(AARON, ['admin'])).items[0].state, 'done');
});

test('reject needs a reason; cancel is the requester\'s or an approver\'s; a run left behind by a restart reads as interrupted', async () => {
  const w = world();
  const g = gr(w);
  const a = await g.file(USER1, { spec: SG() }, VIA);
  await assert.rejects(g.reject(AARON, ['admin'], a.id, { reason: '' }), /Say why/);
  assert.equal((await g.reject(AARON, ['admin'], a.id, { reason: 'Use the existing SG-Fin group' })).state, 'rejected');
  const b = await g.file(USER1, { spec: DL() }, VIA);
  await assert.rejects(g.cancel({ oid: 'x', upn: 'x@contoso.com' }, [], b.id, {}), /requester or a group approver/);
  assert.equal((await g.cancel(USER1, [], b.id, {})).state, 'cancelled');
  const rows = [
    { action: 'group.requested', requestId: 'GRP-0000000a', actorOid: 'a', at: '2026-12-12T10:00:00Z', detail: JSON.stringify({ spec: SG(), via: 'Entity 360' }) },
    { action: 'group.approved', requestId: 'GRP-0000000a', actorOid: 'b', at: '2026-12-12T10:05:00Z' },
  ];
  assert.equal(foldGroups(rows, { now: Date.parse('2026-12-12T11:00:00Z') })[0].state, 'interrupted');
  rows[0].detail = JSON.stringify({ spec: { ...SG(), name: 'x' } });
  assert.equal(foldGroups(rows).length, 0, 'an invalid stored spec is never shown or run');
});

test('createBody and retrying', async () => {
  const pim = PIM();
  pim.pim.ownersEligible = true;
  assert.equal(createBody(pim, ['o'], ['m'])['owners@odata.bind'], undefined, 'eligible owners are not bound as standing owners');
  let n = 0;
  assert.equal(await retrying(async () => { if (n++ < 2) throw Object.assign(new Error('x'), { status: 404 }); return 'ok'; }, { sleep: async () => {}, waitMs: 1 }), 'ok');
  await assert.rejects(retrying(async () => { throw Object.assign(new Error('denied'), { status: 403 }); }, { sleep: async () => {} }), /denied/);
  assert.match(issueBody({ id: 'GRP-1', via: 'Entity 360', requesterUpn: 'a@contoso.com', requesterOid: 'a', spec: SG() }, { number: 7 }), /<!-- r360:request/);
  assert.ok(GROUP_GRAPH_SCOPES.includes('https://graph.microsoft.com/PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup'));
});

test('createGroupWriter: OData quotes doubled in the name check; 403 says what to fix', async () => {
  const urls = [];
  const fetcher = async (url, init) => { urls.push([init.method, url]); if (url.includes('/groups/bad')) return new Response(JSON.stringify({ error: { code: 'Authorization_RequestDenied', message: 'Insufficient privileges' } }), { status: 403 }); return new Response(JSON.stringify({ value: [] }), { status: 200 }); };
  const e = createGroupWriter({ fetcher });
  await e.groupsNamed('T', "Bob's group", 'Bobs');
  assert.match(decodeURIComponent(urls[0][1]), /displayName eq 'Bob''s group'/);
  await assert.rejects(e.get('T', 'bad'), /Set-R360GroupRequests/);
});

test('Exchange runner: spec on stdin, token only in the child environment, JSON answer parsed, no PowerShell is a clear error', async () => {
  const { EventEmitter } = await import('node:events');
  const { PassThrough } = await import('node:stream');
  let seen;
  const fake = answer => (cmd, args, opts) => {
    const c = new EventEmitter(); c.stdout = new PassThrough(); c.stderr = new PassThrough(); c.kill = () => {};
    let input = '';
    c.stdin = new PassThrough(); c.stdin.on('data', d => { input += d; }); c.stdin.on('finish', () => { seen = { cmd, args, env: opts.env, input }; c.stdout.end(answer); setImmediate(() => c.emit('close', 0)); });
    return c;
  };
  const ok = createExchangeRunner({ spawn: fake('WARNING: x\n{"ok":true,"id":"E0000000-0000-4000-8000-000000000001","mail":"dl@contoso.com"}\n'), env: { PATH: '/bin', SECRET: 'no' } });
  const r = await ok.create('XT', DL(), 'admin@contoso.com');
  assert.deepEqual(r, { id: 'e0000000-0000-4000-8000-000000000001', mail: 'dl@contoso.com' });
  assert.equal(seen.env.R360_EXO_TOKEN, 'XT');
  assert.equal(seen.env.SECRET, undefined, 'the child gets a minimal environment');
  assert.ok(!seen.args.join(' ').includes('XT'), 'the token is never on the command line');
  assert.equal(JSON.parse(seen.input).name, 'DL-Vendors');
  const bad = createExchangeRunner({ spawn: fake('{"ok":false,"error":"Access denied"}') });
  await assert.rejects(bad.create('XT', DL(), 'a@contoso.com'), /Exchange Recipient Administrator/);
  const none = createExchangeRunner({ spawn: () => { const c = new EventEmitter(); c.stdout = new PassThrough(); c.stderr = new PassThrough(); c.stdin = new PassThrough(); setImmediate(() => c.emit('error', Object.assign(new Error('spawn pwsh ENOENT'), { code: 'ENOENT' }))); return c; } });
  await assert.rejects(none.create('XT', DL(), 'a@contoso.com'), /no PowerShell 7/);
});

test('HTTP: Entity 360 files with a token; r360 serves the tree with CORS; approval needs a write session and a group role', async () => {
  const w = world();
  const roles = { [AARON.oid]: ['admin'], [USER1.oid]: ['author'] };
  const auth = {
    writeConfigured: true, beginSignIn: async () => 'https://login.microsoftonline.com/x', completeSignIn: async () => {}, graphToken: async () => 'RT',
    beginElevate: async s => { s.writePending = { state: 'ws', nonce: 'n', verifier: 'v', created: w.t }; return 'https://login.microsoftonline.com/write'; },
    completeElevate: async s => ({ oid: s.user.oid, upn: s.user.upn, homeAccountId: `ha.${s.user.oid}`, acrs: [], accessToken: 'WT' }), endWrite: async () => {}, signOut: async () => {},
    groupsToken: async ha => `GT.${ha}`, exchangeToken: async ha => `XT.${ha}`,
  };
  const github = { ...w.github, catalog: async () => ({ sha: 'm', items: [], approvers: Object.entries(roles).map(([entraObjectId, r]) => ({ entraObjectId, roles: r })) }) };
  const data = { pim: async () => ({ gate: { ok: true, text: 'active' } }) };
  const sessions = new SessionStore({ now: () => w.t });
  const E360 = '00000000-0000-4000-8000-0000000000a3';
  const groupVerify = async t => { if (t === 'good') return { oid: USER1.oid, upn: USER1.upn, appId: E360 }; if (t === 'other') return { oid: USER1.oid, upn: USER1.upn, appId: 'ffffffff-0000-4000-8000-000000000000' }; throw Object.assign(new Error('bad token'), { status: 401 }); };
  const app = createApp({ config: w.config, sessions, auth, data, github, audit: w.audit, groupWriter: w.entra, exchange: w.exchange, groupVerify, groupOptions: { sleep: async () => {}, waitMs: 1 }, fetcher: async () => new Response('{}'), now: () => w.t, log: { error() {} } });
  const srv = app.listen(0); await new Promise(r => srv.once('listening', r));
  const url = `http://127.0.0.1:${srv.address().port}`;
  const bearer = (t, p, body) => fetch(url + p, { method: body ? 'POST' : 'GET', headers: { authorization: `Bearer ${t}`, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  const client = user => {
    const s = sessions.create(); s.user = user;
    const headers = { cookie: `${SESSION_COOKIE}=${s.id}` };
    const get = p => fetch(url + p, { redirect: 'manual', headers });
    const post = (p, body = {}) => fetch(url + p, { method: 'POST', redirect: 'manual', body: JSON.stringify(body), headers: { ...headers, origin: w.config.publicUrl, 'x-r360-csrf': s.csrf, 'content-type': 'application/json' } });
    const elevate = async () => { await get('/auth/write/start'); return get('/auth/write/callback?code=0123456789&state=ws'); };
    return { get, post, elevate };
  };
  try {
    const js = await fetch(`${url}/widgets/group-builder.js`, { headers: { origin: 'http://localhost:3600' } });
    assert.equal(js.status, 200);
    assert.equal(js.headers.get('access-control-allow-origin'), 'http://localhost:3600');
    assert.match(js.headers.get('content-type'), /javascript/);
    assert.equal((await bearer('nope', '/api/group-requests', { spec: SG() })).status, 401);
    assert.equal((await bearer('other', '/api/group-requests', { spec: SG() })).status, 403);
    const bad = await bearer('good', '/api/group-requests', { spec: { ...SG(), name: 'x' } });
    assert.equal(bad.status, 400);
    assert.match((await bad.json()).message, /Name/);
    const filed = await (await bearer('good', '/api/group-requests', { spec: SG() })).json();
    assert.equal(filed.ok, true); assert.match(filed.changeNumber, /^R360-CHG-/);
    const mine = await (await bearer('good', '/api/group-requests/mine')).json();
    assert.equal(mine.items[0].name, 'SG-Finance'); assert.equal(mine.items[0].state, 'pending');

    const aaron = client(AARON), user1 = client(USER1);
    const list = await (await aaron.get('/api/groups')).json();
    assert.equal(list.items[0].via, 'Entity 360'); assert.equal(list.canApprove, true);
    assert.equal((await aaron.post(`/api/groups/${filed.id}/approve`)).status, 403, 'no write session');
    await user1.elevate();
    assert.equal((await user1.post(`/api/groups/${filed.id}/approve`)).status, 403, 'author role cannot approve');
    await aaron.elevate();
    const ok = await aaron.post(`/api/groups/${filed.id}/approve`);
    assert.equal(ok.status, 200, await ok.clone().text());
    await app.locals.groups.idle();
    assert.ok(w.calls.filter(c => c[0] !== 'exo').every(c => c[1] === `GT.ha.${AARON.oid}`), 'Graph is called with the approver\'s group token');
    const after = await (await aaron.get('/api/groups')).json();
    assert.equal(after.items[0].state, 'done');
    const created = await (await bearer('good', '/api/group-requests/created')).json();
    assert.equal(created.items.length, 1); assert.equal(created.items[0].name, 'SG-Finance'); assert.ok(created.items[0].groupId);
    assert.equal((await bearer('other', '/api/group-requests/created')).status, 403);
    // r360's own page files too, as Remediation 360.
    const own = await (await aaron.post('/api/groups', { spec: DL() })).json();
    assert.match(own.id, /^GRP-/);
    assert.equal((await (await aaron.get('/api/groups')).json()).items[0].via, 'Remediation 360');
  } finally { srv.close(); }
});

test('request form fields stack in one column (Aaron 2026-12-13: "Stack these properties")', async () => {
  const { readFileSync } = await import('node:fs');
  assert.match(readFileSync(new URL('../public/style.css', import.meta.url), 'utf8'), /\.r360-gb-details \{ display: grid; grid-template-columns: minmax\(0, 1fr\); max-width: 40rem;/);
});
