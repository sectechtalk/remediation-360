import test from 'node:test';
import assert from 'node:assert/strict';
import { JSDOM } from 'jsdom';
import { QUESTIONS, path, nextQuestion, decide, resetAfter, buildSpec, validateSpec, cleanSpec, renderPowerShell, psq, describe, pimRules, KINDS, M365_FEATURES, ENTRA_ROLES, mountGroupBuilder } from '../public/widgets/group-builder.js';

const EXCH = '29232cdf-9323-42fd-ade2-1d097af3e4de';
const base = { owners: 'one@contoso.com, two@contoso.com', reason: 'Needed for the finance close process' };

test('the tree: every path ends in exactly one of the six group types', () => {
  const cases = [
    [{ privileged: 'yes', holds: 'entraRole' }, 'pim'],
    [{ privileged: 'yes', holds: 'other' }, 'pim'],
    [{ privileged: 'no', mail: 'no', resources: 'cloud' }, 'security'],
    [{ privileged: 'no', mail: 'no', resources: 'none' }, 'security'],
    [{ privileged: 'no', mail: 'no', resources: 'onprem' }, 'ad'],
    [{ privileged: 'no', mail: 'yes', m365: ['teams'], external: 'internal' }, 'm365'],
    [{ privileged: 'no', mail: 'yes', m365: [], mailResources: 'yes', external: 'external' }, 'mesg'],
    [{ privileged: 'no', mail: 'yes', m365: [], mailResources: 'no', external: 'internal' }, 'dl'],
  ];
  for (const [a, kind] of cases) { assert.equal(decide(a), kind, JSON.stringify(a)); assert.equal(nextQuestion(a), null); }
  assert.deepEqual(Object.keys(KINDS).sort(), ['ad', 'dl', 'm365', 'mesg', 'pim', 'security']);
  // Privileged access is asked first, so role-assignable is decided before anything else.
  assert.equal(nextQuestion({}), 'privileged');
  assert.equal(decide({ privileged: 'no', mail: 'yes' }), null);
  assert.equal(nextQuestion({ privileged: 'no', mail: 'yes' }), 'm365');
  assert.equal(nextQuestion({ privileged: 'no', mail: 'yes', m365: ['planner'] }), 'external', 'a Microsoft 365 group skips the resources question');
  assert.ok(path({ privileged: 'no', mail: 'yes', m365: [], mailResources: 'no', external: 'internal' }).length <= 5);
});

test('question 3 names every Microsoft 365 function, and every mail group is asked about outside senders', () => {
  assert.deepEqual(M365_FEATURES.map(f => f[1]), ['Teams', 'Shared mailbox', 'Shared calendar', 'SharePoint site', 'Planner', 'OneNote', 'Loop workspace']);
  assert.ok(M365_FEATURES.every(f => f[2].length > 10 && f[3].length > 5));
  for (const a of [{ privileged: 'no', mail: 'yes', m365: ['teams'] }, { privileged: 'no', mail: 'yes', m365: [], mailResources: 'yes' }, { privileged: 'no', mail: 'yes', m365: [], mailResources: 'no' }]) assert.equal(nextQuestion(a), 'external');
  assert.ok(Object.values(QUESTIONS).every(q => q.text.endsWith('?') && q.help));
});

test('changing an answer drops every later answer', () => {
  const a = { privileged: 'no', mail: 'yes', m365: [], mailResources: 'yes', external: 'external' };
  assert.deepEqual(resetAfter(a, 'mail'), { privileged: 'no', mail: 'yes' });
  assert.deepEqual(resetAfter(a, 'privileged'), { privileged: 'no' });
});

test('buildSpec + validateSpec: a PIM group with sensible defaults; approval on for high-risk roles', () => {
  const s = buildSpec({ privileged: 'yes', holds: 'entraRole' }, { ...base, name: 'PIM-Exchange-Admins', roleId: EXCH, members: 'c@contoso.com' });
  assert.deepEqual(validateSpec(s), []);
  assert.deepEqual(cleanSpec(s).pim, { holds: 'entraRole', roleId: EXCH, roleName: 'Exchange Administrator', assignment: 'eligible', eligibleDays: 365, maxHours: 4, mfa: true, justification: true, ticket: true, approval: true, ownersEligible: false });
  const helpdesk = buildSpec({ privileged: 'yes', holds: 'entraRole' }, { ...base, name: 'PIM-Helpdesk', roleId: '729827e3-9c14-49f7-bb1b-9608f156bbb8', members: 'c@contoso.com' });
  assert.equal(helpdesk.pim.approval, false);
  assert.ok(ENTRA_ROLES.every(([id]) => /^[0-9a-f-]{36}$/.test(id)));
});

test('validateSpec refuses what r360 must not run', () => {
  const ok = { ...base, name: 'SG-Finance', members: 'a@contoso.com' };
  const sec = a => buildSpec({ privileged: 'no', mail: 'no', resources: 'cloud' }, { ...ok, ...a });
  assert.deepEqual(validateSpec(sec({})), []);
  assert.match(validateSpec(sec({ name: 'x' })).join(' '), /Name/);
  assert.match(validateSpec(sec({ name: 'Bad`$(whoami)' })).join(' '), /Name/);
  assert.match(validateSpec(sec({ name: "O'Neil" })).join(' '), /Name/);
  assert.match(validateSpec(sec({ owners: '' })).join(' '), /Owners/);
  assert.match(validateSpec(sec({ owners: 'not-an-upn' })).join(' '), /sign-in name/);
  assert.match(validateSpec(sec({ reason: 'short' })).join(' '), /Reason/);
  assert.match(validateSpec(sec({ description: 'line one\nline two' })).join(' '), /Description/);
  assert.match(validateSpec(sec({ description: 'uses `backticks`' })).join(' '), /Description/);
  assert.match(validateSpec(sec({ membership: 'dynamic', rule: 'rm -rf /' })).join(' '), /Dynamic rule/);
  assert.deepEqual(validateSpec(sec({ membership: 'dynamic', rule: '(user.department -eq "Finance")' })), []);
  const pim = buildSpec({ privileged: 'yes', holds: 'entraRole' }, { ...ok, roleId: 'nope', maxHours: 48, eligibleDays: 0 });
  const msg = validateSpec(pim).join(' ');
  assert.match(msg, /Entra role/); assert.match(msg, /1 to 24 hours/); assert.match(msg, /1 to 365 days/);
  const ad = buildSpec({ privileged: 'no', mail: 'no', resources: 'onprem' }, { ...ok, ou: 'Groups' });
  assert.match(validateSpec(ad).join(' '), /OU/);
  assert.deepEqual(validateSpec(buildSpec({ privileged: 'no', mail: 'no', resources: 'onprem' }, { ...ok, name: 'AD-Finance', ou: 'OU=Groups,DC=sec,DC=local' })), []);
  const many = sec({ members: Array.from({ length: 21 }, (_, i) => `u${i}@contoso.com`).join(' ') });
  assert.match(validateSpec(many).join(' '), /at most 20/);
  assert.match(validateSpec({ ...sec({}), v: 9 }).join(' '), /another version/);
});

test('cleanSpec keeps only known fields', () => {
  const s = { ...buildSpec({ privileged: 'no', mail: 'no', resources: 'cloud' }, { ...base, name: 'SG-Finance' }), evil: 'x', answers: { privileged: 'no' } };
  const c = cleanSpec(s);
  assert.equal(c.evil, undefined);
  assert.equal(c.answers, undefined);
});

test('PowerShell: every value is a quoted literal, and each kind uses the right tool', () => {
  assert.equal(psq("it's"), "'it''s'");
  assert.equal(psq('a’b'), "'a’’b'", 'PowerShell treats curly quotes as quotes too');
  const sg = cleanSpec(buildSpec({ privileged: 'no', mail: 'no', resources: 'cloud' }, { ...base, name: 'SG-Finance (EU) & Co', description: "Finance's group", members: 'a@contoso.com' }));
  const ps = renderPowerShell(sg, { changeNumber: 'R360-CHG-301' });
  assert.match(ps, /^# R360-CHG-301: create Security group SG-Finance \(EU\) & Co/);
  assert.match(ps, /displayName = 'SG-Finance \(EU\) & Co'/);
  assert.match(ps, /description = 'Finance''s group'/);
  assert.match(ps, /Connect-MgGraph -NoWelcome -Scopes 'Group.ReadWrite.All', 'User.Read.All'/);
  assert.match(ps, /'members@odata.bind'/);
  const dl = cleanSpec(buildSpec({ privileged: 'no', mail: 'yes', m365: [], mailResources: 'no', external: 'external' }, { ...base, name: 'DL-Vendors' }));
  const dps = renderPowerShell(dl);
  assert.match(dps, /Connect-ExchangeOnline/); assert.match(dps, /Type = 'Distribution'/); assert.match(dps, /RequireSenderAuthenticationEnabled = \$false/);
  assert.doesNotMatch(dps, /Members =/, 'no empty Members parameter');
  const mesg = cleanSpec(buildSpec({ privileged: 'no', mail: 'yes', m365: [], mailResources: 'yes', external: 'internal' }, { ...base, name: 'MESG-Payroll' }));
  assert.match(renderPowerShell(mesg), /Type = 'Security'[\s\S]*RequireSenderAuthenticationEnabled = \$true/);
  const m365 = cleanSpec(buildSpec({ privileged: 'no', mail: 'yes', m365: ['teams', 'planner'], external: 'external' }, { ...base, name: 'M365-Project-X' }));
  const mps = renderPowerShell(m365);
  assert.match(mps, /groupTypes = @\('Unified'\)/); assert.match(mps, /allowExternalSenders/); assert.match(mps, /teamsTemplates\('standard'\)/); assert.match(mps, /'Team.Create'/);
  const ad = cleanSpec(buildSpec({ privileged: 'no', mail: 'no', resources: 'onprem' }, { ...base, name: 'AD-Finance', ou: 'OU=Groups,DC=sec,DC=local', members: 'a@contoso.com' }));
  const aps = renderPowerShell(ad);
  assert.match(aps, /New-ADGroup -Name 'AD-Finance'.*-GroupScope DomainLocal -Path 'OU=Groups,DC=sec,DC=local'/);
  assert.match(aps, /r360 cannot reach contoso.example/);
});

test('PowerShell for a PIM group: role-assignable, the role on the group, activation rules, eligible members, retries', () => {
  const s = cleanSpec(buildSpec({ privileged: 'yes', holds: 'entraRole' }, { ...base, name: 'PIM-Exchange-Admins', roleId: EXCH, members: 'c@contoso.com', maxHours: 2 }));
  const ps = renderPowerShell(s, { changeNumber: 'R360-CHG-9' });
  assert.match(ps, /isAssignableToRole = \$true/);
  assert.match(ps, /roleManagement\/directory\/roleAssignments.*29232cdf/);
  assert.match(ps, /"maximumDuration":"PT2H"/);
  assert.match(ps, /"enabledRules":\["MultiFactorAuthentication","Justification","Ticketing"\]/);
  assert.match(ps, /eligibilityScheduleRequests/);
  assert.match(ps, /justification = 'R360-CHG-9'/);
  assert.match(ps, /Invoke-Retry/);
  assert.doesNotMatch(ps, /'members@odata.bind'/, 'PIM members are made eligible, never direct members');
  const active = cleanSpec(buildSpec({ privileged: 'yes', holds: 'other' }, { ...base, name: 'PIM-Azure-Owners', members: 'c@contoso.com', assignment: 'active' }));
  const aps = renderPowerShell(active);
  assert.match(aps, /assignmentScheduleRequests/);
  assert.doesNotMatch(aps, /isAssignableToRole = \$true/);
  const rules = pimRules(s.pim, ['o1']);
  assert.deepEqual(rules.map(r => r.id), ['Expiration_EndUser_Assignment', 'Enablement_EndUser_Assignment', 'Approval_EndUser_Assignment', 'Expiration_Admin_Eligibility']);
  assert.deepEqual(rules[2].setting.approvalStages[0].primaryApprovers, [{ '@odata.type': '#microsoft.graph.singleUser', userId: 'o1' }]);
  assert.ok(describe(s).some(l => /eligible for 365 days/.test(l)));
});

test('the form: answers walk the tree, the result shows the PowerShell, Submit sends the clean spec, busy words show', async () => {
  const dom = new JSDOM('<!doctype html><div id="root"></div>');
  const doc = dom.window.document;
  const store = new Map();
  const storage = { getItem: k => store.get(k) ?? null, setItem: (k, v) => store.set(k, v), removeItem: k => store.delete(k) };
  const sent = [];
  let release;
  const submit = spec => { sent.push(spec); return new Promise(r => { release = r; }); };
  mountGroupBuilder({ root: doc.getElementById('root'), submit, storage, draftKey: 'gb', doc, copy: async () => {} });
  const click = sel => doc.querySelector(sel).dispatchEvent(new dom.window.Event('click', { bubbles: true }));
  const answer = v => click(`#r360-gb-ask [data-answer="${v}"]`);
  answer('no'); answer('yes');
  assert.match(doc.querySelector('#r360-gb-ask h4').textContent, /Microsoft 365/);
  click('#r360-gb-m365-none');
  answer('no'); answer('internal');
  assert.match(doc.querySelector('#r360-gb-outcome h4').textContent, /Distribution list/);
  assert.equal(doc.querySelectorAll('#r360-gb-path li').length, 5);
  assert.ok(doc.getElementById('r360-gb-submit').disabled, 'nothing to send until the details are valid');
  const type = (id, v) => { const i = doc.getElementById(id); i.value = v; i.dispatchEvent(new dom.window.Event('input', { bubbles: true })); };
  type('r360-gb-name', 'DL-Vendors'); type('r360-gb-owners', 'one@contoso.com two@contoso.com'); type('r360-gb-reason', 'Mail list for vendor notices');
  assert.match(doc.getElementById('r360-gb-ps').textContent, /New-DistributionGroup @params/);
  assert.equal(doc.getElementById('r360-gb-submit').disabled, false);
  click('#r360-gb-submit');
  assert.equal(doc.getElementById('r360-gb-submit').textContent, 'Submitting…');
  assert.ok(doc.getElementById('r360-gb-submit').disabled);
  release({ status: 'filed', message: 'R360-CHG-5 (GRP-00000001) is waiting for approval in r360.' });
  await new Promise(r => setTimeout(r, 0));
  assert.equal(sent.length, 1);
  assert.equal(sent[0].kind, 'dl');
  assert.equal(sent[0].answers, undefined);
  assert.match(doc.getElementById('r360-gb-status').textContent, /R360-CHG-5/);
  assert.equal(store.has('gb'), false, 'the draft is cleared once r360 has it');
  // Change: going back to question 1 drops the later answers.
  answer('yes');
  click('#r360-gb-path [data-q="privileged"]');
  assert.equal(doc.querySelectorAll('#r360-gb-path li').length, 0);
});
