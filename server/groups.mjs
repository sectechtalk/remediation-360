import { randomBytes } from 'node:crypto';
import express from 'express';
import { fileURLToPath } from 'node:url';
import { ChangeError } from './changes.mjs';
import { fourEyes } from './foureyes.mjs';
import { changeNumber } from './mailbox.mjs';
import { CHANGE_LABEL, subjectLine, mdSafe, inline, requestBlock } from './requests.mjs';
import { validateSpec, cleanSpec, renderPowerShell, describe, pimRules, rolesFor, KINDS } from '../public/widgets/group-builder.js';

// Group requests (Aaron, 2026-12-12: "I want ALL group creation to go through a workflow that will generate the proper
// parameters to one-shot create a group ... This will get sent to r360 for approval. Once approved on r360, r360 then
// does the group creation." Design approved the same day: "Build as designed").
//
// The questions, the rules and the PowerShell live in public/widgets/group-builder.js, which Entity 360 also loads, so
// the request a person builds is checked here by the same code and the approver reads the same PowerShell.
//   - Entity 360 sends the spec with the requester's own token (scope GroupRequests.Create); r360's own page sends it
//     with the session. r360 validates it again, records it in the audit trail and files an R360-CHG change on GitHub.
//   - A person with the groupApprover (or admin) role approves it in r360. Four-eyes follows R360_FOUR_EYES: "enforced"
//     refuses the requester as approver, "testing" allows it and records selfApproved.
//   - r360 then creates the group with the APPROVER's delegated token (r360-write, their write session): Microsoft
//     Graph for security, PIM and Microsoft 365 groups, Exchange Online (PowerShell in r360's image) for distribution
//     lists and mail-enabled security groups. Every step is audited; then the group is read back.
//   - AD groups (contoso.example) cannot be reached from r360 (no remoting, by rule). Approval hands the PowerShell to a domain
//     admin; "Confirm synced" completes the request once Connect Sync has brought the group to Entra.
//
// The audit trail is the store, as for Offboard: "no audit, no action".
export const GROUP_SCOPE = 'GroupRequests.Create';
export const GROUP_ACTIONS = ['group.requested', 'group.approved', 'group.step', 'group.completed', 'group.rejected', 'group.cancelled', 'group.denied'];
export const APPROVE_ROLES = ['groupApprover', 'admin'];
export const LIST_DAYS = 60;
export const RUN_STALE_MS = 30 * 60000;
const ID = /^GRP-[0-9a-f]{8}$/;
export const GRAPH = 'https://graph.microsoft.com/v1.0';
// Delegated scopes on r360-write for this page. The approver also needs the Entra role rolesFor(spec) names.
export const GROUP_GRAPH_SCOPES = ['User.Read.All', 'Group.ReadWrite.All', 'RoleManagement.ReadWrite.Directory', 'PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup',
  'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup', 'RoleManagementPolicy.ReadWrite.AzureADGroup', 'Team.Create'].map(s => `https://graph.microsoft.com/${s}`);
export const EXO_SCOPES = ['https://outlook.office365.com/Exchange.Manage'];

const parse = v => { if (!v) return {}; if (typeof v === 'object') return v; try { return JSON.parse(v); } catch { return {}; } };

// Validates a body from Entity 360 or r360's page. Returns the clean spec; throws a message a person can act on.
export function checkSpec(body) {
  const spec = body?.spec && typeof body.spec === 'object' ? body.spec : body;
  const bad = validateSpec(spec);
  if (bad.length) throw new ChangeError(400, bad.join(' '), bad);
  return cleanSpec(spec);
}

// Pure: audit rows (any order) -> one record per request, newest first.
export function foldGroups(rows, { now = Date.now() } = {}) {
  const byId = new Map();
  const sorted = [...rows].filter(r => ID.test(r.requestId || '')).sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
  for (const r of sorted) {
    const d = parse(r.detail);
    let g = byId.get(r.requestId);
    if (r.action === 'group.requested') {
      if (g || !d.spec || validateSpec(d.spec).length) continue;
      g = { id: r.requestId, state: 'pending', requestedAt: r.at, requesterOid: r.actorOid, requesterUpn: r.actorUpn, via: d.via || '', spec: cleanSpec(d.spec),
        issue: null, steps: [], events: [] };
      byId.set(r.requestId, g);
    }
    if (!g) continue;
    g.events.push({ at: r.at, action: r.action, actorUpn: r.actorUpn, result: r.result, reason: r.reason || '' });
    if (r.action === 'group.step') {
      if (d.step === 'filed' && Number.isInteger(d.issue)) { g.issue = d.issue; continue; }
      g.steps.push({ at: r.at, step: d.step, result: r.result, text: r.reason || '' });
    }
    if (r.action === 'group.approved' && g.state === 'pending') { g.state = g.spec.kind === 'ad' ? 'handoff' : 'running'; g.approvedBy = r.actorUpn; g.approvedAt = r.at; g.selfApproved = r.selfApproved === true; }
    if (r.action === 'group.completed' && ['running', 'handoff'].includes(g.state)) { g.state = r.result === 'ok' ? 'done' : r.result === 'partial' ? 'partial' : 'failed'; g.finishedAt = r.at; g.summary = r.reason || ''; g.groupId = d.groupId || ''; g.mail = d.mail || ''; }
    if (r.action === 'group.rejected' && g.state === 'pending') { g.state = 'rejected'; g.closedBy = r.actorUpn; g.closedReason = r.reason || ''; }
    if (r.action === 'group.cancelled' && g.state === 'pending') { g.state = 'cancelled'; g.closedBy = r.actorUpn; g.closedReason = r.reason || ''; }
  }
  for (const g of byId.values()) {
    if (g.state === 'running' && now - Date.parse(g.approvedAt) > RUN_STALE_MS) { g.state = 'interrupted'; g.summary = 'r360 stopped while creating this group (a restart or scale to zero). Check Entra for what was made before asking again.'; }
    g.changeNumber = g.issue ? changeNumber(g.issue) : '';
    g.kindLabel = KINDS[g.spec.kind].label;
  }
  return [...byId.values()].sort((a, b) => Date.parse(b.requestedAt) - Date.parse(a.requestedAt));
}

// What the list sends to a browser: the record plus the plain-language lines and the PowerShell.
export const present = g => ({ ...g, about: describe(g.spec), powershell: renderPowerShell(g.spec, { changeNumber: g.changeNumber }), approverRole: rolesFor(g.spec) });

// OData string literal: quotes doubled.
const odata = v => `'${String(v).replace(/'/g, "''")}'`;

// Microsoft Graph writes as the approver. Every error explains what to fix.
export function createGroupWriter({ fetcher = fetch } = {}) {
  const call = async (token, method, path, body, extra = {}) => {
    let res;
    try {
      res = await fetcher(`${GRAPH}${path}`, { method, redirect: 'error', signal: AbortSignal.timeout(60000),
        headers: { Authorization: `Bearer ${token}`, Accept: 'application/json', ...(body ? { 'Content-Type': 'application/json' } : {}), ...extra }, body: body ? JSON.stringify(body) : undefined });
    } catch (e) { throw Object.assign(new Error(`Microsoft Graph could not be reached: ${e.message}`), { status: 502 }); }
    if (res.status === 204 || res.status === 202) return { status: res.status, location: res.headers?.get?.('location') || '' };
    const text = await res.text();
    let json = {};
    try { json = text ? JSON.parse(text) : {}; } catch { /* not JSON */ }
    if (!res.ok) {
      const code = json?.error?.code || '';
      const msg = json?.error?.message || `HTTP ${res.status}`;
      const hint = res.status === 403 ? ' Your Entra role or r360-write\'s consent does not allow this: activate the role the request names in PIM, or run tools\\Set-R360GroupRequests.ps1 -Apply.' : '';
      throw Object.assign(new Error(`Graph ${res.status}${code ? ` ${code}` : ''}: ${msg}.${hint}`.replace('..', '.')), { status: res.status, code });
    }
    return json;
  };
  return {
    user: (t, upn) => call(t, 'GET', `/users/${encodeURIComponent(upn)}?$select=id,userPrincipalName,displayName`),
    groupsNamed: async (t, name, nickname) => {
      const q = f => call(t, 'GET', `/groups?$filter=${encodeURIComponent(f)}&$select=id,displayName,mailNickname&$top=5`);
      const [a, b] = await Promise.all([q(`displayName eq ${odata(name)}`), q(`mailNickname eq ${odata(nickname)}`)]);
      return [...(a.value || []), ...(b.value || [])];
    },
    create: (t, body) => call(t, 'POST', '/groups', body),
    patch: (t, id, body) => call(t, 'PATCH', `/groups/${id}`, body),
    team: (t, id) => call(t, 'POST', '/teams', { 'template@odata.bind': `${GRAPH}/teamsTemplates('standard')`, 'group@odata.bind': `${GRAPH}/groups('${id}')` }),
    assignRole: (t, groupId, roleId) => call(t, 'POST', '/roleManagement/directory/roleAssignments', { principalId: groupId, roleDefinitionId: roleId, directoryScopeId: '/' }),
    policyId: async (t, groupId) => {
      const j = await call(t, 'GET', `/policies/roleManagementPolicyAssignments?$filter=${encodeURIComponent(`scopeId eq '${groupId}' and scopeType eq 'Group' and roleDefinitionId eq 'member'`)}`);
      const id = j.value?.[0]?.policyId;
      if (!id) throw Object.assign(new Error('PIM has no policy for this group yet.'), { status: 404 });
      return id;
    },
    patchRule: (t, policyId, rule) => call(t, 'PATCH', `/policies/roleManagementPolicies/${encodeURIComponent(policyId)}/rules/${encodeURIComponent(rule.id)}`, rule),
    schedule: (t, kind, body) => call(t, 'POST', `/identityGovernance/privilegedAccess/group/${kind === 'active' ? 'assignmentScheduleRequests' : 'eligibilityScheduleRequests'}`, body),
    get: (t, id) => call(t, 'GET', `/groups/${id}?$select=id,displayName,mail,mailNickname,groupTypes,securityEnabled,mailEnabled,isAssignableToRole,onPremisesSyncEnabled`),
    findSynced: async (t, name) => (await call(t, 'GET', `/groups?$filter=${encodeURIComponent(`displayName eq ${odata(name)}`)}&$select=id,displayName,onPremisesSyncEnabled`)).value || [],
  };
}

// The Graph body that creates the group (Exchange and AD kinds never reach this).
export function createBody(s, ownerIds, memberIds) {
  const bind = ids => ids.map(id => `${GRAPH}/users/${id}`);
  const b = { displayName: s.name, mailNickname: s.nickname, ...(s.description ? { description: s.description } : {}) };
  if (s.kind === 'm365') Object.assign(b, { mailEnabled: true, securityEnabled: false, visibility: s.visibility, groupTypes: ['Unified', ...(s.membership === 'dynamic' ? ['DynamicMembership'] : [])] });
  else Object.assign(b, { mailEnabled: false, securityEnabled: true, ...(s.membership === 'dynamic' ? { groupTypes: ['DynamicMembership'] } : {}), ...(s.kind === 'pim' && s.pim.holds === 'entraRole' ? { isAssignableToRole: true } : {}) });
  if (s.membership === 'dynamic') Object.assign(b, { membershipRule: s.rule, membershipRuleProcessingState: 'On' });
  if (!(s.kind === 'pim' && s.pim.ownersEligible)) b['owners@odata.bind'] = bind(ownerIds);
  if (s.kind !== 'pim' && memberIds.length) b['members@odata.bind'] = bind(memberIds);
  return b;
}

const sleepMs = ms => new Promise(r => setTimeout(r, ms));
// Retries a call Graph refuses only because a just-made group has not reached that service yet (404, or 400 naming it).
export async function retrying(fn, { tries = 8, waitMs = 15000, sleep = sleepMs } = {}) {
  for (let i = 1; ; i++) {
    try { return await fn(); }
    catch (e) {
      const notYet = e.status === 404 || (e.status === 400 && /not.?found|does not exist|resource.*not/i.test(e.message));
      if (!notYet || i >= tries) throw e;
      await sleep(waitMs);
    }
  }
}

// The operator's token, with the reason shown to them when Entra refuses it (no consent, session gone).
const tokenOf = async token => { try { return await token(); } catch (e) { throw new ChangeError(e.status === 403 ? 403 : 502, e.message); } };

// The R360-CHG issue body: plain facts, then the PowerShell in a fence (validated values contain no backticks).
export function issueBody(g, { number }) {
  const s = g.spec;
  return [
    `**Group request ${g.id}** from ${inline(g.via || 'r360', 60)}, asked by ${inline(g.requesterUpn, 200)}.`, '',
    `- Type: ${inline(KINDS[s.kind].label)}`,
    `- Name: ${inline(s.name, 80)} (alias ${inline(s.nickname, 80)})`,
    `- Owners: ${s.owners.map(o => inline(o, 200)).join(', ')}`,
    `- Members: ${s.members.length ? s.members.map(o => inline(o, 200)).join(', ') : 'none in the request'}`,
    `- Approver needs: ${inline(rolesFor(s))} and the groupApprover or admin role in r360`,
    `- Reason: ${inline(s.reason, 500)}`, '',
    ...describe(s).map(l => `> ${mdSafe(l, 600).replace(/[\r\n]+/g, ' ')}`), '',
    'Approve or reject it in r360 on the Group requests page. r360 creates the group with the approver\'s own sign-in.', '',
    '```powershell', renderPowerShell(s, { changeNumber: changeNumber(number) }), '```', '',
    requestBlock({ org: String(g.via || 'r360').slice(0, 120), openedByOid: g.requesterOid, groupRequest: g.id }),
  ].join('\n');
}

export function createGroupRequests({ config, audit, github, entra, exchange, now = () => Date.now(), log = console, sleep = sleepMs, waitMs = 15000 }) {
  const who = u => ({ actorOid: u.oid, actorUpn: u.upn });
  const running = new Map();
  const intent = async event => {
    try { return await audit.record(event); }
    catch (e) { log.error?.(`${event.action}: audit failed: ${e.message}`); throw new ChangeError(503, 'The audit trail is unavailable, so nothing was done.'); }
  };
  const after = async event => { try { await audit.record(event); } catch (e) { log.error?.(`${event.action}: audit failed after the fact: ${e.message}`); } };
  const all = async () => {
    let rows;
    try { rows = (await audit.list({ from: now() - LIST_DAYS * 86400000, to: now(), actions: GROUP_ACTIONS, limit: 5000 })).rows; }
    catch (e) { log.error?.(`group list: ${e.message}`); throw new ChangeError(503, 'The audit trail could not be read, so group requests cannot be shown or run.'); }
    return foldGroups(rows, { now: now() });
  };
  const one = async id => {
    if (!ID.test(String(id || ''))) throw new ChangeError(404, 'No such group request.');
    const g = (await all()).find(x => x.id === id);
    if (!g) throw new ChangeError(404, `No group request ${id} in the last ${LIST_DAYS} days.`);
    return g;
  };
  const isApprover = roles => roles.some(r => APPROVE_ROLES.includes(r));
  // GitHub is the paper trail, not the store: a GitHub failure never blocks the request, it is logged and reported.
  const gh = async (what, fn) => { try { return await fn(); } catch (e) { log.error?.(`group ${what}: ${e.message}`); return null; } };
  const closeIssue = (g, text, reason = 'completed') => g.issue && gh('close issue', () => github.closeIssue({ number: g.issue, reason, comment: mdSafe(text, 4000) }));

  // ---- execution (background): every step audited, then read back ----
  async function execute(user, g, { graphToken, exoToken }) {
    const s = g.spec;
    const results = [];
    const step = async (name, result, text) => {
      await after({ ...who(user), action: 'group.step', result, requestId: g.id, target: `group:${s.name}`, reason: String(text).slice(0, 900), detail: { step: name } });
      results.push({ step: name, result, text });
    };
    const finish = async (overall, summary, extra = {}) => {
      await after({ ...who(user), action: 'group.completed', result: overall, requestId: g.id, target: `group:${s.name}`, reason: summary, detail: extra });
      await closeIssue(g, `**${overall === 'ok' ? 'Created' : overall === 'partial' ? 'Created with problems' : 'Not created'}** by r360, approved by ${inline(user.upn, 200)}.\n\n${results.map(r => `- ${r.step}: ${r.result}. ${mdSafe(r.text, 400).replace(/[\r\n]+/g, ' ')}`).join('\n')}${extra.groupId ? `\n\nObject id: \`${extra.groupId}\`` : ''}`, overall === 'failed' ? 'not_planned' : 'completed');
      return { state: overall === 'ok' ? 'done' : overall, steps: results, summary, ...extra };
    };
    let t;
    try { t = await graphToken(); } catch (e) { await step('token', 'failed', e.message); return finish('failed', 'No Graph token for the approver, so nothing was made.'); }

    // 1. Check: every person exists and the name is free. Nothing is made if this fails.
    const ids = {};
    const missing = [];
    for (const upn of [...s.owners, ...s.members]) {
      if (ids[upn.toLowerCase()]) continue;
      try { ids[upn.toLowerCase()] = (await entra.user(t, upn)).id; } catch (e) { missing.push(`${upn} (${e.status === 404 ? 'not in this tenant' : e.message})`); }
    }
    let taken = [];
    try { taken = await entra.groupsNamed(t, s.name, s.nickname); } catch (e) { missing.push(`the name check failed: ${e.message}`); }
    if (missing.length || taken.length) {
      await step('check', 'failed', [missing.length ? `Not found: ${missing.join('; ')}.` : '', taken.length ? `A group already uses this name or alias: ${taken.map(x => x.displayName).join(', ')}.` : ''].filter(Boolean).join(' '));
      return finish('failed', 'The pre-check failed, so nothing was made. Reject this request and ask again with the fixes.');
    }
    await step('check', 'ok', `${s.owners.length} owner(s) and ${s.members.length} member(s) found; the name and alias are free.`);
    const ownerIds = s.owners.map(u => ids[u.toLowerCase()]);
    const memberIds = s.members.map(u => ids[u.toLowerCase()]);

    // 2. Create.
    let groupId = '';
    if (s.kind === 'mesg' || s.kind === 'dl') {
      try {
        const out = await exchange.create(await exoToken(), s, user.upn);
        groupId = out.id;
        await step('create', 'ok', `Exchange Online made ${KINDS[s.kind].label} ${s.name}${out.mail ? ` (${out.mail})` : ''}.`);
      } catch (e) { await step('create', 'failed', e.message); return finish('failed', 'Exchange Online did not make the group.'); }
    } else {
      try { groupId = (await entra.create(t, createBody(s, ownerIds, memberIds))).id; await step('create', 'ok', `Entra made ${KINDS[s.kind].label} ${s.name} (${groupId}).`); }
      catch (e) { await step('create', 'failed', e.message); return finish('failed', 'Entra did not make the group.'); }
      if (s.kind === 'm365' && s.externalSenders) {
        try { await retrying(() => entra.patch(t, groupId, { allowExternalSenders: true }), { sleep, waitMs, tries: 4 }); await step('external-senders', 'ok', 'People outside the company can email the group.'); }
        catch (e) { await step('external-senders', 'failed', `${e.message} Set it by hand: Set-UnifiedGroup -Identity ${s.nickname} -RequireSenderAuthenticationEnabled $false`); }
      }
      if (s.kind === 'm365' && s.teams) {
        try { await retrying(() => entra.team(t, groupId), { sleep, waitMs: waitMs * 2, tries: 8 }); await step('team', 'ok', 'Teams accepted the request to add a team (it appears within a few minutes).'); }
        catch (e) { await step('team', 'action', `${e.message} Run the Teams lines of the PowerShell on the change to add it.`); }
      }
      if (s.kind === 'pim') {
        const p = s.pim;
        if (p.holds === 'entraRole') {
          try { await retrying(() => entra.assignRole(t, groupId, p.roleId), { sleep, waitMs, tries: 6 }); await step('role', 'ok', `The group holds ${p.roleName}.`); }
          catch (e) { await step('role', 'failed', e.message); }
        }
        try {
          const policyId = await retrying(() => entra.policyId(t, groupId), { sleep, waitMs });
          for (const rule of pimRules(p, ownerIds)) await entra.patchRule(t, policyId, rule);
          await step('pim-policy', 'ok', `Activation up to ${p.maxHours} h; requires ${[p.mfa && 'MFA', p.justification && 'a reason', p.ticket && 'a ticket', p.approval && 'owner approval'].filter(Boolean).join(', ') || 'nothing extra'}; membership lasts ${p.eligibleDays} days.`);
        } catch (e) { await step('pim-policy', 'failed', e.message); }
        const sched = id => ({ principalId: id, groupId, action: 'adminAssign', justification: g.changeNumber || g.id,
          scheduleInfo: { startDateTime: new Date(now()).toISOString(), expiration: { type: 'afterDuration', duration: `P${p.eligibleDays}D` } } });
        let made = 0; const errs = [];
        for (const id of memberIds) {
          try { await retrying(() => entra.schedule(t, p.assignment, { accessId: 'member', ...sched(id) }), { sleep, waitMs }); made++; } catch (e) { errs.push(e.message); }
        }
        await step('pim-members', errs.length ? (made ? 'partial' : 'failed') : 'ok', `${made} of ${memberIds.length} member(s) made ${p.assignment}.${errs.length ? ` ${errs[0]}` : ''}`);
        if (p.ownersEligible) {
          let ok = 0; const oerr = [];
          for (const id of ownerIds) { try { await retrying(() => entra.schedule(t, 'eligible', { accessId: 'owner', ...sched(id) }), { sleep, waitMs }); ok++; } catch (e) { oerr.push(e.message); } }
          await step('pim-owners', oerr.length ? 'failed' : 'ok', `${ok} of ${ownerIds.length} owner(s) made eligible owners.${oerr.length ? ` ${oerr[0]}` : ''}`);
        }
      }
    }

    // 3. Read back.
    let mail = '';
    try {
      const got = await retrying(() => entra.get(t, groupId), { sleep, waitMs, tries: s.kind === 'mesg' || s.kind === 'dl' ? 8 : 3 });
      mail = got.mail || '';
      const okShape = s.kind === 'm365' ? (got.groupTypes || []).includes('Unified') : s.kind === 'pim' && s.pim.holds === 'entraRole' ? got.isAssignableToRole === true : true;
      await step('verify', okShape ? 'ok' : 'failed', `Re-read: ${got.displayName}${mail ? `, ${mail}` : ''}${got.isAssignableToRole ? ', role-assignable' : ''}${okShape ? '' : ', NOT the type asked for'}.`);
    } catch (e) { await step('verify', 'failed', `Could not read the group back: ${e.message}`); }

    const failed = results.filter(r => r.result === 'failed' || r.result === 'partial').length;
    const action = results.filter(r => r.result === 'action').length;
    const overall = failed || action ? 'partial' : 'ok';
    return finish(overall, overall === 'ok' ? 'The group was made and the re-read confirms it.' : `${failed} step(s) failed${action ? `, ${action} need a person` : ''}. See the steps.`, { groupId, mail });
  }

  async function file(user, body, { via }) {
    const spec = checkSpec(body);
    const open = (await all()).find(x => x.spec.name.toLowerCase() === spec.name.toLowerCase() && ['pending', 'running', 'handoff'].includes(x.state));
    if (open) throw new ChangeError(409, `${open.id} already asks for a group named ${open.spec.name}. Wait for it, or cancel it first.`);
    const id = `GRP-${randomBytes(4).toString('hex')}`;
    await intent({ ...who(user), action: 'group.requested', result: 'ok', requestId: id, target: `group:${spec.name}`, reason: spec.reason, detail: { spec, via } });
    const g = { id, requesterUpn: user.upn, requesterOid: user.oid, via, spec };
    let issue = await gh('file issue', () => github.createIssue({ title: `Create group: ${spec.name}`, body: `Filing group request ${id}...\n\n${requestBlock({ org: String(via).slice(0, 120), openedByOid: user.oid, groupRequest: id })}`, labels: [CHANGE_LABEL] }));
    if (issue) {
      await gh('fill issue', () => github.updateIssue({ number: issue.number, title: subjectLine(issue.number, `Create ${KINDS[spec.kind].short}: ${spec.name}`), body: issueBody(g, { number: issue.number }) }));
      await after({ ...who(user), action: 'group.step', result: 'ok', requestId: id, target: `group:${spec.name}`, reason: `Filed ${changeNumber(issue.number)}`, detail: { step: 'filed', issue: issue.number } });
    }
    const num = issue ? changeNumber(issue.number) : '';
    return { id, state: 'pending', changeNumber: num, url: issue?.url || '', message: `${num ? `${num} (${id})` : id} is waiting for approval in r360.${issue ? '' : ' The GitHub change could not be filed; the request is still recorded.'}` };
  }

  return {
    async list(user, roles) {
      const items = (await all()).map(present);
      return { items, canApprove: isApprover(roles), fourEyes: config.fourEyes, scopes: GROUP_GRAPH_SCOPES.map(s => s.replace('https://graph.microsoft.com/', '')).concat('Exchange.Manage (Exchange Online)') };
    },
    // What one person asked for (Entity 360's "My group requests").
    async mine(user) { return { items: (await all()).filter(g => g.requesterOid === user.oid).slice(0, 50).map(g => ({ id: g.id, changeNumber: g.changeNumber, name: g.spec.name, kind: g.kindLabel, state: g.state, requestedAt: g.requestedAt, approvedBy: g.approvedBy || '', summary: g.summary || g.closedReason || '', groupId: g.groupId || '', mail: g.mail || '' })) }; },
    // Every group r360 made (Entity 360's "Groups created outside r360" finding compares Entra's audit log with this).
    // Object ids and names only; any app given the scope may read it.
    async created() { return { items: (await all()).filter(g => g.groupId).slice(0, 1000).map(g => ({ groupId: g.groupId, name: g.spec.name, kind: g.kindLabel, changeNumber: g.changeNumber, finishedAt: g.finishedAt || '' })) }; },
    file,
    async approve(user, roles, id, tokens) {
      if (!isApprover(roles)) throw new ChangeError(403, 'Only someone with the groupApprover or admin role can approve group requests.');
      const g = await one(id);
      if (g.state !== 'pending') throw new ChangeError(409, `${id} is ${g.state}, so it cannot be approved.`);
      if (running.has(id)) throw new ChangeError(409, 'This request is running right now.');
      const fe = fourEyes({ mode: config.fourEyes, step: 'approve', authorOid: g.requesterOid, actorOid: user.oid });
      if (!fe.allowed) {
        await after({ ...who(user), action: 'group.denied', result: 'denied', requestId: id, target: `group:${g.spec.name}`, reason: fe.reason });
        throw new ChangeError(403, fe.message);
      }
      if (g.spec.kind !== 'ad') await tokenOf(tokens.graphToken); // fail before the approval is recorded when there is no token
      await intent({ ...who(user), action: 'group.approved', result: 'ok', requestId: id, target: `group:${g.spec.name}`, approverOid: user.oid, selfApproved: fe.selfApproved, mode: config.fourEyes, reason: fe.selfApproved ? fe.message : 'approved by a second person' });
      if (g.spec.kind === 'ad') {
        await after({ ...who(user), action: 'group.step', result: 'action', requestId: id, target: `group:${g.spec.name}`, reason: 'r360 cannot reach contoso.example. A domain admin runs the PowerShell on this request, then presses Confirm synced once Connect Sync has brought the group to Entra.', detail: { step: 'handoff' } });
        if (g.issue) await gh('comment', () => github.commentOnIssue({ number: g.issue, body: `**Approved** by ${inline(user.upn, 200)}. A domain admin runs the PowerShell above on a domain-joined PC; r360 closes this change when the group has synced.` }));
        return { id, state: 'handoff', message: `${g.changeNumber || id} is approved. A domain admin runs its PowerShell, then press Confirm synced.` };
      }
      const job = execute(user, g, tokens).catch(e => log.error?.(`group ${id}: ${e.message}`)).finally(() => running.delete(id));
      running.set(id, job);
      return { id, state: 'running', message: `${g.changeNumber || id} is approved and r360 is creating the group now. This page updates as each step finishes.` };
    },
    // AD groups: done once the group has arrived in Entra through Connect Sync.
    async confirmSynced(user, roles, id, { graphToken }) {
      if (!isApprover(roles)) throw new ChangeError(403, 'Only someone with the groupApprover or admin role can confirm this.');
      const g = await one(id);
      if (g.state !== 'handoff') throw new ChangeError(409, `${id} is ${g.state}, so there is nothing to confirm.`);
      const t = await tokenOf(graphToken);
      const found = (await entra.findSynced(t, g.spec.name)).filter(x => x.onPremisesSyncEnabled === true);
      if (!found.length) throw new ChangeError(409, `No synced group named ${g.spec.name} is in Entra yet. Connect Sync runs every 30 minutes; on SYNCSERVER01 run Start-ADSyncSyncCycle -PolicyType Delta to sync now.`);
      await intent({ ...who(user), action: 'group.completed', result: 'ok', requestId: id, target: `group:${g.spec.name}`, reason: 'The AD group has synced to Entra.', detail: { groupId: found[0].id } });
      await closeIssue(g, `**Created in contoso.example** and synced to Entra (object id \`${found[0].id}\`). Confirmed by ${inline(user.upn, 200)}.`);
      return { id, state: 'done', groupId: found[0].id };
    },
    async reject(user, roles, id, body) {
      if (!isApprover(roles)) throw new ChangeError(403, 'Only someone with the groupApprover or admin role can reject group requests.');
      const g = await one(id);
      if (g.state !== 'pending') throw new ChangeError(409, `${id} is ${g.state}, so it cannot be rejected.`);
      const reason = String(body?.reason || '').trim();
      if (reason.length < 5) throw new ChangeError(400, 'Say why, in at least 5 characters. The requester sees it.');
      await intent({ ...who(user), action: 'group.rejected', result: 'ok', requestId: id, target: `group:${g.spec.name}`, reason: reason.slice(0, 500) });
      await closeIssue(g, `**Rejected** by ${inline(user.upn, 200)}: ${mdSafe(reason, 500)}`, 'not_planned');
      return { id, state: 'rejected' };
    },
    async cancel(user, roles, id, body) {
      const g = await one(id);
      if (g.state !== 'pending') throw new ChangeError(409, `${id} is ${g.state}, so it cannot be cancelled.`);
      if (g.requesterOid !== user.oid && !isApprover(roles)) throw new ChangeError(403, 'Only the requester or a group approver can cancel this.');
      await intent({ ...who(user), action: 'group.cancelled', result: 'ok', requestId: id, target: `group:${g.spec.name}`, reason: String(body?.reason || '').trim().slice(0, 500) || 'cancelled' });
      await closeIssue(g, `**Cancelled** by ${inline(user.upn, 200)}.`, 'not_planned');
      return { id, state: 'cancelled' };
    },
    // Tests wait for background runs with this.
    idle: () => Promise.all([...running.values()]),
  };
}

// Entity 360 (and any 360 app given the scope) files group requests with the person's own token. No cookie is read, so
// this sits before the browser sign-in and the CSRF guard, like /api/tickets.
export const BUILDER_PATH = '/widgets/group-builder.js';
const BUILDER_FILE = fileURLToPath(new URL('../public/widgets/group-builder.js', import.meta.url));
export function createGroupRequestRouter({ groups, verify, apps = {}, origins = [], log = console }) {
  const router = express.Router();
  // The shared decision tree. A module script from another origin needs CORS, so the allowed app origins get it.
  router.get(BUILDER_PATH, (req, res) => {
    const origin = req.get('origin');
    if (origin && origins.includes(origin)) res.set({ 'Access-Control-Allow-Origin': origin, Vary: 'Origin' });
    res.type('text/javascript').sendFile(BUILDER_FILE);
  });
  const json = express.json({ limit: '16kb', type: 'application/json' });
  const person = async (req, res) => {
    const m = /^Bearer\s+(\S+)$/.exec(req.get('authorization') || '');
    try { return await verify(m ? m[1] : ''); }
    catch (e) { res.status(e.status === 403 || e.status === 503 ? e.status : 401).json({ ok: false, message: e.message }); return null; }
  };
  const fail = (res, e, what) => {
    if (e.expose || (e.status >= 400 && e.status < 500) || e.status === 503) return res.status(e.status || 400).json({ ok: false, message: e.message, ...(e.details ? { problems: e.details } : {}) });
    log.error?.(`group request ${what}: ${e.message}`);
    res.status(502).json({ ok: false, message: 'r360 could not take the group request. Check the r360 audit trail for what happened.' });
  };
  router.post('/api/group-requests', json, async (req, res) => {
    const user = await person(req, res);
    if (!user) return;
    const via = apps[user.appId];
    if (!via) return res.status(403).json({ ok: false, message: `The app with client ID ${user.appId || '(none)'} is not set up to file group requests. Add it to R360_TICKET_APPS in r360's settings.` });
    try { res.json({ ok: true, ...(await groups.file(user, req.body, { via })) }); } catch (e) { fail(res, e, 'file'); }
  });
  router.get('/api/group-requests/mine', async (req, res) => {
    const user = await person(req, res);
    if (!user) return;
    try { res.json({ ok: true, ...(await groups.mine(user)) }); } catch (e) { fail(res, e, 'list'); }
  });
  router.get('/api/group-requests/created', async (req, res) => {
    const user = await person(req, res);
    if (!user) return;
    if (!apps[user.appId]) return res.status(403).json({ ok: false, message: `The app with client ID ${user.appId || '(none)'} is not set up to read group requests.` });
    try { res.json({ ok: true, ...(await groups.created()) }); } catch (e) { fail(res, e, 'created'); }
  });
  return router;
}
