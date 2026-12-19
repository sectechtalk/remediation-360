import { busyStatus, flash, leaving } from './busy.js';
import { RETURN_KEY } from './offboard.js';
import { mountGroupBuilder } from './widgets/group-builder.js';
// Group requests: every group is asked for through the decision tree (here or in Entity 360's Create a group page),
// approved here by someone with the groupApprover or admin role, then created by r360 with the approver's own sign-in.
// The server decides and enforces everything; this page only shows state and sends requests.
const STATE_CLS = { pending: 'warn', running: 'warn', handoff: 'warn', done: 'ok', partial: 'bad', failed: 'bad', interrupted: 'bad', rejected: 'muted', cancelled: 'muted' };
const STATE_LABEL = { pending: 'waiting for approval', running: 'creating now', handoff: 'waiting for a domain admin', done: 'created', partial: 'created with problems', failed: 'not created', interrupted: 'interrupted', rejected: 'rejected', cancelled: 'cancelled' };
const STEP_CLS = { ok: 'ok', failed: 'bad', partial: 'bad', action: 'warn' };
const STEP_LABEL = { check: 'Check people and name', create: 'Create the group', 'external-senders': 'Allow outside senders', team: 'Add a Team', role: 'Assign the Entra role', 'pim-policy': 'PIM activation rules', 'pim-members': 'PIM members', 'pim-owners': 'PIM owners', verify: 'Read back', token: 'Sign-in', handoff: 'Hand off to a domain admin' };
const APPROVE_ROLES = ['groupApprover', 'admin'];
export const DRAFT_STORE = 'r360.groups.draft';
const OPEN = ['pending', 'running', 'handoff'];

export function createGroupsUi({ el, pill, api, view, fmtTime, session, storage = globalThis.localStorage }) {
  const busy = (b, text, msg, fn) => busyStatus(b, text, msg, fn, el);
  const roles = () => session.me?.roles || [];
  const writing = () => Boolean(session.me?.write?.active);
  const me = () => session.me?.user?.oid;
  const approver = () => roles().some(r => APPROVE_ROLES.includes(r));
  let timer = null;

  const elevateButton = () => {
    const w = session.me?.write || {};
    const b = el('button', { className: 'btn', type: 'button', textContent: 'Elevate to write', disabled: !w.canElevate });
    b.title = w.canElevate ? 'Sign in again to start your audited write session, then come back to this page.' : (w.blockedReason || 'Elevate to write is not available.');
    b.onclick = () => {
      try { sessionStorage.setItem(RETURN_KEY, '#groups'); } catch { /* storage blocked: you land on the home page */ }
      leaving(b, 'Opening sign-in…');
      location.href = '/auth/write/start';
    };
    return el('p', { className: 'row-actions' }, b, !w.canElevate && w.blockedReason ? el('span', { className: 'muted', textContent: ` ${w.blockedReason}` }) : null);
  };

  const stepList = steps => el('ol', { className: 'offboard-steps' }, ...steps.map(s => el('li', {},
    pill(s.result === 'action' ? 'a person must act' : s.result, STEP_CLS[s.result] || 'muted'), ' ', el('strong', { textContent: STEP_LABEL[s.step] || s.step || '' }),
    el('div', { className: 'muted', textContent: s.text || '' }))));

  function card(g, d, reload) {
    const msg = el('div', { role: 'status' });
    const buttons = [];
    const mine = g.requesterOid === me();
    const fourEyesBlocks = d.fourEyes === 'enforced' && mine;
    if (g.state === 'pending' && approver() && writing() && !fourEyesBlocks) {
      const b = el('button', { className: 'btn', type: 'button', textContent: g.spec.kind === 'ad' ? 'Approve' : 'Approve and create' });
      b.onclick = () => busy(b, g.spec.kind === 'ad' ? 'Approving…' : 'Approving and creating…', msg, async () => { const r = await api(`/api/groups/${g.id}/approve`, false, { method: 'POST' }); msg.replaceChildren(el('p', { className: 'ok', textContent: r.message })); reload(); });
      const why = el('input', { type: 'text', size: 40, maxLength: 500, placeholder: 'Why it is rejected (the requester sees this)' });
      const r = el('button', { className: 'btn', type: 'button', textContent: 'Reject' });
      r.onclick = () => busy(r, 'Rejecting…', msg, async () => { await api(`/api/groups/${g.id}/reject`, false, { method: 'POST', body: { reason: why.value } }); reload(); });
      buttons.push(b, why, r);
    }
    if (g.state === 'handoff' && approver() && writing()) {
      const c = el('button', { className: 'btn', type: 'button', textContent: 'Confirm synced' });
      c.onclick = () => busy(c, 'Looking for the synced group in Entra…', msg, async () => { await api(`/api/groups/${g.id}/confirm`, false, { method: 'POST' }); reload(); });
      buttons.push(c);
    }
    if (g.state === 'pending' && (mine || approver())) {
      const x = el('button', { className: 'btn', type: 'button', textContent: 'Cancel request' });
      x.onclick = () => busy(x, 'Cancelling…', msg, async () => { await api(`/api/groups/${g.id}/cancel`, false, { method: 'POST', body: { reason: 'cancelled on the Group requests page' } }); reload(); });
      buttons.push(x);
    }
    const ps = el('pre', { className: 'r360-gb-code', textContent: g.powershell });
    const copy = el('button', { className: 'btn', type: 'button', textContent: 'Copy PowerShell' });
    copy.onclick = async () => { try { await navigator.clipboard.writeText(g.powershell); flash(copy, 'Copied'); } catch { flash(copy, 'Select and copy it'); } };
    const notes = [];
    if (g.state === 'pending' && approver() && !writing()) notes.push(el('p', { className: 'muted', textContent: 'Elevate to write to approve it.' }));
    if (g.state === 'pending' && fourEyesBlocks) notes.push(el('p', { className: 'muted', textContent: 'You asked for this group and four-eyes is enforced, so a different approver must approve it.' }));
    return el('div', { className: `card offboard-item state-${g.state}` },
      el('h3', {}, `${g.changeNumber ? `${g.changeNumber} · ` : ''}${g.spec.name}  `, pill(STATE_LABEL[g.state] || g.state, STATE_CLS[g.state] || 'muted'), ' ', pill(g.kindLabel, 'muted'), g.selfApproved ? pill('self-approved (testing)', 'muted') : null),
      el('ul', {}, ...g.about.map(t => el('li', { textContent: t }))),
      el('dl', { className: 'kv' }, ...[
        ['Request', g.id],
        ['Owners', g.spec.owners.join(', ')],
        g.spec.members.length ? ['Members', g.spec.members.join(', ')] : null,
        ['Reason', g.spec.reason],
        ['Asked by', `${g.requesterUpn}, ${fmtTime(g.requestedAt)} (from ${g.via || 'r360'})`],
        ['Approver needs', `${g.approverRole} (active in PIM), plus the groupApprover or admin role in r360`],
        g.approvedBy ? ['Approved by', `${g.approvedBy}, ${fmtTime(g.approvedAt)}`] : null,
        g.summary ? ['Result', g.summary] : null,
        g.mail ? ['Email', g.mail] : null,
        g.groupId ? ['Object id', g.groupId] : null,
        g.closedBy ? [g.state === 'rejected' ? 'Rejected by' : 'Cancelled by', `${g.closedBy}: ${g.closedReason}`] : null,
      ].filter(Boolean).flatMap(([k, v]) => [el('dt', { textContent: k }), el('dd', {}, v)])),
      g.steps?.length ? stepList(g.steps) : null,
      el('details', {}, el('summary', { textContent: 'One-shot PowerShell (what r360 runs)' }), ps, el('div', { className: 'toolbar' }, copy)),
      ...notes, buttons.length ? el('div', { className: 'toolbar' }, ...buttons) : null, msg);
  }

  function permissions(d) {
    return el('details', { className: 'card' },
      el('summary', { textContent: 'Permissions this page needs' }),
      el('p', {}, 'r360-write needs these delegated permissions with admin consent: ', el('strong', { textContent: d.scopes.join(', ') }), '.'),
      el('p', { textContent: 'The approver also needs the Entra role each request names, active in PIM when they approve: Groups Administrator for security and Microsoft 365 groups (plus Teams Administrator to add a Team), Privileged Role Administrator for PIM groups, Exchange Recipient Administrator for distribution lists and mail-enabled security groups. Entra checks the role on every call; r360 cannot do more than the approver can.' }),
      el('p', { className: 'muted' }, 'To add them: run ', el('code', { textContent: 'tools\\Set-R360GroupRequests.ps1 -Apply' }), ' in C:\\path\\to\\remediation-360, then end the write session and elevate again.'));
  }

  function builder(reload) {
    const slot = el('div', { id: 'groups-builder' });
    mountGroupBuilder({
      root: slot, doc: document, storage, draftKey: DRAFT_STORE, buttonClass: 'btn', noteClass: 'muted',
      copy: t => navigator.clipboard.writeText(t),
      submit: async spec => {
        try { const r = await api('/api/groups', false, { method: 'POST', body: { spec } }); return { status: 'filed', message: r.message, id: r.id, changeNumber: r.changeNumber }; }
        catch (e) { return { status: e.status === 400 ? 'invalid' : e.status === 409 ? 'invalid' : 'unreachable', message: e.message }; }
      },
      onFiled: () => reload(),
    });
    return slot;
  }

  async function page() {
    clearInterval(timer);
    const body = el('div', {}, el('p', { className: 'muted', textContent: 'Loading...' }));
    const top = el('div');
    view().replaceChildren(
      el('h1', { textContent: 'Group requests' }),
      el('p', { className: 'guide-lead', textContent: 'Every new group starts here or on Entity 360\'s Create a group page: answer the questions, and the request carries the exact parameters and the one-shot PowerShell. A groupApprover approves it, then r360 creates the group with the approver\'s own sign-in and reads it back.' }),
      top, body);
    const load = async () => {
      let d;
      try { d = await api('/api/groups'); } catch (e) { body.replaceChildren(el('p', { className: 'error', textContent: e.message })); return; }
      const open = d.items.filter(g => OPEN.includes(g.state));
      const done = d.items.filter(g => !open.includes(g));
      body.replaceChildren(
        el('h2', { textContent: `Waiting or running (${open.length})` }),
        open.length ? el('div', { className: 'cards offboard-list' }, ...open.map(g => card(g, d, load))) : el('p', { className: 'muted', textContent: 'Nothing is waiting.' }),
        el('h2', { textContent: `Last 60 days (${done.length})` }),
        done.length ? el('div', { className: 'cards offboard-list' }, ...done.map(g => card(g, d, load))) : el('p', { className: 'muted', textContent: 'No finished group requests.' }),
        el('p', { className: 'muted', textContent: `Four-eyes is ${d.fourEyes === 'enforced' ? 'enforced: the person who asked cannot approve' : 'in testing mode: the person who asked may approve, and it is recorded as self-approved'}. Every step is in Audit, and each request is an R360-CHG change.` }));
      clearInterval(timer);
      if (d.items.some(g => g.state === 'running') && location.hash.startsWith('#groups')) timer = setInterval(() => { if (!location.hash.startsWith('#groups')) clearInterval(timer); else load(); }, 5000);
      if (!top.dataset.ready) {
        top.dataset.ready = '1';
        const parts = [el('h2', { textContent: 'New group request' }), builder(load), el('h2', { textContent: 'Permissions' }), permissions(d)];
        if (approver() && !writing()) parts.push(el('div', { className: 'card' }, el('p', { textContent: 'To approve requests, start a write session first. You sign in again and this page comes back.' }), elevateButton()));
        top.replaceChildren(...parts);
      }
    };
    load();
  }
  return { page };
}
