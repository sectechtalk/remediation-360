// Group creation decision tree, shared by every 360 app (Aaron, 2026-12-12: "I want ALL group creation to go through a
// workflow that will generate the proper parameters to one-shot create a group ... sent to r360 for approval. Once
// approved on r360, r360 then does the group creation.").
// r360 serves this module at /widgets/group-builder.js. Entity 360 imports it into its Create a group page, and r360's
// own Group requests page imports it too, so the questions, the rules and the PowerShell are written once.
// r360's server imports validateSpec() and renderPowerShell() from this same file: what the requester previews is what
// the approver reads and what r360 runs.
// Pure ES module: no imports, no inline style (the host page's CSP stays style-src 'self'). Class names start r360-gb-.
export const BUILDER_VERSION = 1;
export const LIMITS = { name: 64, nickname: 64, description: 300, reason: 500, owners: 5, members: 20, rule: 1000, specJson: 3600 };

// The six things the tree can end in.
export const KINDS = Object.freeze({
  pim: { label: 'PIM role-assignable group', short: 'PIM group', prefix: 'PIM-', made: 'Entra ID',
    gives: 'Privileged access that members switch on in PIM for a few hours at a time. Day to day they hold nothing.' },
  security: { label: 'Security group', short: 'Security group', prefix: 'SG-', made: 'Entra ID',
    gives: 'Access to whatever you assign the group to: apps, Conditional Access, licences, Azure roles, SharePoint or Teams files. No email address.' },
  ad: { label: 'AD security group (contoso.example)', short: 'AD group', prefix: 'AD-', made: 'Active Directory, synced by Connect Sync',
    gives: 'Access to on-prem file shares and servers through NTFS permissions. Cloud-only groups have no on-prem SID, so a share cannot use them.' },
  m365: { label: 'Microsoft 365 group', short: 'Microsoft 365 group', prefix: 'M365-', made: 'Entra ID',
    gives: 'A shared mailbox and calendar, a SharePoint site, a Planner board and a OneNote notebook, plus a Team if Teams was ticked.' },
  mesg: { label: 'Mail-enabled security group', short: 'Mail-enabled security group', prefix: 'MESG-', made: 'Exchange Online',
    gives: 'An email address that delivers to every member, and access to resources like a security group. Members are managed in Exchange, not Entra.' },
  dl: { label: 'Distribution list', short: 'Distribution list', prefix: 'DL-', made: 'Exchange Online',
    gives: 'An email address that delivers to every member. It grants no access to anything.' },
});

// Question 4 names each Microsoft 365 function so nobody has to guess what a "Microsoft 365 group" grants.
export const M365_FEATURES = Object.freeze([
  ['teams', 'Teams', 'A team with chat channels, meetings and a Files tab', 'Only if ticked: r360 adds a Team to the group'],
  ['mailbox', 'Shared mailbox', 'A group inbox at the group\'s address; replies come from the group', 'Always comes with the group'],
  ['calendar', 'Shared calendar', 'One calendar every member can see and book', 'Always comes with the group'],
  ['sharepoint', 'SharePoint site', 'A team site and document library; members edit, visitors read', 'Always comes with the group'],
  ['planner', 'Planner', 'A task board shared by the group', 'Always comes with the group'],
  ['onenote', 'OneNote', 'A shared notebook stored in the site', 'Always comes with the group'],
  ['loop', 'Loop workspace', 'A Loop workspace tied to the group', 'If your licences include Loop'],
]);

// Entra roles a PIM group can hold (role template ids). Approval to activate is on by default for the starred ones.
export const ENTRA_ROLES = Object.freeze([
  ['62e90394-69f5-4237-9190-012177145e10', 'Global Administrator', true],
  ['e8611ab8-c189-46e8-94e1-60213ab1f814', 'Privileged Role Administrator', true],
  ['7be44c8a-adaf-4e2a-84d6-ab2649e08a13', 'Privileged Authentication Administrator', true],
  ['194ae4cb-b126-40b2-bd5b-6091b380977d', 'Security Administrator', true],
  ['29232cdf-9323-42fd-ade2-1d097af3e4de', 'Exchange Administrator', true],
  ['b1be1c3e-b65d-4f19-8427-f6fa0d97feb9', 'Conditional Access Administrator', true],
  ['f28a1f50-f6e7-4571-818b-6a12f2af6b6c', 'SharePoint Administrator', false],
  ['69091246-20e8-4a56-aa4d-066075b2a7a8', 'Teams Administrator', false],
  ['3a2c62db-5318-420d-8d74-23affee5d9d5', 'Intune Administrator', false],
  ['fe930be7-5e62-47db-91af-98c3a49a38b1', 'User Administrator', false],
  ['fdd7a751-b60b-444a-984c-02652fe8fa1c', 'Groups Administrator', false],
  ['729827e3-9c14-49f7-bb1b-9608f156bbb8', 'Helpdesk Administrator', false],
  ['c4e39bd9-1100-46d3-8c65-fb160da0071f', 'Authentication Administrator', false],
  ['9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3', 'Application Administrator', false],
  ['158c047a-c907-4556-b7ef-446551a6b5f7', 'Cloud Application Administrator', false],
  ['31392ffb-586c-42d1-9346-e59415a2cc4e', 'Exchange Recipient Administrator', false],
  ['17315797-102d-40b4-93e0-432062caca18', 'Compliance Administrator', false],
  ['4d6ac14f-3453-41d0-bef9-a3e0c569773a', 'License Administrator', false],
  ['b0f54661-2d74-4c50-afa3-1ec803f12efe', 'Billing Administrator', false],
  ['f2ef992c-3afb-46b9-b7cf-a126ee74c451', 'Global Reader', false],
  ['5d6b6bb7-de71-4623-b4af-96380a352509', 'Security Reader', false],
]);
export const roleName = id => ENTRA_ROLES.find(r => r[0] === id)?.[1] || '';

// The tree. Each question lists its options; next(answers) says which question comes after it.
export const QUESTIONS = Object.freeze({
  privileged: { n: 1, text: 'Will members get admin or other privileged access?', help: 'An Entra admin role (Exchange Admin, Intune Admin and so on), owner rights in Azure, or anything you would want them to switch on only when needed.',
    options: [['yes', 'Yes, privileged access'], ['no', 'No']] },
  holds: { n: 2, text: 'What will the group hold?', help: 'An Entra role is assigned to the group itself, so the group must be role-assignable. That can only be set when the group is created.',
    options: [['entraRole', 'An Entra admin role'], ['other', 'An Azure role or app access (assigned to the group afterwards)']] },
  mail: { n: 2, text: 'Will this group receive email?', help: 'People send to an address like team@yourcompany.com and every member gets it.',
    options: [['yes', 'Yes'], ['no', 'No']] },
  m365: { n: 3, text: 'Does it need any of these Microsoft 365 workspaces?', help: 'Tick everything the group will use. Any tick makes it a Microsoft 365 group, which always brings the mailbox, calendar, site, Planner and OneNote.',
    multi: true, options: M365_FEATURES.map(([k, l]) => [k, l]) },
  mailResources: { n: 4, text: 'Will it also grant access to resources?', help: 'File shares, SharePoint folders, apps. If yes it becomes a mail-enabled security group; if it only delivers email, a distribution list.',
    options: [['yes', 'Yes, email and access'], ['no', 'No, email only']] },
  external: { n: 5, text: 'Who may send email to it?', help: 'Internal only blocks spam and phishing sent straight to the group address. Allow outside senders for vendors, customers or web forms.',
    options: [['internal', 'People in the company only'], ['external', 'Also people outside the company']] },
  resources: { n: 3, text: 'What will it grant access to?', help: 'On-prem file shares check NTFS permissions against Active Directory, so they need a group in contoso.example.',
    options: [['cloud', 'Cloud: apps, SharePoint or Teams files, Azure, licences, Conditional Access'], ['onprem', 'An on-prem file share or server (contoso.example)'], ['none', 'Nothing yet: it just groups people']] },
});

const ORDER = ['privileged', 'holds', 'mail', 'm365', 'mailResources', 'external', 'resources'];
// The questions that apply to these answers, in order, as far as they have been answered (plus the next open one).
export function path(a = {}) {
  const out = ['privileged'];
  if (a.privileged === 'yes') out.push('holds');
  else if (a.privileged === 'no') {
    out.push('mail');
    if (a.mail === 'yes') {
      out.push('m365');
      if (Array.isArray(a.m365)) {
        if (!a.m365.length) out.push('mailResources');
        if (a.m365.length || a.mailResources) out.push('external');
      }
    } else if (a.mail === 'no') out.push('resources');
  }
  return out;
}
export const answered = (a, q) => (QUESTIONS[q].multi ? Array.isArray(a?.[q]) : Boolean(a?.[q]));
export const nextQuestion = (a = {}) => path(a).find(q => !answered(a, q)) || null;
// Drops every answer after question q (used when the person changes an earlier answer).
export function resetAfter(a, q) {
  const keep = {};
  for (const k of path(a)) { if (a[k] !== undefined) keep[k] = a[k]; if (k === q) break; }
  return keep;
}

// The outcome, once every question on the path is answered; null before that.
export function decide(a = {}) {
  if (nextQuestion(a)) return null;
  if (a.privileged === 'yes') return 'pim';
  if (a.mail === 'yes') return a.m365.length ? 'm365' : a.mailResources === 'yes' ? 'mesg' : 'dl';
  return a.resources === 'onprem' ? 'ad' : 'security';
}

// ---- the spec: the one-shot parameters r360 validates and runs ----
const UPN = /^[A-Za-z0-9._%+'#-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;
const NAME = /^[A-Za-z0-9][A-Za-z0-9 ._()&-]*$/;
const NICK = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const OU = /^(?:(?:OU|CN)=[^,=\r\n"<>;+\\#]{1,64},)+(?:DC=[A-Za-z0-9-]{1,63},)*DC=[A-Za-z0-9-]{1,63}$/i;
const CONTROL = /[\u0000-\u001f\u007f`]/;
export const nicknameFor = name => String(name || '').replace(/[^A-Za-z0-9._-]+/g, '').replace(/^[._-]+/, '').slice(0, LIMITS.nickname);
const list = v => (Array.isArray(v) ? v : String(v || '').split(/[\s,;]+/)).map(x => String(x).trim()).filter(Boolean);
const uniq = xs => [...new Map(xs.map(x => [x.toLowerCase(), x])).values()];
const bool = (v, d) => (v === undefined ? d : v === true);

export const PIM_DEFAULTS = Object.freeze({ assignment: 'eligible', eligibleDays: 365, maxHours: 4, mfa: true, justification: true, ticket: true, ownersEligible: false });

// Builds a spec from the answers and the details form. Not validated: call validateSpec on the result.
export function buildSpec(answers, d = {}) {
  const kind = decide(answers);
  const name = String(d.name || '').trim();
  const s = { v: BUILDER_VERSION, kind, name, nickname: String(d.nickname || '').trim() || nicknameFor(name), description: String(d.description || '').trim(),
    owners: uniq(list(d.owners)), members: uniq(list(d.members)), reason: String(d.reason || '').trim(), answers: { ...answers } };
  if (kind === 'security' || kind === 'm365') {
    s.membership = d.membership === 'dynamic' ? 'dynamic' : 'assigned';
    if (s.membership === 'dynamic') { s.rule = String(d.rule || '').trim(); s.members = []; }
  }
  if (kind === 'm365') { s.visibility = d.visibility === 'Public' ? 'Public' : 'Private'; s.teams = answers.m365.includes('teams'); s.features = [...answers.m365]; }
  if (kind === 'm365' || kind === 'mesg' || kind === 'dl') s.externalSenders = answers.external === 'external';
  if (kind === 'pim') {
    const role = answers.holds === 'entraRole' ? String(d.roleId || '') : '';
    s.pim = { holds: answers.holds, roleId: role, roleName: roleName(role), assignment: d.assignment === 'active' ? 'active' : 'eligible',
      eligibleDays: Number(d.eligibleDays ?? PIM_DEFAULTS.eligibleDays), maxHours: Number(d.maxHours ?? PIM_DEFAULTS.maxHours),
      mfa: bool(d.mfa, true), justification: bool(d.justification, true), ticket: bool(d.ticket, true),
      approval: d.approval === undefined ? Boolean(ENTRA_ROLES.find(r => r[0] === role)?.[2]) : d.approval === true, ownersEligible: bool(d.ownersEligible, false) };
  }
  if (kind === 'ad') s.ad = { scope: ['DomainLocal', 'Global', 'Universal'].includes(d.scope) ? d.scope : 'DomainLocal', ou: String(d.ou || '').trim() };
  return s;
}

// Every rule r360 enforces. Returns a list of problems a person can act on (empty = valid).
export function validateSpec(s) {
  const bad = [];
  if (!s || typeof s !== 'object') return ['The request is empty.'];
  if (s.v !== BUILDER_VERSION) bad.push('This request was made by another version of the group builder. Reload the page and build it again.');
  if (!KINDS[s.kind]) { bad.push('Answer every question so the group type is decided.'); return bad; }
  const name = String(s.name || '');
  if (name.length < 3 || name.length > LIMITS.name || !NAME.test(name) || /\s{2}|\s$/.test(name)) bad.push(`Name: 3 to ${LIMITS.name} characters, letters, digits, spaces and . _ - ( ) & only, starting with a letter or digit.`);
  const nick = String(s.nickname || '');
  if (nick.length < 1 || nick.length > LIMITS.nickname || !NICK.test(nick)) bad.push(`Alias: 1 to ${LIMITS.nickname} characters, letters, digits and . _ - only.`);
  if (String(s.description || '').length > LIMITS.description || CONTROL.test(s.description || '')) bad.push(`Description: at most ${LIMITS.description} characters on one line, no backticks.`);
  const reason = String(s.reason || '');
  if (reason.length < 10 || reason.length > LIMITS.reason || CONTROL.test(reason)) bad.push(`Reason: 10 to ${LIMITS.reason} characters on one line. It goes on the change and in the audit trail.`);
  const owners = Array.isArray(s.owners) ? s.owners : [];
  const members = Array.isArray(s.members) ? s.members : [];
  if (owners.length < 1 || owners.length > LIMITS.owners) bad.push(`Owners: 1 to ${LIMITS.owners} people. Two is better, so the group is never ownerless.`);
  if (members.length > LIMITS.members) bad.push(`Members: at most ${LIMITS.members} in the request. Add more afterwards.`);
  for (const u of [...owners, ...members]) if (!UPN.test(String(u))) { bad.push(`"${String(u).slice(0, 80)}" is not a sign-in name like someone@contoso.com.`); break; }
  if (s.kind === 'security' || s.kind === 'm365') {
    if (!['assigned', 'dynamic'].includes(s.membership)) bad.push('Choose assigned or dynamic membership.');
    if (s.membership === 'dynamic') {
      const rule = String(s.rule || '');
      if (rule.length < 8 || rule.length > LIMITS.rule || CONTROL.test(rule) || !/^\(?\s*(user|device)\./i.test(rule)) bad.push(`Dynamic rule: 8 to ${LIMITS.rule} characters on one line, starting with user. or device., for example (user.department -eq "Finance").`);
      if (members.length) bad.push('A dynamic group takes its members from the rule, so leave Members empty.');
    }
  }
  if (s.kind === 'm365' && !['Private', 'Public'].includes(s.visibility)) bad.push('Choose Private or Public.');
  if (['m365', 'mesg', 'dl'].includes(s.kind) && typeof s.externalSenders !== 'boolean') bad.push('Say who may send email to the group.');
  if (s.kind === 'pim') {
    const p = s.pim || {};
    if (!['entraRole', 'other'].includes(p.holds)) bad.push('Say what the PIM group will hold.');
    if (p.holds === 'entraRole' && !roleName(p.roleId)) bad.push('Pick the Entra role the group will hold.');
    if (!['eligible', 'active'].includes(p.assignment)) bad.push('Choose eligible or active membership.');
    if (!Number.isInteger(p.eligibleDays) || p.eligibleDays < 1 || p.eligibleDays > 365) bad.push('Membership length: 1 to 365 days.');
    if (!Number.isInteger(p.maxHours) || p.maxHours < 1 || p.maxHours > 24) bad.push('Activation length: 1 to 24 hours.');
    for (const k of ['mfa', 'justification', 'ticket', 'approval', 'ownersEligible']) if (typeof p[k] !== 'boolean') { bad.push('PIM settings are incomplete. Build the request again.'); break; }
    if (!members.length) bad.push('A PIM group needs at least one member to make eligible.');
  }
  if (s.kind === 'ad') {
    if (!['DomainLocal', 'Global', 'Universal'].includes(s.ad?.scope)) bad.push('Choose the AD group scope.');
    if (!OU.test(String(s.ad?.ou || ''))) bad.push('OU: the full distinguished name, for example OU=Groups,DC=sec,DC=local.');
    if (nick.length > 20) bad.push('Alias (the pre-Windows 2000 name in AD): at most 20 characters.');
  }
  if (JSON.stringify(s).length > LIMITS.specJson) bad.push('The request is too large. Use fewer members and add them afterwards.');
  return bad;
}

// The clean spec r360 stores: only known fields, whatever else the body carried.
export function cleanSpec(s) {
  const out = { v: s.v, kind: s.kind, name: s.name, nickname: s.nickname, description: s.description || '', owners: [...s.owners], members: [...(s.members || [])], reason: s.reason };
  if (s.kind === 'security' || s.kind === 'm365') { out.membership = s.membership; if (s.membership === 'dynamic') out.rule = s.rule; }
  if (s.kind === 'm365') { out.visibility = s.visibility; out.teams = s.teams === true; out.features = (Array.isArray(s.features) ? s.features : []).filter(f => M365_FEATURES.some(([k]) => k === f)); }
  if (['m365', 'mesg', 'dl'].includes(s.kind)) out.externalSenders = s.externalSenders;
  if (s.kind === 'pim') { const p = s.pim; out.pim = { holds: p.holds, roleId: p.holds === 'entraRole' ? p.roleId : '', roleName: p.holds === 'entraRole' ? roleName(p.roleId) : '', assignment: p.assignment, eligibleDays: p.eligibleDays, maxHours: p.maxHours, mfa: p.mfa, justification: p.justification, ticket: p.ticket, approval: p.approval, ownersEligible: p.ownersEligible }; }
  if (s.kind === 'ad') out.ad = { scope: s.ad.scope, ou: s.ad.ou };
  return out;
}

// Plain-language lines describing what the group will be (shown to the requester and the approver).
export function describe(s) {
  const k = KINDS[s.kind];
  const lines = [`${k.label}, made in ${k.made}.`, k.gives];
  if (s.membership === 'dynamic') lines.push(`Members come from the rule ${s.rule}.`);
  if (s.kind === 'm365') lines.push(`${s.visibility} group${s.teams ? ', with a Team' : ', no Team'}.`);
  if (typeof s.externalSenders === 'boolean') lines.push(s.externalSenders ? 'People outside the company can email it.' : 'Only people in the company can email it.');
  if (s.kind === 'pim') {
    const p = s.pim;
    lines.push(p.holds === 'entraRole' ? `The group holds the Entra role ${p.roleName}; it is role-assignable.` : 'The group holds an Azure role or app access, assigned to it after it is made.');
    lines.push(`${s.members.length} member(s) ${p.assignment === 'eligible' ? 'eligible' : 'ACTIVE (standing access)'} for ${p.eligibleDays} days. Activation lasts up to ${p.maxHours} hour(s) and needs ${[p.mfa && 'MFA', p.justification && 'a reason', p.ticket && 'a ticket number', p.approval && 'an owner\'s approval'].filter(Boolean).join(', ') || 'nothing extra'}.`);
  }
  if (s.kind === 'ad') lines.push(`${s.ad.scope} group in ${s.ad.ou || "the OU you give"}. r360 cannot reach contoso.example, so a domain admin runs the command after approval.`);
  return lines;
}

// ---- PowerShell: the one-shot equivalent of what r360 runs ----
// Every value is a single-quoted literal with quotes doubled (PowerShell treats the curly quotes as quotes too), and
// every value was validated first. Free text never becomes code.
export const psq = v => `'${String(v ?? '').replace(/['‘’‚‛]/g, m => m + m)}'`;
const psArr = xs => (xs.length ? `@(${xs.map(psq).join(', ')})` : '@()');
const GRAPH = 'https://graph.microsoft.com/v1.0';
// The Graph permissions each kind needs, for Connect-MgGraph -Scopes.
export function graphScopesFor(s) {
  if (s.kind === 'pim') return ['Group.ReadWrite.All', 'User.Read.All', 'RoleManagement.ReadWrite.Directory', 'PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup', 'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup', 'RoleManagementPolicy.ReadWrite.AzureADGroup'];
  if (s.kind === 'm365' && s.teams) return ['Group.ReadWrite.All', 'User.Read.All', 'Team.Create'];
  if (s.kind === 'security' || s.kind === 'm365') return ['Group.ReadWrite.All', 'User.Read.All'];
  return [];
}
// The Entra role the approver (or whoever runs the script) needs.
export function rolesFor(s) {
  if (s.kind === 'pim') return 'Privileged Role Administrator';
  if (s.kind === 'mesg' || s.kind === 'dl') return 'Exchange Recipient Administrator';
  if (s.kind === 'ad') return 'Domain Admins or a delegated OU admin in contoso.example';
  return s.kind === 'm365' && s.teams ? 'Groups Administrator and Teams Administrator' : 'Groups Administrator';
}

// The PIM policy rule bodies (shared by the PowerShell and by r360's runner).
export function pimRules(p, approverIds = []) {
  const target = level => ({ caller: level === 'Eligibility' ? 'Admin' : 'EndUser', operations: ['All'], level, inheritableSettings: [], enforcedSettings: [] });
  return [
    { '@odata.type': '#microsoft.graph.unifiedRoleManagementPolicyExpirationRule', id: 'Expiration_EndUser_Assignment', isExpirationRequired: true, maximumDuration: `PT${p.maxHours}H`, target: target('Assignment') },
    { '@odata.type': '#microsoft.graph.unifiedRoleManagementPolicyEnablementRule', id: 'Enablement_EndUser_Assignment', enabledRules: [p.mfa && 'MultiFactorAuthentication', p.justification && 'Justification', p.ticket && 'Ticketing'].filter(Boolean), target: target('Assignment') },
    { '@odata.type': '#microsoft.graph.unifiedRoleManagementPolicyApprovalRule', id: 'Approval_EndUser_Assignment', target: target('Assignment'),
      setting: { isApprovalRequired: p.approval, isApprovalRequiredForExtension: false, isRequestorJustificationRequired: true, approvalMode: 'SingleStage',
        approvalStages: [{ approvalStageTimeOutInDays: 1, isApproverJustificationRequired: true, escalationTimeInMinutes: 0, isEscalationEnabled: false,
          primaryApprovers: p.approval ? approverIds.map(id => ({ '@odata.type': '#microsoft.graph.singleUser', userId: id })) : [], escalationApprovers: [] }] } },
    { '@odata.type': '#microsoft.graph.unifiedRoleManagementPolicyExpirationRule', id: 'Expiration_Admin_Eligibility', isExpirationRequired: true, maximumDuration: `P${p.eligibleDays}D`, target: target('Eligibility') },
  ];
}

// changeNumber: 'R360-CHG-123' once r360 has filed it, else a placeholder comment.
export function renderPowerShell(s, { changeNumber = '' } = {}) {
  const k = KINDS[s.kind];
  const L = [];
  const ticket = changeNumber || 'group request';
  L.push(`# ${changeNumber ? `${changeNumber}: ` : ''}create ${k.label} ${s.name}`);
  L.push(s.kind === 'ad' ? `# Run on a domain-joined admin PC as ${rolesFor(s)}. r360 cannot reach contoso.example, so a person runs this after approval.`
    : `# Run in PowerShell 7 as someone holding ${rolesFor(s)}. r360 makes these same calls when the request is approved.`);
  if (s.kind === 'ad') {
    L.push('#Requires -Modules ActiveDirectory');
    L.push(`$ownerUpn = ${psq(s.owners[0])}`);
    L.push('$owner = Get-ADUser -Filter { UserPrincipalName -eq $ownerUpn }');
    L.push(`New-ADGroup -Name ${psq(s.name)} -SamAccountName ${psq(s.nickname)} -GroupCategory Security -GroupScope ${s.ad.scope} -Path ${psq(s.ad.ou)}${s.description ? ` -Description ${psq(s.description)}` : ''} -ManagedBy $owner.DistinguishedName`);
    if (s.members.length) {
      L.push(`foreach ($upn in ${psArr(s.members)}) {`);
      L.push(`  Add-ADGroupMember -Identity ${psq(s.nickname)} -Members (Get-ADUser -Filter { UserPrincipalName -eq $upn })`);
      L.push('}');
    }
    L.push(`Get-ADGroup -Identity ${psq(s.nickname)} -Properties Description, ManagedBy | Format-List Name, GroupScope, DistinguishedName, Description, ManagedBy`);
    L.push('# Connect Sync brings it to Entra on its next cycle (about 30 minutes).');
    return L.join('\n');
  }
  if (s.kind === 'mesg' || s.kind === 'dl') {
    L.push('#Requires -Modules ExchangeOnlineManagement');
    L.push('Connect-ExchangeOnline -ShowBanner:$false');
    L.push('$params = @{');
    L.push(`  Name = ${psq(s.name)}`);
    L.push(`  DisplayName = ${psq(s.name)}`);
    L.push(`  Alias = ${psq(s.nickname)}`);
    L.push(`  Type = ${psq(s.kind === 'mesg' ? 'Security' : 'Distribution')}`);
    L.push(`  ManagedBy = ${psArr(s.owners)}`);
    if (s.members.length) L.push(`  Members = ${psArr(s.members)}`);
    L.push('  MemberJoinRestriction = \'Closed\'');
    L.push('  MemberDepartRestriction = \'Closed\'');
    L.push(`  RequireSenderAuthenticationEnabled = $${!s.externalSenders}`);
    if (s.description) L.push(`  Notes = ${psq(s.description)}`);
    L.push('}');
    L.push('$g = New-DistributionGroup @params');
    L.push('Get-DistributionGroup -Identity $g.Identity | Format-List DisplayName, PrimarySmtpAddress, GroupType, RequireSenderAuthenticationEnabled, ExternalDirectoryObjectId');
    return L.join('\n');
  }
  // Graph: security, PIM, Microsoft 365. Only Microsoft.Graph.Authentication is needed; the calls are plain REST.
  L.push('#Requires -Modules Microsoft.Graph.Authentication');
  L.push(`Connect-MgGraph -NoWelcome -Scopes ${graphScopesFor(s).map(psq).join(', ')}`);
  L.push(`$userId = { param($upn) (Invoke-MgGraphRequest GET "${GRAPH}/users/$([uri]::EscapeDataString($upn))?\`$select=id").id }`);
  L.push(`$ownerIds = ${psArr(s.owners)} | ForEach-Object { & $userId $_ }`);
  const pim = s.kind === 'pim';
  if (s.members.length) L.push(`$memberIds = ${psArr(s.members)} | ForEach-Object { & $userId $_ }`);
  L.push('$body = @{');
  L.push(`  displayName = ${psq(s.name)}`);
  if (s.description) L.push(`  description = ${psq(s.description)}`);
  L.push(`  mailNickname = ${psq(s.nickname)}`);
  if (s.kind === 'm365') {
    L.push('  mailEnabled = $true', '  securityEnabled = $false', `  visibility = ${psq(s.visibility)}`);
    L.push(`  groupTypes = @('Unified'${s.membership === 'dynamic' ? ", 'DynamicMembership'" : ''})`);
  } else {
    L.push('  mailEnabled = $false', '  securityEnabled = $true');
    if (s.membership === 'dynamic') L.push("  groupTypes = @('DynamicMembership')");
    if (pim && s.pim.holds === 'entraRole') L.push('  isAssignableToRole = $true');
  }
  if (s.membership === 'dynamic') L.push(`  membershipRule = ${psq(s.rule)}`, "  membershipRuleProcessingState = 'On'");
  const ownersBound = !(pim && s.pim.ownersEligible);
  if (ownersBound) L.push(`  'owners@odata.bind' = @($ownerIds | ForEach-Object { "${GRAPH}/users/$_" })`);
  if (!pim && s.members.length) L.push(`  'members@odata.bind' = @($memberIds | ForEach-Object { "${GRAPH}/users/$_" })`);
  L.push('}');
  L.push(`$group = Invoke-MgGraphRequest POST '${GRAPH}/groups' -Body ($body | ConvertTo-Json -Depth 5) -ContentType 'application/json'`);
  if (s.kind === 'm365' && s.externalSenders) L.push(`Invoke-MgGraphRequest PATCH "${GRAPH}/groups/$($group.id)" -Body '{"allowExternalSenders":true}' -ContentType 'application/json'`);
  if (s.kind === 'm365' && s.teams) {
    L.push('# A new group takes a few minutes to reach Teams, so this retries.');
    L.push(`$team = @{ 'template@odata.bind' = "${GRAPH}/teamsTemplates('standard')"; 'group@odata.bind' = "${GRAPH}/groups('$($group.id)')" } | ConvertTo-Json`);
    L.push(`foreach ($try in 1..8) { try { Invoke-MgGraphRequest POST '${GRAPH}/teams' -Body $team -ContentType 'application/json'; break } catch { if ($try -eq 8) { throw }; Start-Sleep -Seconds 30 } }`);
  }
  if (pim) {
    const p = s.pim;
    if (p.holds === 'entraRole') {
      L.push(`# The group holds the role; people get it only through PIM membership.`);
      L.push(`Invoke-MgGraphRequest POST '${GRAPH}/roleManagement/directory/roleAssignments' -Body (@{ principalId = $group.id; roleDefinitionId = ${psq(p.roleId)}; directoryScopeId = '/' } | ConvertTo-Json) -ContentType 'application/json'  # ${p.roleName}`);
    }
    L.push('# PIM for Groups answers 404 for about a minute after a group is made, so these retry.');
    L.push('function Invoke-Retry([scriptblock]$Call) { foreach ($try in 1..8) { try { return & $Call } catch { if ($try -eq 8) { throw }; Start-Sleep -Seconds 15 } } }');
    L.push(`$assignment = Invoke-Retry { Invoke-MgGraphRequest GET "${GRAPH}/policies/roleManagementPolicyAssignments?\`$filter=scopeId eq '$($group.id)' and scopeType eq 'Group' and roleDefinitionId eq 'member'" }`);
    L.push(`$rules = "${GRAPH}/policies/roleManagementPolicies/$($assignment.value[0].policyId)/rules"`);
    for (const rule of pimRules(p, [])) {
      const json = JSON.stringify(rule).replace(/'/g, "''");
      if (rule.id === 'Approval_EndUser_Assignment' && p.approval) {
        L.push(`$approval = '${json}' | ConvertFrom-Json -Depth 10`);
        L.push(`$approval.setting.approvalStages[0].primaryApprovers = @($ownerIds | ForEach-Object { @{ '@odata.type' = '#microsoft.graph.singleUser'; userId = $_ } })`);
        L.push(`Invoke-MgGraphRequest PATCH "$rules/${rule.id}" -Body ($approval | ConvertTo-Json -Depth 10) -ContentType 'application/json'`);
      } else L.push(`Invoke-MgGraphRequest PATCH "$rules/${rule.id}" -Body '${json}' -ContentType 'application/json'`);
    }
    const kindPath = p.assignment === 'active' ? 'assignmentScheduleRequests' : 'eligibilityScheduleRequests';
    const sched = `@{ startDateTime = (Get-Date).ToUniversalTime().ToString('o'); expiration = @{ type = 'afterDuration'; duration = 'P${p.eligibleDays}D' } }`;
    L.push(`foreach ($id in $memberIds) {`);
    L.push(`  $req = @{ accessId = 'member'; principalId = $id; groupId = $group.id; action = 'adminAssign'; justification = ${psq(ticket)}; scheduleInfo = ${sched} } | ConvertTo-Json -Depth 5`);
    L.push(`  Invoke-Retry { Invoke-MgGraphRequest POST '${GRAPH}/identityGovernance/privilegedAccess/group/${kindPath}' -Body $req -ContentType 'application/json' }`);
    L.push('}');
    if (p.ownersEligible) {
      L.push(`foreach ($id in $ownerIds) {`);
      L.push(`  $req = @{ accessId = 'owner'; principalId = $id; groupId = $group.id; action = 'adminAssign'; justification = ${psq(ticket)}; scheduleInfo = ${sched} } | ConvertTo-Json -Depth 5`);
      L.push(`  Invoke-Retry { Invoke-MgGraphRequest POST '${GRAPH}/identityGovernance/privilegedAccess/group/eligibilityScheduleRequests' -Body $req -ContentType 'application/json' }`);
      L.push('}');
    }
  }
  L.push(`Invoke-MgGraphRequest GET "${GRAPH}/groups/$($group.id)?\`$select=id,displayName,mail,groupTypes,securityEnabled,mailEnabled,isAssignableToRole"`);
  return L.join('\n');
}

// ---- the form ----
/**
 * Renders the tree into root.
 * submit(spec) -> Promise<{ status, message, id?, changeNumber? }>; status 'filed' means r360 has it. It should not throw.
 * storage/draftKey keep the unsent answers in the browser.
 */
export function mountGroupBuilder({ root, submit, storage = globalThis.localStorage, draftKey, doc = globalThis.document, buttonClass = 'btn', noteClass = 'r360-gb-note', onFiled = () => {}, copy = t => globalThis.navigator?.clipboard?.writeText(t) }) {
  if (!root || typeof submit !== 'function' || !draftKey) throw new Error('mountGroupBuilder needs root, submit and draftKey.');
  const el = (tag, props = {}, ...kids) => { const n = doc.createElement(tag); for (const [k, v] of Object.entries(props)) { if (k === 'data') for (const [dk, dv] of Object.entries(v)) n.dataset[dk] = dv; else n[k] = v; } for (const c of kids) if (c != null) n.append(c); return n; };
  let state = { answers: {}, details: {} };
  try { const d = JSON.parse(storage?.getItem(draftKey) || 'null'); if (d && typeof d === 'object') state = { answers: d.answers || {}, details: d.details || {} }; } catch { /* no draft */ }
  const save = () => { try { storage?.setItem(draftKey, JSON.stringify(state)); } catch { /* private window */ } };
  let busy = false;
  const status = el('p', { className: noteClass, id: 'r360-gb-status' });
  status.setAttribute('role', 'status');
  const show = (tone, text) => { status.className = `${noteClass}${tone ? ` r360-gb-${tone}` : ''}`; status.textContent = text; };

  const trail = el('ol', { className: 'r360-gb-path', id: 'r360-gb-path' });
  const ask = el('div', { className: 'r360-gb-ask', id: 'r360-gb-ask' });
  const result = el('div', { className: 'r360-gb-result', id: 'r360-gb-result' });
  const box = el('div', { className: 'r360-gb', id: 'r360-gb' }, trail, ask, result, status);
  root.replaceChildren(box);

  const optLabel = (q, v) => QUESTIONS[q].options.find(o => o[0] === v)?.[1] || v;
  const answerText = q => { const v = state.answers[q]; return QUESTIONS[q].multi ? (v.length ? v.map(x => optLabel(q, x)).join(', ') : 'None of these') : optLabel(q, v); };

  function drawTrail() {
    trail.replaceChildren(...path(state.answers).filter(q => answered(state.answers, q)).map(q => {
      const change = el('button', { type: 'button', className: `${buttonClass} r360-gb-change`, textContent: 'Change', data: { busy: 'none', q } });
      change.addEventListener('click', () => { state.answers = resetAfter(state.answers, q); delete state.answers[q]; save(); draw(); });
      return el('li', {}, el('span', { className: 'r360-gb-q', textContent: QUESTIONS[q].text }), ' ', el('b', { textContent: answerText(q) }), ' ', change);
    }));
  }

  function drawAsk() {
    const q = nextQuestion(state.answers);
    if (!q) { ask.replaceChildren(); return; }
    const Q = QUESTIONS[q];
    const kids = [el('h4', { className: 'r360-gb-question', textContent: Q.text }), el('p', { className: 'r360-gb-help', textContent: Q.help })];
    if (Q.multi) {
      const boxes = M365_FEATURES.map(([k, label, what, when]) => el('label', { className: 'r360-gb-feature' },
        el('input', { type: 'checkbox', value: k, name: 'r360-gb-m365' }), ' ', el('b', { textContent: label }), el('span', { textContent: ` ${what}. ${when}.` })));
      const go = el('button', { type: 'button', className: buttonClass, id: 'r360-gb-m365-next', textContent: 'Next', data: { busy: 'none' } });
      const none = el('button', { type: 'button', className: `${buttonClass} r360-gb-secondary`, id: 'r360-gb-m365-none', textContent: 'None of these', data: { busy: 'none' } });
      go.addEventListener('click', () => { const picked = boxes.map(b => b.querySelector('input')).filter(i => i.checked).map(i => i.value); if (!picked.length) { show('warn', 'Tick at least one, or press None of these.'); return; } state.answers.m365 = picked; show('', ''); save(); draw(); });
      none.addEventListener('click', () => { state.answers.m365 = []; save(); draw(); });
      kids.push(el('div', { className: 'r360-gb-features' }, ...boxes), el('div', { className: 'r360-gb-actions' }, go, none));
    } else {
      kids.push(el('div', { className: 'r360-gb-options' }, ...Q.options.map(([v, label]) => {
        const b = el('button', { type: 'button', className: `${buttonClass} r360-gb-option`, textContent: label, data: { busy: 'none', answer: v } });
        b.addEventListener('click', () => { state.answers[q] = v; save(); draw(); });
        return b;
      })));
    }
    ask.replaceChildren(...kids);
  }

  const field = (id, label, input, hint) => el('label', { htmlFor: id, className: 'r360-gb-field' }, label, input, hint ? el('small', { textContent: hint }) : null);
  function drawResult() {
    const kind = decide(state.answers);
    if (!kind) { result.replaceChildren(); return; }
    const K = KINDS[kind];
    const d = state.details;
    const inputs = {};
    const text = (id, key, props = {}) => { const i = el('input', { type: 'text', id, value: d[key] ?? '', ...props }); i.addEventListener('input', () => { d[key] = i.value; save(); preview(); }); inputs[key] = i; return i; };
    const area = (id, key, props = {}) => { const i = el('textarea', { id, rows: 2, value: d[key] ?? '', ...props }); i.addEventListener('input', () => { d[key] = i.value; save(); preview(); }); return i; };
    const select = (id, key, opts, def) => { const s = el('select', { id }, ...opts.map(([v, l]) => el('option', { value: v, textContent: l, selected: String(d[key] ?? def) === String(v) }))); s.addEventListener('change', () => { d[key] = s.value; save(); preview(); drawLater(); }); return s; };
    const check = (id, key, label, def) => { const c = el('input', { type: 'checkbox', id, checked: d[key] === undefined ? def : d[key] === true }); c.addEventListener('change', () => { d[key] = c.checked; save(); preview(); }); return el('label', { htmlFor: id, className: 'r360-gb-check' }, c, ` ${label}`); };
    let drawTimer = null;
    const drawLater = () => { clearTimeout(drawTimer); drawTimer = setTimeout(drawResult, 0); };

    const fields = [
      field('r360-gb-name', 'Group name', text('r360-gb-name', 'name', { maxLength: LIMITS.name, placeholder: `${K.prefix}Finance-Approvers` }), `Suggested prefix ${K.prefix}`),
      field('r360-gb-nickname', kind === 'ad' ? 'Pre-Windows 2000 name' : 'Alias (email and mail nickname)', text('r360-gb-nickname', 'nickname', { maxLength: LIMITS.nickname, placeholder: 'Made from the name if left empty' })),
      field('r360-gb-description', 'Description', text('r360-gb-description', 'description', { maxLength: LIMITS.description, placeholder: 'What the group is for, in one line' })),
      field('r360-gb-owners', 'Owners (sign-in names)', area('r360-gb-owners', 'owners', { placeholder: 'one@contoso.com, two@contoso.com' }), 'Two owners, so it is never ownerless.'),
    ];
    if (kind === 'security' || kind === 'm365') fields.push(field('r360-gb-membership', 'Membership', select('r360-gb-membership', 'membership', [['assigned', 'Assigned: owners add people'], ['dynamic', 'Dynamic: a rule adds people']], 'assigned')));
    const dynamic = (kind === 'security' || kind === 'm365') && d.membership === 'dynamic';
    if (dynamic) fields.push(field('r360-gb-rule', 'Dynamic rule', text('r360-gb-rule', 'rule', { maxLength: LIMITS.rule, placeholder: '(user.department -eq "Finance")' }), 'Needs Entra ID P1 for every member.'));
    else fields.push(field('r360-gb-members', kind === 'pim' ? 'Members to make eligible (sign-in names)' : 'Members (sign-in names)', area('r360-gb-members', 'members', { placeholder: 'Optional, up to 20' })));
    if (kind === 'm365') fields.push(field('r360-gb-visibility', 'Privacy', select('r360-gb-visibility', 'visibility', [['Private', 'Private: owners approve who joins'], ['Public', 'Public: anyone in the company can join']], 'Private')));
    if (kind === 'pim') {
      if (state.answers.holds === 'entraRole') fields.push(field('r360-gb-role', 'Entra role the group holds', select('r360-gb-role', 'roleId', [['', 'Pick a role'], ...ENTRA_ROLES.map(([id, n]) => [id, n])], '')));
      fields.push(
        field('r360-gb-assignment', 'Members are', select('r360-gb-assignment', 'assignment', [['eligible', 'Eligible: they switch it on when needed (recommended)'], ['active', 'Active: standing access (break-glass only)']], 'eligible')),
        field('r360-gb-days', 'Membership lasts (days, then re-request)', text('r360-gb-days', 'eligibleDays', { inputMode: 'numeric', placeholder: '365' })),
        field('r360-gb-hours', 'Each activation lasts up to (hours, 1 to 24)', text('r360-gb-hours', 'maxHours', { inputMode: 'numeric', placeholder: '4' })),
        el('fieldset', { className: 'r360-gb-checks' }, el('legend', { textContent: 'To activate, require' }),
          check('r360-gb-mfa', 'mfa', 'MFA', true), check('r360-gb-just', 'justification', 'A reason', true), check('r360-gb-ticket', 'ticket', 'A ticket number', true),
          check('r360-gb-approval', 'approval', 'An owner\'s approval', Boolean(ENTRA_ROLES.find(r => r[0] === d.roleId)?.[2])),
          check('r360-gb-owners-eligible', 'ownersEligible', 'Owners are eligible too, not standing owners', false)));
    }
    if (kind === 'ad') fields.push(
      field('r360-gb-scope', 'Group scope', select('r360-gb-scope', 'scope', [['DomainLocal', 'Domain local: put this one on the share (recommended)'], ['Global', 'Global: groups people, nested into a domain local group'], ['Universal', 'Universal']], 'DomainLocal')),
      field('r360-gb-ou', 'OU (distinguished name)', text('r360-gb-ou', 'ou', { placeholder: 'OU=Groups,DC=sec,DC=local' })));
    fields.push(field('r360-gb-reason', 'Why is this group needed?', text('r360-gb-reason', 'reason', { maxLength: LIMITS.reason, placeholder: 'Goes on the change and in the audit trail' })));

    const about = el('ul', { className: 'r360-gb-about', id: 'r360-gb-about' });
    const problems = el('ul', { className: 'r360-gb-problems', id: 'r360-gb-problems' });
    const code = el('pre', { className: 'r360-gb-code', id: 'r360-gb-ps' });
    const json = el('pre', { className: 'r360-gb-code', id: 'r360-gb-json' });
    const copyBtn = (id, label, src) => { const b = el('button', { type: 'button', className: `${buttonClass} r360-gb-secondary`, id, textContent: label, data: { busy: 'none' } }); b.addEventListener('click', async () => { try { await copy(src.textContent); show('ok', 'Copied.'); } catch { show('warn', 'The browser did not allow copying. Select the text and copy it.'); } }); return b; };
    const send = el('button', { type: 'button', className: buttonClass, id: 'r360-gb-submit', textContent: 'Submit for approval' });
    const parsed = key => (d[key] === undefined || d[key] === '' ? undefined : Number(d[key]));
    const current = () => buildSpec(state.answers, { ...d, eligibleDays: parsed('eligibleDays'), maxHours: parsed('maxHours') });
    function preview() {
      const s = current();
      const bad = validateSpec(s);
      problems.replaceChildren(...bad.map(b => el('li', { textContent: b })));
      about.replaceChildren(...describe(s).map(t => el('li', { textContent: t })));
      code.textContent = bad.length ? 'Fill in the details above to see the PowerShell.' : renderPowerShell(cleanSpec(s));
      json.textContent = bad.length ? '' : JSON.stringify(cleanSpec(s), null, 2);
      send.disabled = busy || bad.length > 0;
    }
    send.addEventListener('click', async () => {
      if (busy) return;
      const s = current();
      const bad = validateSpec(s);
      if (bad.length) { show('warn', bad.join(' ')); return; }
      busy = true; send.disabled = true; send.textContent = 'Submitting…'; show('', 'Sending to r360 for approval…');
      let r;
      try { r = await submit(cleanSpec(s)); } catch (e) { r = { status: 'unreachable', message: `${e?.message || 'r360 did not answer.'} Your answers are still here.` }; }
      busy = false; send.textContent = 'Submit for approval';
      const tone = r?.status === 'filed' ? 'ok' : ['invalid', 'notConfigured', 'notConnected'].includes(r?.status) ? 'warn' : 'bad';
      show(tone, String(r?.message || 'The request was not sent. Your answers are still here.'));
      if (r?.status === 'filed') { try { storage?.removeItem(draftKey); } catch { /* ignore */ } state = { answers: {}, details: {} }; draw(); show('ok', String(r.message)); onFiled(r); return; }
      preview();
    });

    result.replaceChildren(
      el('div', { className: 'r360-gb-outcome', id: 'r360-gb-outcome', data: { kind } }, el('h4', { className: 'r360-gb-question', textContent: `Result: ${K.label}` }), el('p', { textContent: K.gives })),
      el('div', { className: 'r360-gb-details' }, ...fields),
      el('h4', { textContent: 'What this request creates' }), about, problems,
      el('h4', { textContent: 'One-shot PowerShell (what r360 runs after approval)' }), code,
      el('details', { className: 'r360-gb-spec' }, el('summary', { textContent: 'Request parameters (JSON)' }), json),
      el('div', { className: 'r360-gb-actions' }, send, copyBtn('r360-gb-copy-ps', 'Copy PowerShell', code), copyBtn('r360-gb-copy-json', 'Copy parameters', json)));
    preview();
  }

  function draw() { drawTrail(); drawAsk(); drawResult(); }
  draw();
  const restart = () => { state = { answers: {}, details: {} }; try { storage?.removeItem(draftKey); } catch { /* ignore */ } show('', ''); draw(); };
  return { box, restart, state: () => state };
}

export { ORDER as QUESTION_ORDER };
