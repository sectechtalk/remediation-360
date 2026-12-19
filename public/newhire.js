// New hire > Start here and Project setup (owner, 2026-12-05: every 360 app gets the same New hire section as Entity 360:
// Start here, Project setup, Feature requests). Static content only (no API calls), so both pages work before the operator
// has any r360 role. Built with DOM nodes, never innerHTML. The older pages (Overview, Fast or slow path, What works where,
// Licenses by feature) stay under Orientation and fold in here later. Setup facts match README.md (Getting started).

// [step, what to do, page]
export const START_STEPS = [
  ['Read the Overview', 'What r360 does, the seven steps every change follows, and the words you will hear.', '#overview'],
  ['Look at the catalog', 'Remediations lists every detect and fix script pair, in the repository and in Intune, with any drift between them.', '#remediations'],
  ['Follow one change', 'Changes shows each pull request on its way through review, signing, the canary group and promotion.', '#changes'],
  ['Watch the PCs', 'Fleet shows what each PC reported for each script run.', '#fleet'],
  ['Set up your copy', 'Project setup says how r360 runs on this PC, the update command, and what each part needs.', '#setup'],
  ['Ask for something', 'Feature requests files a ticket for r360 or any other 360 app.', '#feedback'],
];

// [section, what it is for]
export const START_MENU = [
  ['New hire', 'Start here (this page), Project setup, and Feature requests.'],
  ['Orientation', 'The first pages r360 had for new owners: Overview, Fast or slow path, What works where, and Licenses by feature.'],
  ['Change', 'Remediations, Changes, Deployments, Change requests, ServiceNow and Action Templates: write, review and sign a change.'],
  ['Roll out', 'Rollouts, Fleet, Emergency (the Defender fast path), Offboard and Certificates: get a change onto PCs and see what happened.'],
  ['Govern', 'Audit (who did what) and Settings (your roles, PIM status and configuration).'],
];

// [to do this, elevated PowerShell 7]
export const SETUP_LOCAL = [
  ['Open it', 'http://localhost:3660 (bound to 127.0.0.1 only)'],
  ['After a merge: pull main into the run copy, rebuild, restart', 'cd C:\\path\\to\\remediation-360; git pull; .\\tools\\Install-R360Local.ps1 -Update -Apply'],
  ['Is it running? Helper task, container and health', '.\\tools\\Install-R360Local.ps1 -Status'],
  ['First install (dry run first, then -Apply)', '.\\tools\\Install-R360Local.ps1; .\\tools\\Install-R360Local.ps1 -Apply'],
  ['Unit tests', 'npm ci; npm test'],
];

// [part, needs]
export const SETUP_NEEDS = [
  ['The local container', 'Docker Desktop (starts at logon), the PC onboarded to Azure Arc, and PowerShell 7.4+ in an elevated window. The container holds no secret: it gets short-lived tokens from the PC\'s Arc managed identity through the identity helper task.'],
  ['Signing in', 'A member of the operators group. Your r360 roles come from approvers.json on the remediations repository and fail closed.'],
  ['Making a change', 'Elevate to write: a second sign-in through r360-write. Every change is a pull request someone else approves.'],
  ['Emergency (Defender fast path)', 'A Defender role with Active remediation actions, set up by hand (not scripted).'],
  ['Bootstrap (first time only)', 'PowerShell 7.4+, az, gh, git and Microsoft.Graph.Authentication, signed in as a tenant and org admin. Start with tools/Test-R360Prereqs.ps1 (read-only).'],
];

const table = (el, head, rows) => el('div', { className: 'tablewrap guide-table' }, el('table', {},
  el('thead', {}, el('tr', {}, ...head.map(h => el('th', { scope: 'col', textContent: h })))),
  el('tbody', {}, ...rows.map(([k, ...rest]) => el('tr', {}, el('th', { scope: 'row', textContent: k }), ...rest.map(c => el('td', { textContent: c })))))));

export function startPage({ el }) {
  return [
    el('h1', { textContent: 'Start here' }),
    el('p', { className: 'guide-lead', textContent: 'Remediation 360 (r360) is where every change to company Windows PCs starts and ends: small, signed PowerShell scripts, reviewed by a second person, tested on a few PCs first, rolled out a step at a time, and recorded. It is also where every 360 app files its feature requests.' }),
    el('h2', { textContent: 'Your first hour' }),
    el('ol', { className: 'guide-steps' }, ...START_STEPS.map(([title, text, href]) => el('li', {},
      el('a', { href }, el('strong', { textContent: title })), el('p', { textContent: text })))),
    el('h2', { textContent: 'What each menu section is for' }),
    table(el, ['Section', 'What it is for'], START_MENU),
  ];
}

export function setupPage({ el }) {
  return [
    el('h1', { textContent: 'Project setup' }),
    el('p', { className: 'guide-lead', textContent: 'How r360 runs on this PC, the one command to update and restart it after a merge, and what each part needs.' }),
    el('h2', { textContent: 'Run it on this PC' }),
    el('p', { textContent: 'r360 runs as a private, always-on Docker container named r360, built on this PC from a clean copy of main (C:\\path\\to\\remediation-360-local) and restarted automatically. Run these from C:\\path\\to\\remediation-360 in an elevated PowerShell 7 window.' }),
    table(el, ['To do this', 'Run this'], SETUP_LOCAL),
    el('h2', { textContent: 'What each part needs' }),
    table(el, ['Part', 'Needs'], SETUP_NEEDS),
    el('p', { className: 'muted', textContent: 'README.md (Getting started) has the bootstrap, change-request, ServiceNow and Deployments setup scripts in full.' }),
  ];
}

export function createNewHireUi({ el, view }) {
  const show = build => view().replaceChildren(el('div', { className: 'guide' }, ...build({ el })));
  return { start: () => show(startPage), setup: () => show(setupPage) };
}
