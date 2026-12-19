// Feature requests and bug reports from the 360 apps (first: e360 > NEW HIRE > Feature requests, 2026-12-04, Aaron: "a
// page that will file a r360 ticket ... to add new features or report bugs in e360"; then "portable between *360
// projects", so r360 serves the form itself at /widgets/ticket-form.js).
// The calling app's server sends the person's own Entra token for r360's API (delegated scope Tickets.Create). r360
// checks the token (signature, tenant, audience, scope), names the app from the token's client ID (azp), and files an
// R360-CHG change request with the r360 GitHub App, like Change requests > Get change number, audited first. No cookie
// is read, so the CSRF guard does not apply. Off while change requests are off (R360_CHANGE_MAILBOX not set).
import express from 'express';
import { fileURLToPath } from 'node:url';

export const TICKET_SCOPE = 'Tickets.Create';
export const TICKET_APP = 'Entity 360';
export const E360_CLIENT_ID = '00000000-0000-4000-8000-0000000000a3';
export const WIDGET_PATH = '/widgets/ticket-form.js';
// r360's own Feature requests page (#feedback) files as Remediation 360. 360 apps with no server-side token for r360's API
// (Certificates 360 signs in with an ID token only, Federation 360 runs in the browser, HeatMap 360 runs locally with no
// sign-in, Active Directory 360 added 2026-12-05) link to #feedback/<app name> instead, and the person files there with
// their r360 sign-in.
export const OWN_APP = 'Remediation 360';
export const LINKED_APPS = ['Active Directory 360', 'Certificates 360', 'Federation 360', 'HeatMap 360'];
const WIDGET_FILE = fileURLToPath(new URL('../public/widgets/ticket-form.js', import.meta.url));
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ORIGIN = /^https?:\/\/[A-Za-z0-9.-]+(:\d+)?$/;

// R360_TICKET_APPS: JSON {"<client id>": "<app name>"} for more 360 apps (Entity 360 is built in).
// R360_WIDGET_ORIGINS: comma-separated origins allowed to load the form (default http://localhost:3600).
export function ticketSettings(env = process.env) {
  const apps = { [E360_CLIENT_ID]: TICKET_APP };
  const raw = String(env.R360_TICKET_APPS || '').trim();
  if (raw) {
    let extra;
    try { extra = JSON.parse(raw); } catch { throw new Error('R360_TICKET_APPS must be JSON like {"<client id>":"Exchange 360"}'); }
    for (const [id, name] of Object.entries(extra || {})) {
      if (!GUID.test(String(id).toLowerCase()) || !/^[\w .&-]{2,40}$/.test(String(name))) throw new Error(`R360_TICKET_APPS has a bad entry: ${id}`);
      apps[String(id).toLowerCase()] = String(name);
    }
  }
  const origins = String(env.R360_WIDGET_ORIGINS || 'http://localhost:3600').split(',').map(s => s.trim().replace(/\/+$/, '')).filter(Boolean);
  for (const o of origins) if (!ORIGIN.test(o)) throw new Error(`R360_WIDGET_ORIGINS has a bad origin: ${o}`);
  return { apps, origins };
}

// Every app name the #feedback page offers: r360 first, then the apps that file with their own token, then the linked ones.
export function ticketAppNames(settings = ticketSettings()) {
  return [...new Set([OWN_APP, ...Object.values(settings.apps), ...LINKED_APPS])];
}

// POST /api/feedback/tickets from r360's own page: the r360 session already proves who the person is, so no token or
// role is needed (Aaron, 2026-12-04: any signed-in user files, no elevation). body.app picks the app it is about.
export async function fileOwnTicket(requests, user, body, apps) {
  const app = String(body?.app || OWN_APP);
  if (!apps.includes(app)) throw Object.assign(new Error(`Choose which app the ticket is about: ${apps.join(', ')}.`), { status: 400, expose: true });
  return { ok: true, app, ...(await requests.fileFromApp(user, body, { app, via: OWN_APP })) };
}

export function createE360Tickets({ requests, verify, log = console, settings = ticketSettings() }) {
  const router = express.Router();
  const json = express.json({ limit: '32kb', type: 'application/json' });

  // The shared form. A module script from another origin needs CORS, so the allowed app origins get it.
  router.get(WIDGET_PATH, (req, res) => {
    const origin = req.get('origin');
    if (origin && settings.origins.includes(origin)) res.set({ 'Access-Control-Allow-Origin': origin, Vary: 'Origin' });
    res.type('text/javascript').sendFile(WIDGET_FILE);
  });

  const file = appFor => async (req, res) => {
    const m = /^Bearer\s+(\S+)$/.exec(req.get('authorization') || '');
    let user;
    try { user = await verify(m ? m[1] : ''); }
    catch (e) { return res.status(e.status === 403 || e.status === 503 ? e.status : 401).json({ ok: false, message: e.message }); }
    const app = appFor(user);
    if (!app) return res.status(403).json({ ok: false, message: `The app with client ID ${user.appId || '(none)'} is not set up to file r360 tickets. Add it to R360_TICKET_APPS in r360's settings.` });
    try { res.json({ ok: true, app, ...(await requests.fileFromApp(user, req.body, { app })) }); }
    catch (e) {
      if (e.expose || (e.status >= 400 && e.status < 500) || e.status === 503) return res.status(e.status || 400).json({ ok: false, message: e.message });
      log.error?.(`${app} ticket: ${e.message}`);
      res.status(502).json({ ok: false, message: 'r360 could not file the ticket. Check the r360 audit trail for what happened.' });
    }
  };
  router.post('/api/tickets', json, file(user => settings.apps[user.appId]));
  // Entity 360 builds from before the shared form call this path; it always files as Entity 360.
  router.post('/api/e360/tickets', json, file(() => TICKET_APP));
  return router;
}
