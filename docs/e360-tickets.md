# Feature requests and bug reports from the 360 apps

r360 serves a shared **File a ticket** form that any 360 app can show on its own page. Entity 360 shows it under NEW HIRE > Feature requests. Any person signed in to the app can use it. They don't need an app role, an r360 role or a PIM activation. Each ticket becomes an **R360-CHG** change request here in r360.

How it works:

1. The app's page imports `/widgets/ticket-form.js` from r360 and draws the form in place. The person stays in the app, and the form uses the app's own CSS. The class names start with `r360-ticket-`, and the form adds no inline style. r360 sends CORS headers for this file only to the origins in `R360_WIDGET_ORIGINS`, which defaults to `http://localhost:3600`.
2. When the person files a ticket, the form calls the app's own server. That server asks Entra for the person's token for r360's API, with the delegated scope `Tickets.Create`, and sends the ticket to `POST /api/tickets`. Admin consent is granted once, so no one sees a consent prompt. The token never reaches the browser.
3. r360 checks the token's signature, tenant, audience and scope. It names the app from the token's client ID (`azp`). Entity 360 is built in. Add others with `R360_TICKET_APPS`, for example `{"<client id>":"Exchange 360"}`. A client ID that isn't listed is refused. No `approvers.json` role is needed.
4. r360 opens the issue with the r360 GitHub App, the same way Change requests > Get change number does. The issue is labeled `r360-change` and titled `[R360-CHG-<n>] <App> bug: ...` or `... feature: ...`. The write is audited before and after.

If r360 is down, the app shows that r360 can't be reached instead of the form. The person's saved draft is kept in the app's browser storage. The older path `POST /api/e360/tickets` still works for Entity 360 builds made before the shared form.

The fields are Type, Title (4 to 180 characters), Short description (optional, at most 300), Details (10 to 3800) and the page the ticket is about. GitHub caps issue titles at 256 characters, and the `[R360-CHG-n] <App> feature: ` prefix needs about 40 of them.

## Set up for Entity 360 (once)

```powershell
cd C:\path\to\remediation-360
pwsh -File .\tools\Set-R360E360Tickets.ps1          # dry run
pwsh -File .\tools\Set-R360E360Tickets.ps1 -Apply
C:\path\to\scripts\Install-E360Local.ps1 -Update -Apply
```

The script does three things:

- It exposes `Tickets.Create` on r360-web.
- It adds that permission to the Entity 360 app registration with admin consent.
- It writes `R360_URL` and `R360_TICKETS_SCOPE` into `C:\path\to\entity-360\.env`.

Change requests must already be on (`tools/Set-R360ChangeRequests.ps1`).

## r360's own Feature requests page

r360 has the same page under New hire > Feature requests (`#feedback`). Any person signed in to r360 can file there, with no r360 role. The **App it is about** box picks the app: Remediation 360 itself, any app in `R360_TICKET_APPS`, or one of the apps that link here.

Some 360 apps have no token for r360's API, so they link to r360 instead of drawing the form themselves: Certificates 360 signs in with an ID token only, Federation 360 runs in the browser with no server, and HeatMap 360 runs locally with no sign-in. Their Feature requests page opens `http://localhost:3660/#feedback/<app name>`, for example `#feedback/Certificates%20360`, which picks that app. The link survives r360's sign-in. If r360 is down, the new tab can't connect and nothing has been typed yet, so nothing is lost.

## Add another 360 app that has its own sign-in (once per app)

Exchange 360 works this way. Its server already gets tokens for r360 from its sign-in, so it relays the ticket like Entity 360 does. It also serves the form from its own address (`/feedback/ticket-form.js`, fetched from r360 by its server), so its CSP stays `script-src 'self'` and `R360_WIDGET_ORIGINS` doesn't need to change.

```powershell
cd C:\path\to\remediation-360
pwsh -File .\tools\Set-R360E360Tickets.ps1 -AppName 'Exchange 360' -E360ClientId <its client ID> -E360EnvFile <its .env> -Apply
pwsh -File .\tools\Install-R360Local.ps1 -Update -Apply
```

The script does the three steps above for that app. It keeps an `R360_URL` that is already in the app's `.env`, and it adds the app's client ID to `R360_TICKET_APPS` in `C:\ProgramData\r360-local\r360.env`. `Install-R360Local.ps1 -RefreshEnv` keeps that line.
