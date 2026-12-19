# Group requests

Every new group is asked for through one decision tree, approved in r360, then created by r360 with the approver's own
sign-in. Design approved by Aaron on 2026-12-12 ("Build as designed").

## The tree (public/widgets/group-builder.js)

| # | Question | Leads to |
|---|----------|----------|
| 1 | Will members get admin or other privileged access? | Yes: PIM branch (2). No: email (2) |
| 2 | (PIM) What will the group hold: an Entra admin role, or an Azure role / app access? | **PIM role-assignable group** |
| 2 | Will this group receive email? | Yes: 3. No: resources (3) |
| 3 | (mail) Which Microsoft 365 workspaces: Teams, shared mailbox, shared calendar, SharePoint site, Planner, OneNote, Loop? | Any ticked: **Microsoft 365 group**. None: 4 |
| 4 | Will it also grant access to resources? | Yes: **mail-enabled security group**. No: **distribution list** |
| 5 | (every mail group) People in the company only, or outside senders too? | Exchange sender authentication |
| 3 | (no mail) What will it grant access to: cloud, an on-prem file share, nothing yet? | Cloud / nothing: **security group**. On-prem: **AD group** |

Then the details: name, alias, description, owners (1 to 5), members (up to 20), membership (assigned or dynamic rule),
privacy, and for PIM groups the role, eligible or active, membership length (days), activation length (1 to 24 hours),
and what activation requires (MFA, a reason, a ticket number, owner approval).

The page shows the plain-language result, the **spec** (JSON) and the **one-shot PowerShell**. The same file validates the
spec on r360's server and renders the PowerShell the approver reads, so all three always agree.

Why PowerShell, not Bicep/ARM: the Microsoft Graph Bicep extension creates security and Microsoft 365 groups, but has no
resource type for PIM for Groups, cannot add a Team, and Graph cannot create distribution lists or mail-enabled security
groups at all. The PowerShell uses `Invoke-MgGraphRequest` (only Microsoft.Graph.Authentication) for the same REST calls
r360 makes, and ExchangeOnlineManagement for the Exchange types.

## Flow

Entity 360 also reads, with the same token, `GET /api/group-requests/mine` (the person's own requests) and
`GET /api/group-requests/created` (object id, name and change number of every group r360 made). Its finding "Groups
created outside r360" compares Entra's "Add group" audit events with that list.

1. Entity 360 posts the spec to `POST /api/group-requests` with the person's token (`GroupRequests.Create`), or r360's own
   page posts `/api/groups`. r360 validates it, writes `group.requested` to the audit trail, and files an R360-CHG issue.
2. A `groupApprover` or `admin` approves in a write session (four-eyes per `R360_FOUR_EYES`). r360 records
   `group.approved`, then runs in the background, auditing each step (`group.step`):
   - check: every owner and member exists; no group has the name or alias
   - create (Graph `POST /groups`, or Exchange `New-DistributionGroup` via `server/exo/New-R360ExoGroup.ps1`)
   - Microsoft 365: allow outside senders, add a Team (retries while Teams catches up)
   - PIM: assign the Entra role to the group, set the activation rules, make members eligible (or active), retrying the
     minute PIM needs after a group is made
   - read back
3. `group.completed` (ok / partial / failed) closes the issue with the steps. AD groups stop at **handoff**: a domain admin
   runs the PowerShell; **Confirm synced** completes the request once Connect Sync has brought the group to Entra.

## Permissions

r360-write, delegated, admin-consented by `tools/Set-R360GroupRequests.ps1 -Apply`:
`User.Read.All`, `Group.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`,
`PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup`, `PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup`,
`RoleManagementPolicy.ReadWrite.AzureADGroup`, `Team.Create`, and Exchange Online `Exchange.Manage`.

The approver also needs, active in PIM: Groups Administrator (security, Microsoft 365), Teams Administrator (a Team),
Privileged Role Administrator (PIM groups), Exchange Recipient Administrator (distribution lists, mail-enabled security).

`-LockSelfService` sets "Users can create security groups" to No and turns off Microsoft 365 group creation by users.
