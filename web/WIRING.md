# WIRING: web (the local UI)

## User Experience

`ksp ui` serves one role-scoped local page per account (ADR 0031). The Personal
page is a React 19 + Vite + shadcn + Tailwind build from `web/` (ADR 0024
amendment) and mirrors the CLI in workflow order: Overview, Secrets, Import,
Agents, Shares, Run, Maintenance (Sweep proof, reset and security limits),
Team and Setup. The sidebar collapses to a horizontal strip below the `md`
breakpoint, and the top bar shows the state chip (not set up, locked,
unlocked) and a Lock button. Fields, tables, cards and badges use the accepted
Light Green dark tokens and shadcn components from the mock. Every action shows
the CLI command it mirrors; a refusal is rendered as the CLI's own sentence
with its exit code. Empty states name the next command or action.

States: not set up (Setup panel only); set up and locked (Overview shows the
unlock form and status; other navigation is disabled); unlocked (all panels).
Actions disable their button while a request is in flight. Overview shows a
human summary, next action, counts and a technical-details disclosure. The
maintenance view shows proof freshness, a manual sweep, typed reset
confirmation and security limits. Team remains visible and calls the CLI,
which explains that team trust is not in this release.

Secrets are revealed one at a time. Reveal hides and clears on Hide, window
blur, Escape, navigation and Lock. Destructive actions (remove secret, remove
agent, revoke) confirm in words before calling the CLI, and the copy says
deletion is best effort. Import offers a file picker/drop zone that previews
the browser-read bytes through `import --preview --stdin` before writing them
with `import --stdin`. Personal and Protected Keyspout send the reviewed
name array through stdin for `import --reviewed PATH`. Both render
`web/src/BitwardenImport.tsx`. The source button opens a native dialog.
Only `#bw-confirm` calls the supplied role callback. The response exposes
counts and processed names. A retry requires fresh confirmation.
Carrying a selection works through Shares: select or create a token, inspect
its CLI metadata with `token inspect`, run it from the selected row, or revoke
it with the path prefilled.

The Protected Keyspout page is the accepted React build from
`web/src/ProtectedKeyspout.tsx`; `web/protected-keyspout.html` is its static
shell loading the same fixed `/assets/app.js` and `/assets/app.css` as
Personal. On initial lock, explicit lock or expiry only the unlock form mounts.
Verification with caching off opens navigation but grants no cached credential.
Its sidebar covers Overview, Requests, Agents, Secrets, Import,
Recovery and Maintenance. Overview shows the session state, the password
cache setting and countdown, the last decision after unlock, status
and the explicit Lock control. Requests shows the pending queue, pins the
exact Record with `share review` and keeps Approve and Deny disabled until a
review succeeds; either opens a separate confirmation dialog naming the
request, secret, agent, pinned Record id/version/digests, share expiry and
uses, and only the dialog Submit invokes the decision. Cancel and Escape
never invoke the CLI. The cache defaults to 15 minutes, is configurable from
0 to 1440 whole minutes (0 disables) and applies to the next unlock without
changing the current expiry; with caching off, unlock verifies the password
without retaining it and every vault action asks for the per-action password.
Agents combines public `agent pending` and `agent list` results. A failed
read disables approval. Fingerprint verification applies only to the selected
request. The CLI rechecks the digest on approval. The Operator filters local
states and blocks a mismatched identity before signing.
Secrets uses a name-bound action group. Creating or updating sends the new
value only on stdin. Deletion requires the exact name.
Reveal shows progress during the read. Dismissal invalidates the response.
The page displays one secret for up to 15 seconds.
Hide, blur, Escape, navigation, lock and cache expiry clear the value.
Import offers Upload file, Paste .env, File path and Bitwarden. Paste on
`#import-paste` prevents insertion and sends text through the upload preview.
Only names appear. Switching sources clears the reviewed input. The commit
button mounts after preview. Both review steps put IDs and digests in a
disclosure below the agent, secret, version, expiry and uses.
Recovery uses editable paths. Native pickers run on the Keyspout desktop.
Choosing a parent suggests a fresh child folder for restore or migration.
Recovery uses explicit dialogs for restore
and migrate naming archive/source, destination and staged consequences; reset
requires the exact typed `reset` phrase in its dialog and shows the verified
backup and new vault result; a visible card reports `Staged copy verified;
cutover is incomplete.` for staged outcomes and the `staged_migration`
marker. The page never runs commands with a token.

The Protected Operator page is the accepted React build from
`web/src/ProtectedOperator.tsx`; `web/protected-operator.html` is its static
shell loading the same fixed `/assets/app.js` and `/assets/app.css` as
Personal. Its sidebar covers Overview, Agents, Requests, Run and Settings.
Overview shows the Protected binding status, accounts, vault id, public
catalog and next handoff. Agents lists local public keys and enrollment
state and enrolls through an explicit confirmation dialog. Requests lists
the Operator's own signed requests from `share requests-own` with search,
state filter, count and empty state, creates a signed request, restores the
list after reload and selects a visible row for status, fetch or run.
The initial read opens Requests when the account already has requests.
Overview shows counts of secrets, approved agents and locally usable agents.
The Secrets list appears above My requests
and filters public names locally. Request fills the name and requires
an explicit agent choice. Other drafts default to the chosen public name and approved local agent,
or the first available of each. `#req-agent` is a select. Duration starts
at 1h and uses at 1. Run lists the request ID. More info shows the full
token path. Advanced path fields stay collapsed after selection.
Both request pages switch to a single pane below 1120 CSS pixels.
Command output starts hidden. #toggle-output displays it until the target
changes or the user leaves Run. Run offers only fetched tokens, shows the exact reviewed argv and
confirms before invoking; Cancel and Escape invoke nothing. Settings shows
read-only install/account status and stores only a local default-command
preference. The page has no vault unlock, review, recovery or reset control.

### Screen shape

```text
+---------------------------------------------------------------------+
| topbar: Keyspout | Personal | [state chip] [Lock]                    |
+----------------+----------------------------------------------------+
| sidebar        | page head: title, description, status line          |
| Workspace      | page body: cards in a responsive grid               |
|  Overview      |                                                     |
|  Secrets       |                                                     |
|  Import        |                                                     |
|  Agents        |                                                     |
|  Shares        |                                                     |
|  Run           |                                                     |
| Administration |                                                     |
|  Maintenance   |                                                     |
|  Team          |                                                     |
|  Setup         |                                                     |
+----------------+----------------------------------------------------+
```

### Visual states

| State | Trigger | What the user sees |
|---|---|---|
| Not set up | `status` reports setup false | chip reads `not set up`; Setup is the active panel. |
| Locked | setup true, session not unlocked | chip reads `locked`; Overview shows unlock and status; other nav disabled. |
| Unlocked | `/api/unlock` or setup succeeds | chip reads `unlocked`; Lock is visible and every panel is enabled. |
| Loading | a request is in flight | its button is disabled and `aria-busy` is set. |
| Empty | a list returns no rows | `#secrets-empty` or `#agents-empty` names the command or action; counts show zero. |
| Error / refusal | CLI returns `ok=false` | the outcome box shows the CLI sentence verbatim with its exit code; no secret value is rendered. |
| Selection carried | share, inspect, run or revoke | the selected token path populates the next control and survives the view change. |
| Reveal cleared | Hide, blur, Escape, navigation, Lock | `#reveal` is hidden and its value text is empty. |

## macOS desktop apps

The two signed bundles load the Protected pages and fixed assets in a transient
WebKit data store. `web/src/api.ts` uses the native message handler only for its
local file origin. Vault accepts password and new secret entry through native
controls, shows revealed values outside the DOM and keeps uploaded or clipboard
bytes in the native app until confirmation. Browser pages keep their existing
HTTP transport and selectors.

## Data Flow

The page reads the session token from its URL query (`?t=`) and sends it as
`Authorization: Bearer` on every `/api` call. Every action becomes one
`POST /api/invoke` with `{args, stdin?, password?}`; the answer is `{ok, exit,
document, stdout, stderr}`. Setup, reset via cached session, unlock, the
cache setting and the first-run password travel only in the request body or
the inherited descriptor `3` channel (`password_channel.rs`); secret values
travel only as `stdin`. `GET`/`POST /api/session` returns the role, lock
state, cache preference, expiry and remaining seconds; `POST /api/cache` sets
the Protected Keyspout lifetime in whole minutes from 0 to 1440 and saves
`ui_cache_minutes` to `config.json`. When the cache is off or expired in the
Keyspout role, `/api/invoke` may carry a one-use password in its body; it is
sent over the descriptor channel and not retained. Every request must carry
the exact loopback `Host` and, when present, the exact loopback `Origin`.
`GET /` serves `web/dist/index.html` for Personal,
`web/protected-keyspout.html` for Keyspout and `web/protected-operator.html`
for Operator; `GET /assets/app.js` and `GET /assets/app.css` serve the two
fixed build files embedded with `include_str!` for every role. No other asset
route is exposed. Every role page carries the CSP `default-src 'none';
script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self';
img-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'`.
No runtime CDN or external font is used. Build with `cd web && npm run build`
(Vite writes fixed names; `dist/` is committed, `web/node_modules/` is
ignored).

## Protected request workflow

The initial Operator list can select the first own request. Keyspout reads
the pending queue after its first cached unlock. Both pages use the full id
as the row key. Search changes drop selection and failed reads block actions.
A click on a row or its Review button opens progress before the CLI replies.
Review pins the exact record. Approval and denial bind the current review.
On narrow displays All requests returns to the list. The header refresh
updates read models. Selecting an Operator agent shows both full fingerprints.
Run output starts hidden. After Show output the page flags an empty assignment
for the selected secret. Navigation clears both streams.

## State Ownership

Role UI state holds `ready`, `setup`, `unlocked`, status, secret/agent/token
metadata lists, the active view, outcomes, the selected request/review and
selected paths. The page never holds a secret value except the revealed box
cleared on hide/blur/Escape/navigation/lock/cache expiry, and never keeps the
vault password after a request; Keyspout clears the per-action password field when
the request starts. The service holds the unlocked password zeroized for the
session: Personal until lock, and Keyspout until lock, its absolute cache
expiry (default 15 minutes, user-configurable 0 to 1440, 0 off) or service
exit. The cache value never enters page storage, URLs or logs. Token metadata
comes only from `ksp token list` and `ksp token inspect`; JavaScript never
reads token or private-key files. Lock clears the rendered lists, reveal,
selected review, selection and action outcomes. No `localStorage` or
`sessionStorage` copy of a secret, token or password exists; the Operator
Settings page may keep only the non-secret default command preference under
`keyspout.operator.defaultCommand`.

## Host Dependencies

| Method and path | Credential | Error handling |
|---|---|---|
| `GET /` | none | serves the role page, 200 |
| `GET /assets/app.js`, `GET /assets/app.css` | none | all three roles; 404 for other roles or paths |
| `GET`/`POST /api/session` | session token | role, lock state, cache preference, expiry and remaining seconds |
| `POST /api/unlock` | session token | 401 with the CLI sentence on a wrong password; Keyspout stores the password when cache is enabled, otherwise reports `verified: true` and stays locked |
| `POST /api/cache` | session token | Keyspout only; 400 unless minutes is a whole number from 0 to 1440; saves `ui_cache_minutes` and applies to the next unlock |
| `POST /api/lock` | session token | clears the in-memory password; zeroizes it |
| `POST /api/invoke` | session token + allowlisted args | 200 with `ok=false`, `exit`, `stderr` on refusal; a Keyspout call may carry a one-use `password` when the cache is off or expired |

Personal invoke allowlist: `status`, `sweep`, `setup` before setup or `setup
--reset --confirm reset`, `secret set|get|list|rm`, `import PATH`, `import
--stdin`, `import --preview PATH|--stdin`, `import --from bitwarden`, `token
list|inspect PATH`, `agent add|list|rm`, `share NAME --with ... [--for]
[--uses] [--out]`, `revoke PATH`, `run --token PATH [--agent NAME] --
COMMAND...`, and `team`. `ui` and unknown shapes refuse with exit 2. The page
never passes `--yes`.

Protected Keyspout invoke allowlist: `status`, `sweep`, `share
requests|review|approve|deny`, `agent list|approve|rm`, `secret
set|get|list|rm`, `import PATH|--stdin|--preview|--from bitwarden`,
`backup OUT`, `restore ARCHIVE --into DIR`, `migrate --from SRC --into DST`,
`setup --reset --confirm reset`, and `team`. No `share
request|requests-own|status|fetch`, `agent enroll|add`, `run`, `revoke`,
`token`, another `setup` shape or `install` is accepted; `share review`,
`approve` and `deny` always require the explicit confirmation dialog.
Protected Operator invoke allowlist: `status`, `share catalog`, `share
request|status|fetch`, `share requests-own [--agent NAME]`, `agent
enroll|list`, `run --token PATH --agent NAME -- COMMAND...`, and `team`; the
Operator page has no vault unlock or password state.

## CDP Hooks

| Selector | Element | Purpose |
|---|---|---|
| `#state-chip` | chip | not set up / locked / unlocked |
| `#lock-btn` | button | locks the session |
| navigation buttons (role `button` with testids `nav-overview`, `nav-secrets`, `nav-import`, `nav-agents`, `nav-shares`, `nav-run`, `nav-sweep`, `nav-team`, `nav-setup`) | buttons | switches panels; disabled while locked |
| `#setup-card`, `#setup-pw`, `#setup-pw2`, `#setup-agent`, `#setup-interval`, `#setup-mode`, `#setup-scheduler`, `#setup-go`, `#setup-out` | setup form | first-run setup |
| `#unlock-card`, `#unlock-pw`, `#unlock-go`, `#unlock-out` | unlock form | unlocks the session |
| `#status-card`, `#refresh-btn`, `#st-home`, `#st-vault`, `#st-mode`, `#st-secrets`, `#st-agents`, `#st-sweep`, `#status-out` | status | overview facts |
| `#secrets-card`, `#secrets-body`, `#secrets-empty`, `#secrets-count`; row Reveal and Remove buttons carry testids `reveal-NAME` and `remove-NAME` | secrets | rows and actions |
| `#reveal`, `#reveal-name`, `#reveal-value`, `#reveal-hide` | reveal box | one value, cleared on hide/blur/Escape/navigation/lock |
| `#set-name`, `#set-value`, `#set-go`, `#secrets-out` | store form | `secret set` |
| `#import-card`, `#import-file`, `#import-preview`, `#import-stdin-go`, `#import-path`, `#import-go`, `#import-preview-go`, `#import-bw-go`, `#import-out` | import | preview and write `.env`/Bitwarden |
| `#agents-card`, `#agents-body`, `#agents-empty`, `#agent-name`, `#agent-go`, `#agents-out`; row Remove buttons carry testid `agent-remove-NAME` | agents | add/list/remove public identities |
| `#share-card`, `#share-name`, `#share-agent`, `#share-duration`, `#share-uses`, `#share-out-path`, `#share-go`, `#share-out`, `#share-next` | share form | `share` |
| `#token-list-card`, `#token-detail` | token list | metadata, inspect, run selected, copy command |
| `#revoke-card`, `#revoke-path`, `#revoke-go`, `#revoke-out` | revoke | `revoke` |
| `#run-card`, `#run-token`, `#run-agent`, `#run-command`, `#run-go`, `#run-out` | run | `run` |
| `#sweep-card`, `#sweep-go`, `#sweep-out`, `#reset-confirm`, `#reset-go`, `#reset-out` | maintenance | sweep and typed reset |
| `#team-card`, `#team-op`, `#team-name`, `#team-go`, `#team-out` | team | CLI refusal sentence |
| `#import-bw-go`, `#bw-confirm`, `#import-again-bw` | Personal and Keyspout | confirm before copying Bitwarden login passwords |
| `#confirm-management` | Keyspout | confirm enrollment approval, removal or all-version secret deletion |
| `#toggle-output` | Operator | display or hide command output |
| Protected Keyspout navigation testids `protected-nav-overview`, `protected-nav-requests`, `protected-nav-agents`, `protected-nav-secrets`, `protected-nav-import`, `protected-nav-recovery`, `protected-nav-maintenance` | nav | Overview, Requests, Agents, Secrets, Import, Recovery, Maintenance |
| Testids `state-chip`, `lock-btn` | top bar | hidden locked marker or visible unlocked/per-action state and Lock |
| Testids `cache-card`, `cache-minutes`, `cache-save`, `cache-message` | cache settings | 0 disables; 15 default; countdown in header while unlocked |
| Testids `unlock-card`, `unlock-pw`, `unlock-go`, `action-password` | session | cached unlock and verified cache-off access and per-action password |
| Testids `queue-row-<ID>`, `queue-review-<ID>`, `#review-loading`, `review-detail-title`, `dialog-protected-review-secret`, `dialog-protected-review-agent`, `dialog-protected-review-record` | requests | pending queue and pinned exact Record |
| Testids `review-approve-open`, `review-deny-open`, `dialog-protected-review-title`, `dialog-protected-review-password`, `dialog-protected-review-submit`, `dialog-protected-review-error` | decision dialog | explicit approval/denial confirmation with pinned fields |
| Testids `enrollment-NAME`, `agent-verified`, `agent-approve-go`, `agent-rm-go` | Agents | compare two keys, confirm approval or removal |
| Testids `secret-row-NAME`, `secret-create`, `secret-update`, `secret-delete-name`, `reveal-progress`, `secret-reveal`, `secret-get-go`, `secret-set-go`, `secret-rm-go`; `#reveal-value` | secrets | reveal one value and clear on Escape/blur/navigation/lock |
| Testids `backup-out`, `backup-go`, `restore-archive`, `restore-into`, `restore-go`, `migrate-from`, `migrate-into`, `migrate-go`, `reset-go`, `reset-phrase`; dialogs `dialog-protected-recovery-title`, `dialog-protected-recovery-submit`, `dialog-protected-reset-title`, `dialog-protected-reset-submit`; cards `recovery-staged-card`, `overview-staged-card`, `recovery-reset-card` | recovery | explicit recovery/reset confirmations and visible staged/incomplete state |
| Operator nav testids `operator-nav-overview|agents|requests|run|settings`; testids `state-chip`, `operator-refresh`, `status-go`, `status-out`, `catalog-out` | Operator navigation | five Operator views with role and status |
| Operator testids `screen-agents-header`, `screen-agents-description`, `screen-agents-row-NAME`, `enroll-agent`, `enroll-go`, `enroll-confirm` | Operator agents | public keys, state and explicit enrollment confirmation |
| Operator testids `screen-operator-requests-header`, `screen-operator-requests-add`, `screen-operator-requests-search`, `screen-operator-requests-state`, `screen-operator-requests-count`, `screen-operator-requests-empty`, `screen-operator-requests-row-SLUG` (with `data-request-id`), `operator-request-detail`, `req-name`, `req-agent`, `req-duration`, `req-uses`, `req-go`, `screen-operator-requests-refresh`, `screen-operator-requests-fetch`, `screen-operator-requests-run`, `fetch-confirm`, `operator-request-created` | Operator requests | request creation, reload persistence, filter, refresh, fetch and run |
| Operator testids `run-token`, `run-agent`, `run-cmd`, `operator-run-go`, `run-confirm`, `run-out`, `run-select-ID`, `operator-run-outcome` | Operator run | exact reviewed command and confirmed run |
| Operator testids `operator-pref-command`, `operator-pref-save`, `operator-pref-message` | Operator settings | non-secret local preference only |

## Layout Contract

Top bar plus responsive sidebar and scrolling main area. Cards use the master
tokens: page `#020617`, background `#0B1222`, card `#0F172A`, container
`#161F33`, border `#1E293B`, label `#94A3B8`, foreground `#F8FAFC`, primary
`#AFF33E`, warning `#F59E0B`, danger `#EF4444`. Tables sit in bordered
containers; actions sit in the last cell; outcome boxes render `.oc-head` and
`<pre>` with `ok` or `bad` classes. The layout must stay free of horizontal
overflow at 640, 800, 1280 and 1440 widths and at 200% zoom; navigation stays
reachable and keyboard activation works.

## Verification

| Claim | Check |
|---|---|
| Every Personal command is reachable through `/api/invoke` and role allowlists refuse the rest | `cargo test -p keyspout-cli --test ui` and `ui.rs` unit tests |
| Token metadata never contains a secret value | `cargo test -p keyspout-core token` and `cargo test -p keyspout-cli --test e2e token_list_and_inspect` |
| Import preview needs no vault and stdin import writes names | `cargo test -p keyspout-cli --test e2e import_preview` |
| Reset/install refuse without the typed phrase | `cargo test -p keyspout-cli --test e2e setup_reset_requires` and `install_confirm_accepts` |
| Personal page CSP allows only same-origin script; assets serve; 413 cap | `crates/keyspout-cli/tests/ui.rs` |
| Browser click-through of unlock, import, set, reveal, hide, remove, agent, share, run, revoke, sweep, team and 3 confirms | `scripts/ksp-guest-ui-check.sh`; passed 2026-12-20 as `ui-check-10219-20261220T133132`, rerun as `ui-check-39732-20261220T140648`, and rerun as `ui-check-74764-20261220T144414` |
| Full 25-action reviewable E2E from a fresh store, including token inspect/run/revoke, upload preview, typed reset, reveal clearing, keyboard and layouts | `scripts/ksp-guest-ui-e2e.sh --headless --delay-ms 0`; passed 2026-12-20 as `ui-e2e-93464-20261220T150421` (25/25) |
| CLI and UI Bitwarden import against the pinned lab | `scripts/ksp-guest-import-e2e.sh`; passed 2026-12-20 as `import-e2e-91668-20261220T150204` (16/16) |
| Protected Keyspout cache, explicit approval/denial confirmation, pinned fields, per-action password, reveal clearing, lock, expiry and recovery/reset dialogs | `scripts/ksp-guest-protected-sharing-e2e.sh`; passed 2026-12-20 as `protected-sharing-73361-20261220T144131` (224/224 checks, including 29 Keyspout and 24 Operator Playwright assertions and the short-lifetime expiry service) |
| Protected Operator read models, request restart persistence, filters, enrollment/fetch/run confirmations, strict asset CSP and no vault/recovery controls | `scripts/ksp-guest-protected-sharing-e2e.sh`; passed 2026-12-20 as `protected-sharing-73361-20261220T144131` using `scripts/guest-protected-operator-ui.mjs` |

## Open Questions

- WP6 full verification (including import and quickstart wrappers), screen
  reader review and a manual full keyboard traversal of every screen remain
  open; the Protected Operator page is now the React build, not an inline
  shell.

## Personal review and token changes

App.tsx clears the inline reveal on dismissal and rejects late responses. Path review sends the approved JSON name array on stdin to `import --reviewed PATH`. Uploads reuse the reviewed bytes. Shares polls token list while visible. Row revocation inspects the exact path and submits the reviewed ephemeral public key with `--expected-ephemeral`. Exercise these actions with scripts/ksp-guest-ui-e2e.sh.
