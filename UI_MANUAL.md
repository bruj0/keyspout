# Keyspout UI Manual

[Website](https://bruj0.net/keyspout/) · [Documentation](https://bruj0.net/keyspout/docs/) · [Homebrew](https://bruj0.net/keyspout/docs/#binary)

Run `ksp ui` in the account that owns the task. Check the role in the header
before you import passwords, sign a request or approve access.

| I want to… | Start here |
|---|---|
| Unlock my own vault or store a secret | [Personal](#1-personal-ui) |
| Import a file or copy Bitwarden passwords | [Personal Import](#15-import-a-env-file-or-bitwarden-vault) or [Protected Import](#35-import-env-files-and-bitwarden-logins) |
| Ask for access or run an approved command | [Protected Operator](#2-protected-operator-ui) |
| Decide a request or manage the Protected vault | [Protected Keyspout](#3-protected-keyspout-app-ui) |
| Back up the Protected vault or stage a restore | [Recovery](#36-recovery-backup-restore-migrate-and-reset) |

The screenshots use disposable macOS guests and temporary vaults. All names,
values, passwords, paths and token IDs shown are synthetic. Never use real
credentials in screenshots or bug reports.

Related documents:

- [`docs/quickstart.md`](docs/quickstart.md) covers setup, the CLI workflow and
  first-day use.
- [`DEVELOPMENT.md`](DEVELOPMENT.md) covers building and guest testing.
- [`docs/architecture.md`](docs/architecture.md) covers the crates and the
  service boundary.

## Before you start

Each account starts its own page with `ksp ui`. The service binds loopback only
and prints a URL carrying a per-run bearer token. Keep that URL local. Another
local account cannot call the service without the token.

| Role in the header | Account in the examples | Where to start |
|---|---|---|
| Personal | Your usual account | Set up or unlock your own vault. |
| Protected Operator | `myuser` | Check the public catalog, request access and run a command. |
| Protected Keyspout | `keyspout` | Unlock the Protected vault, review requests and manage recovery. |

**Still seeing the old Import page?** Stop the terminal process that started
the old page with Ctrl+C. Run `command -v ksp` to check which executable your
shell selects. Start `ksp ui` again and open the new page. Unlock the vault
and look for **Import from Bitwarden** under **Import**. The Operator uses
**Requests** to ask for access. Only the vault accounts can import.

### Find your way around

Use the sidebar to switch views. On a narrow screen, scroll the row of
views across the top. The header shows the current role and session state.
A locked Personal vault opens on **Overview**. Unlock it to enable **Import**
and **Secrets**. The Operator always works from public names and signed requests.

| Personal vault | Protected Operator | Protected Keyspout |
|---|---|---|
| [![Personal source picker](docs/ui-manual/personal/personal-import-source.png)](docs/ui-manual/personal/personal-import-source.png) | [![Operator request list and selected request](docs/ui-manual/operator/operator-05-requests.png)](docs/ui-manual/operator/operator-05-requests.png) | [![Keyspout review with the pinned version](docs/ui-manual/keyspout/keyspout-06-review-detail.png)](docs/ui-manual/keyspout/keyspout-06-review-detail.png) |
| Choose a source, review names and check the result. | Select a request to see its status and next action. | Check the exact secret version and keys before deciding. |

Select a screenshot in the table to open it at full size. On a wide screen,
the request list and details sit side by side. On a phone, use **All requests**
to return to the list. If the page says the list is stale, refresh it before
you act. If the search returns zero matches, clear the filter to see the full list.

Read the message next to the action. Expand details when you need the full
CLI result. **Cancel** or Escape closes a confirmation dialog. Each local
service accepts only the commands for its role.

### Follow a Protected request across accounts

Start `ksp ui` in each account. Keep each page in its own account. Use the
request ID to follow the same request on both pages.

| Step | Operator | Keyspout |
|---|---|---|
| 1. Enroll once | Open **Agents** and select **Enroll agent**. | [Verify the agent and approve enrollment](#33-agents-list-approve-enrollment-and-remove-enrollment). |
| 2. Ask for access | [Sign a request](#23-requests-create-restore-search-and-filter) for one secret and agent. Set the duration and use count. | Open **Requests** and select **List requests**. |
| 3. Decide | Wait for a decision. **Refresh status** checks the selected request. | [Review the pinned version](#32-review-approve-and-deny-signed-requests) and confirm approval or denial. |
| 4. Use the token | [Fetch the approved token and run a command](#24-review-an-approved-request-fetch-its-token-and-run-it). | An approval issues the token. A denial ends the request. |

For a first test, use a disposable secret and a command that reports only
whether it received a value. Keep passwords, session values and command
output out of screenshots.

## 1. Personal UI

Start the Personal page as your normal account with `ksp ui` and open the
printed loopback URL. The sidebar has Workspace views (Overview, Secrets,
Import, Agents, Shares, Run) and Administration views (Maintenance, Team,
Setup). The footer shows the store home for this service.

### 1.1 Set up a vault

On a fresh home the page opens on Setup with the `not set up` chip.

1. Enter the vault password twice. The password is sent once to the local
   service and is never stored by the browser.
2. Choose the first agent name and the sweep interval in seconds.
3. Choose the vault mode (`Personal (this OS account)`) and whether to install
   the system sweep job.
4. Select **Set up vault**.

![Personal Setup form on a fresh vault](docs/ui-manual/personal/personal-01-setup.png)

After setup succeeds the page shows **Vault is set up**. It does not overwrite
an existing vault. Use the CLI for a second vault in another home.

![Personal Setup complete](docs/ui-manual/personal/personal-02-setup-complete.png)

### 1.2 Open, lock and unlock the vault

Use the top-right **Lock** control to clear the session. Overview then shows
the locked summary and the **Unlock this vault** card. Enter the vault password
and select **Unlock vault**. While the vault is locked, you can still read **Overview**.

![Personal Overview while locked](docs/ui-manual/personal/personal-03-locked.png)

![Personal Overview after unlock](docs/ui-manual/personal/personal-04-unlocked.png)

### 1.3 Read the Overview and refresh status

Overview shows counts for secrets, agents and tokens, plus badges such as
`Vault unlocked` or `Vault locked` and `Sweep fresh` or `Sweep stale`. Select
**Refresh** on the Status card to read the machine state again.

The Status card mirrors `ksp status`: Home, Vault ID, Mode, Secrets, Agents and
Sweeper. The sweep line names the interval and the last proof time. A scheduled
job is not proof that a sweep ran. Expand **Technical details** for the full
record.

![Personal Overview after refreshing status](docs/ui-manual/personal/personal-05-status-refreshed.png)

At the end of a workflow the Overview shows the current secret and agent counts
and the latest sweep proof.

![Personal Overview at the end of the walkthrough](docs/ui-manual/personal/personal-19-overview-final.png)

### 1.4 Store, list, reveal, hide and remove secrets

Open **Secrets**. The store form appears above the vault list.

1. Enter a name and a masked value, then select **Store secret**. Names accept 1 to 128 ASCII letters, digits, dots, underscores or hyphens.
2. Select **Reveal** in one row. The eye button changes to **Hide value** beside the value. Revealing another secret clears the first one.
3. Select **Hide value** or press Escape to return focus to Reveal. Switching windows, navigating away, filtering or locking also clears the value.
4. Check the name in the **Remove** dialog before deleting every version. Copies may survive deletion.

![Personal Secrets list](docs/ui-manual/personal/personal-07-secrets-list.png)

![Personal secret stored](docs/ui-manual/personal/personal-08-secret-stored.png)

![Personal secret revealed](docs/ui-manual/personal/personal-09-secret-revealed.png)

![Personal secret hidden](docs/ui-manual/personal/personal-10-secret-hidden.png)

![Personal secret removed](docs/ui-manual/personal/personal-11-secret-removed.png)

### 1.5 Import a .env file or Bitwarden vault

Open **Import** after unlocking. **Choose source** offers a file picker, a
local path and **Import from Bitwarden**. If you see a previous file result,
choose **Import another file** to see all three choices again.

![Personal Import with upload, path and Bitwarden options](docs/ui-manual/personal/personal-import-source.png)

#### Review a `.env` file

1. Drop a file on **Choose a .env file** or use the file picker. For a file
   on the computer running Keyspout, enter its path and select **Preview path**.
   Use a path if the file or the encoded request exceeds 256 KiB.
2. On **Review names**, check the file and the number of secrets. **New** and
   **Existing** appear when Keyspout can compare the vault names. If the
   source is wrong, choose **Change source**. **Cancel** clears the review.
3. Select the button with the count, for example **Import 2 secrets**.
   An upload uses the bytes you selected. A path import reads the file again.
   If the names changed, preview it again. Values can change under the same names.
4. On **Result**, check **imported** and **unchanged**. Expand **Import details**
   for the CLI result. Choose **View secrets** or **Import another file**.

| Review names | Result |
|---|---|
| ![Personal file name review before writing](docs/ui-manual/personal/personal-import-review.png) | ![Personal import totals and next actions](docs/ui-manual/personal/personal-import-result.png) |

[Compare a path preview](docs/ui-manual/personal/personal-26-import-path-preview.png)
with an [upload preview](docs/ui-manual/personal/personal-23-import-preview.png).
Check the [upload result](docs/ui-manual/personal/personal-24-import-uploaded.png)
or [path result](docs/ui-manual/personal/personal-06-import.png) before retrying.

If the preview shows no names, check the file. If Keyspout cannot read a path,
check the path in the account running the service. [See a path error](docs/ui-manual/personal/personal-25-import-refused.png).

#### Import passwords from Bitwarden

The Bitwarden dialog asks once for **all available login passwords**.
You cannot pick individual items. Bitwarden keeps the originals.

1. Make sure the Bitwarden CLI (`bw`) is on your path. Unlock Bitwarden in
   your terminal. Start a fresh UI from that terminal so it inherits the session.

   ```sh
   export BW_SESSION="$(bw unlock --raw)"
   ksp ui
   ```

   Keep the session in the terminal. After you stop the UI, run `unset BW_SESSION`
   to clear the variable from that shell.
2. Unlock Keyspout and choose **Import → Import from Bitwarden**. Check that the
   dialog names the **Personal** vault. Choose **Cancel** or press Escape to
   leave without writing. Select **Import passwords** to proceed.

   ![Personal confirmation for all available Bitwarden login passwords](docs/ui-manual/personal/personal-bw-confirm.png)

3. Read **Bitwarden import complete**. Expand **Processed names including
   unchanged items** to check the names. **View secrets** opens the list.
   **Import another** returns to the source choices.

| Count | What it means |
|---|---|
| **imported** | Keyspout stored a new password or a new version of a changed password. |
| **unchanged** | The stored password matched. Keyspout kept the current version. |
| **skipped** | The item had no login password to copy. |

| First import | Repeat with the same passwords |
|---|---|
| ![First Personal Bitwarden import](docs/ui-manual/personal/personal-bw-result.png) | ![Repeat import with zero new writes](docs/ui-manual/personal/personal-bw-repeat.png) |

If an import fails, check **Secrets** for partial writes before you retry.

| Message | What to do |
|---|---|
| [Missing CLI](docs/ui-manual/personal/personal-bw-no-bw.png) | Check that `command -v bw` finds the CLI in the terminal that starts Keyspout. |
| [Missing session](docs/ui-manual/personal/personal-27-import-bitwarden.png) | Stop the UI. Unlock Bitwarden and start the UI again from the same terminal. |
| [Invalid session](docs/ui-manual/personal/personal-bw-invalid-session.png) | Get a fresh session and restart the UI. Reloading the browser keeps the old service environment. |

### 1.6 Add and remove agents

Open **Agents** to see the public keys a share can be addressed to.

1. Enter an agent name and select **Add agent**. The page shows public key
   metadata and the fingerprint.
2. To remove an agent, select **Remove** and confirm. Removing an enrollment
   stops future shares. Tokens already issued keep working until their own
   expiry.

![Personal agent added](docs/ui-manual/personal/personal-12-agent-added.png)

![Personal agent removed](docs/ui-manual/personal/personal-18-agent-removed.png)

### 1.7 Create a share, inspect tokens, revoke and use the token list

Open **Shares** to write a sealed token for one agent.

1. Enter the secret name, agent name, duration (`30m`, `1h` and `2d` shortcuts
   are provided), uses and optional output path.
2. Select **Share secret**. Expand **Share details** for the CLI result. The page shows the command the agent can run.
3. Check **Shared tokens** for the active count, uses left and expiry. The page refreshes as tokens expire. **Refresh tokens** checks for changes immediately. **Inspect** toggles the token metadata and its CLI command.
4. **Run** fills in the selected token and agent. Expired tokens disable Run, Copy and Revoke.
5. Choose **Revoke** on a row or supply a path in the revoke form. Check the name, agent and path. **Cancel** keeps the token. **Revoke token** removes the local file. Existing copies may work until expiry.

![Personal share created](docs/ui-manual/personal/personal-13-share-created.png)

![Personal token inspected from the list](docs/ui-manual/personal/personal-20-token-inspect.png)

![Personal run view filled from the selected token](docs/ui-manual/personal/personal-21-run-selected.png)

![Personal token revoked from the selected row](docs/ui-manual/personal/personal-22-revoke-selected.png)

![Review a revocation](docs/ui-manual/personal/personal-revoke-confirm.png)

![Expired token](docs/ui-manual/personal/personal-expired.png)

![Personal token revoked by path](docs/ui-manual/personal/personal-15-revoked.png)

### 1.8 Run a command with a token

Open **Run** to deliver a shared secret to a child process through its
environment. The Run form takes the token path, agent name and command. The
page invokes `ksp run` with the reviewed fields and shows the child's exit code
and output. A successful run consumes one use.

You can also open the form from a token in the Shares list, as shown in section
1.7. The outcome below shows the child receiving the shared value and the token
remaining uses decreasing.

![Personal run result](docs/ui-manual/personal/personal-14-run.png)

### 1.9 Maintenance: sweep, reset and limits

Open **Maintenance**.

- Select **Run sweep now** to remove expired tokens and write a record of the
  sweep. Check `ran_at`, `interval_secs` and `removed`. Deletion is best effort.
- To start over, find **Reset this vault**. Type `reset` and select **Back up and reset**.
  Keyspout writes and verifies an encrypted backup before it deletes the vault.
  If verification fails, stop and check the backup destination.
- Under **Reset complete**, record the backup path and keep the old password.
  Fill in the Setup form and choose **Set up fresh vault**. Check **Personal vault ready**
  on Overview. Enroll agents again and import the secrets you need.

![Personal sweep result](docs/ui-manual/personal/personal-16-sweep.png)

![Personal reset refused for a wrong phrase](docs/ui-manual/personal/personal-28-reset-refused.png)

![Verified backup and fresh setup](docs/ui-manual/personal/personal-29-reset-setup.png)

![Personal fresh vault after reset](docs/ui-manual/personal/personal-29-reset-fresh.png)

### 1.10 Team

Open **Team** to ask the CLI for team trust. Team trust is not part of this
release. The page shows the CLI refusal sentence, which explains that how one
member trusts another member's agent key is still open.

![Personal team refusal](docs/ui-manual/personal/personal-17-team-refused.png)

## 2. Protected Operator UI

The Protected Operator page runs as the Operator account (`myuser` in the test
layout). It has read models and request actions but no vault unlock, review,
recovery or reset control. The header says **This account cannot open the
vault**.

If you already have signed requests, the page opens **Requests**. Otherwise
start on **Overview**. The next step depends on your agent and the queue.

- **Open agents** if you need to enroll an agent.
- In **Public catalog**, select a secret name to fill in a new request.
- **Open requests** takes you to the list. Check the **ready to fetch** count
  for approvals that still need your attention.

### 2.1 Overview and refresh

Check the binding, accounts and vault ID. **Read status** checks the account
binding. **Read catalog** reloads public names and approved enrollments.
Use **Refresh** to update the whole page after the other account acts.

![Protected Operator Overview](docs/ui-manual/operator/operator-01-overview.png)

### 2.2 Agents and enrollment dialog

1. In **Agents**, select a local agent name or enter a name in the form.
   Check the recipient key and request key for an existing identity.
2. Select **Enroll agent**. Verify the name in the dialog and choose **Enroll agent**
   again. **Cancel** or Escape leaves the request unpublished.
3. Use **Search local agents** and the state buttons to find an enrollment.
   Compare both fingerprints with the reviewer. Select **Refresh enrollment status**
   after approval. An approved agent can open **New signed request** from its row.

| Agent message | Next step |
|---|---|
| **Enroll this agent.** | Submit the enrollment request for this local agent. |
| **Waiting for Keyspout.** | Ask the Keyspout account to approve the enrollment. |
| **Verify both fingerprints with Keyspout.** | Stop and compare both keys with the vault owner. |
| **Ready to request.** | Open **Requests** to sign a request. |

Select an agent row to see both full fingerprints. Compare the full values
before you sign. On narrow screens the list keeps the name and state visible.

![Protected Operator Agents](docs/ui-manual/operator/operator-02-agents.png)

![Protected Operator enroll dialog](docs/ui-manual/operator/operator-03-enroll-dialog.png)

![Protected Operator pending enrollment](docs/ui-manual/operator/operator-04-agent-enrolled.png)

### 2.3 Requests: create, restore, search and filter

1. Open **Requests → New signed request**. Choose the public secret name and
   the enrolled agent. Set the duration and **Uses**. Check the summary above
   the buttons. **Sign request** sends it for review. Escape closes the form.
2. In **My requests**, select the new row. Check the request ID before sharing
   it with the reviewer. After you restart the UI, the list still shows the
   requests this account signed.
3. Search by secret, agent or request ID. Use **State** to narrow the results.
   Choose **Clear the filter** when no rows match. On narrow screens, **All requests**
   returns to the search field and keeps your filters.
4. Read the update time below the list. If the read failed, select **Retry**.
   Use **Refresh status** to check the selected request before fetching.

| State | Next action |
|---|---|
| **pending** | Wait for the Keyspout account to decide. |
| **approved** | Check the expiry and uses. Fetch the token while it is valid. |
| **fetched** | Select **Run fetched token**. Fetching uses none of the allowed runs. |
| **denied** | The reviewer declined the request. No token exists for it. |
| **expired** | Sign a new request if you still need access. |

If the page reports a key mismatch, stop and compare both fingerprints under
**Agents**. If the list is stale, Keyspout disables fetching and running from
the selected request until you get a fresh result.

Choose **all** to clear the state restriction. The detail pane shows the
steps **Signed → Approved → Fetched → Run**. Use the message below the steps
to see what you can do now.

![Protected Operator Requests list](docs/ui-manual/operator/operator-05-requests.png)

![Protected Operator new signed request dialog](docs/ui-manual/operator/operator-06-new-request-dialog.png)

![Protected Operator request created](docs/ui-manual/operator/operator-07-request-created.png)

![Protected Operator request list restored after reload](docs/ui-manual/operator/operator-08-requests-restored.png)

![Protected Operator request search empty state](docs/ui-manual/operator/operator-09-search-empty.png)

![Protected Operator pending state filter](docs/ui-manual/operator/operator-10-state-filter.png)

### 2.4 Review an approved request, fetch its token and run it

1. In **Requests**, open the approved row. Check the secret, agent, use count
   and expiry. Choose **Fetch approved token**. Verify the request ID and agent
   in the dialog. Confirm to copy the verified token into the agent’s private
   directory. **Cancel** leaves the token available to fetch.
2. Select **Run fetched token** to fill in the agent and token path. If you
   opened **Run** directly, choose **Select** beside the fetched request.
   Expand **Advanced token path and agent** to check the target.
3. Enter the command. Read **Reviewed arguments** to check how Keyspout split
   it. Select **Review and run**. Check the command and token once more.
   **Cancel** or Escape consumes no use. **Run command** starts the child.
4. Read the exit status. Output starts hidden because a command can print
   secrets. Select **Show output** in private, then **Hide output**. Changing
   the target or leaving the view clears the result. If `env` prints only
   `NAME=`, the assignment is empty. Check the version that Keyspout shared.
   Updating a secret does not change a token for an earlier version.

![Protected Operator approved request detail](docs/ui-manual/operator/operator-11-request-approved.png)

![Protected Operator fetch confirmation dialog](docs/ui-manual/operator/operator-12-fetch-dialog.png)

![Protected Operator request fetched](docs/ui-manual/operator/operator-13-request-fetched.png)

![Protected Operator run view with fetched token](docs/ui-manual/operator/operator-14-run-view.png)

![Protected Operator run confirmation dialog](docs/ui-manual/operator/operator-15-run-dialog.png)

![Protected Operator run result](docs/ui-manual/operator/operator-16-run-result.png)

### 2.5 Settings and Team

Open **Settings → Account and install** to check the account and installation.
Under **UI preferences**, enter a **Default command for Run** and select
**Save preference**. The browser saves this text. Use only a command with
nonsecret arguments. Select **Clear default** to start with a blank command.

Open the Team card under Settings and select **Ask the CLI** to show the team
refusal. Team trust is not in this release, so no team trust is published.

![Protected Operator Settings preference](docs/ui-manual/operator/operator-17-settings.png)

![Protected Operator team refusal](docs/ui-manual/operator/operator-18-team-refusal.png)

## 3. Protected Keyspout app UI

The Protected Keyspout page runs as the Keyspout app account (`keyspout` in the
test layout). It owns the Protected vault and is the only role that can unlock,
review requests, approve enrollments, manage secrets, write backups, stage a
restore or migration, or reset. It never creates or fetches a share request and
never runs a command with a token.

The sidebar has Overview, Requests, Agents, Secrets, Import, Recovery and
Maintenance.

### 3.1 Unlock, lock and the password cache

The locked window shows only **Unlock Keyspout**. Enter the vault password
and choose **Unlock**. If the cache is on, the header shows the time left.
When you finish, choose **Lock**. The service also clears the password when
the timer expires or the service stops.

| How often should Keyspout ask? | What to select |
|---|---|
| Once for a timed session | On **Password cache**, enter the lifetime in minutes or pick a preset. Select **Save cache setting**. The new duration applies at the next unlock. |
| Once per action | Choose **Off** and **Save cache setting**. Lock the session. Unlock to see the workspace. Each vault action still requires its own password. |

Lock and expiry remove the workspace. Unlock again to continue.
When caching is off, Keyspout clears the password field as each action starts.

![Protected Keyspout locked](docs/ui-manual/keyspout/keyspout-01-locked.png)

![Protected Keyspout Overview unlocked](docs/ui-manual/keyspout/keyspout-20-overview-unlocked.png)

![Protected Keyspout cache turned off](docs/ui-manual/keyspout/keyspout-03-cache-off.png)

![Protected Keyspout cache setting saved](docs/ui-manual/keyspout/keyspout-04-cache-settings.png)

![Protected Keyspout password field with caching off](docs/ui-manual/keyspout/keyspout-14-action-password.png)

![Protected Keyspout per-action password reveal](docs/ui-manual/keyspout/keyspout-15-per-action-reveal.png)

Open **Overview** to check the last decision. **Review queue** opens incoming
requests. **Read status** updates the vault ID, agent counts and sweep history.
If the page reports a staged restore or migration, open **Recovery** and check
the destination before you continue.

![Protected Keyspout Overview after unlock and status](docs/ui-manual/keyspout/keyspout-02-unlocked.png)

### 3.2 Review, approve and deny signed requests

A cached unlock opens **Requests** when work is waiting. You can also choose
**Review queue** on Overview. A review pins one version of a secret to one
signed request. It gives you time to check what the agent would receive.

1. Choose **List requests**. Check the last read time. Search by secret, agent
   or request ID. If nothing matches, **Clear search** restores the list.
   If you see **Stale queue**, select **List requests** again.
   Review stays disabled until the read succeeds.
2. Click the row or select **Review**. To find an ID, paste it into search.
   The selected row turns green. The details show progress until the CLI
   verifies the signature and pins the exact Record.
3. Check **Version** and **Decide by**. Compare the secret, agent, recipient
   fingerprint and request key with the expected enrollment. Check the record
   ID and digests. The review deadline limits how long you can decide.
   The share expiry limits how long the agent can use the token.
4. Select **Approve and issue token** or **Deny request**. Compare the pinned
   fields again in the dialog. Enter the vault password if prompted. Confirm
   with the same button label. Escape or **Cancel** leaves the request pending.
5. Check the decision message above the queue. Approval lets the Operator
   fetch the token. Denial issues no token. Both remove the pending row.

If the review expires or the request changes, reload the queue and review
the current record again. Changing the search clears the pinned review.
On a narrow screen **All requests** takes you back to the list.

![Protected Keyspout pending requests](docs/ui-manual/keyspout/keyspout-05-requests.png)

![Protected Keyspout review detail with pinned Record](docs/ui-manual/keyspout/keyspout-06-review-detail.png)

![Protected Keyspout approve confirmation dialog](docs/ui-manual/keyspout/keyspout-07-approve-dialog.png)

![Protected Keyspout request approved](docs/ui-manual/keyspout/keyspout-08-approved.png)

![Protected Keyspout deny review detail](docs/ui-manual/keyspout/keyspout-09-deny-review.png)

![Protected Keyspout deny confirmation dialog](docs/ui-manual/keyspout/keyspout-10-deny-dialog.png)

![Protected Keyspout request denied](docs/ui-manual/keyspout/keyspout-11-denied.png)

### 3.3 Agents: list, approve enrollment and remove enrollment

Open **Agents**. The number beside **Agents** counts pending enrollments.
The number beside **Requests** counts signed requests for a share.
Either account can use **Refresh** after the other account acts.

1. Choose **Pending** and select the agent. Search by name if needed.
   On a phone, choose **All agents** to return to the list.
2. Compare the recipient and request fingerprints with the Operator through a
   separate trusted channel. Check every digit of both fingerprints.
3. Check **I compared both fingerprints with the Operator**. Select
   **Review enrollment**. Read the name and fingerprints again. Confirm
   **Approve enrollment**. Approval moves the agent to **Enrolled**.
   Each share still requires a separate decision.
4. Ask the Operator to refresh **Agents**. Both accounts must see matching keys
   before the Operator signs the first request.

**Key mismatch** shows the incoming and enrolled keys together. Stop and
verify the two identities. Keyspout blocks replacement. If the file changed
during review, refresh and check the new fingerprints. A failed read blocks
approval until a successful refresh.

To stop new shares, choose **Enrolled** and select the name. Choose
**Remove enrollment** and confirm. Existing tokens may still work until
expiry. Removal keeps the Operator's public request. It can appear under
**Pending** again. Verify both keys before you approve it again.

![Protected Keyspout Agents list](docs/ui-manual/keyspout/keyspout-21-agents.png)

![Protected Keyspout enrollment approved](docs/ui-manual/keyspout/keyspout-22-agent-approved.png)

![Protected Keyspout enrollment removed](docs/ui-manual/keyspout/keyspout-23-agent-removed.png)

### 3.4 Secrets: list, reveal, store a version and remove

Open **Secrets**. Use **Refresh** to list names if the cache is off.
**Reveal** opens a progress panel. **Cancel** discards a late reply.
The 15-second timer starts when the value appears.
Type part of a name in **Filter secret names**. Check the version on the
target row. On a phone, read the label beside each icon. On a desktop, hover to read the action.

| Control | Result |
|---|---|
| **+ New secret** above the list | Enter a public name and a masked value. Choose **Create secret**. An existing name can create another version. |
| **Reveal** (eye) | Shows one value for 15 seconds. **Hide value**, Escape, blur, leaving the view, Lock or session expiry clears it. |
| **Update** (pencil) | Keeps the selected name fixed. Enter the new value and choose **Save new version**. |
| **Delete** (trash) | Type the exact name from the dialog. **Remove all versions** deletes the local history. Backups and issued tokens can still hold copies. |

With caching off, enter the vault password for each action. After a write,
refresh the list before choosing another row. Use [Import](#35-import-env-files-and-bitwarden-logins)
to review names from a file or copy Bitwarden passwords.

![Protected Keyspout Secrets list](docs/ui-manual/keyspout/keyspout-24-secrets-list.png)

![Protected Keyspout secret revealed](docs/ui-manual/keyspout/keyspout-12-secret-revealed.png)

![Protected Keyspout secret hidden](docs/ui-manual/keyspout/keyspout-13-secret-hidden.png)

![Protected Keyspout secret stored](docs/ui-manual/keyspout/keyspout-25-secret-stored.png)

![Protected Keyspout secret removed](docs/ui-manual/keyspout/keyspout-26-secret-removed.png)

### 3.5 Import .env files and Bitwarden logins

Run this workflow as the **Keyspout** account. Check **Import into the
Protected vault** before you write. The Operator can read the names you add.
Choose names you can share with that account.

#### Import a .env file into the Protected vault

1. Enter a **.env path** that the Keyspout account can read and choose
   **Preview path**. Or use **Upload a .env file** to preview a browser file.
2. Under **Review**, check the source, count and names. **New version** marks
   a name already in the loaded secret list. **Check on import** means the
   list could not confirm a match. **Clear preview** discards the review.
3. For a path, choose **Import reviewed names**. Editing the path clears the
   preview. If names changed on disk, preview again. Keyspout reads the latest
   values for the reviewed names. For an upload, select the button with the
   name count to write the bytes you previewed.
4. Check **Import complete** and select **Open secret list**. If Keyspout
   refuses a path, check the filename and access from the Keyspout account.

![Protected Keyspout Import view](docs/ui-manual/keyspout/keyspout-27-import.png)

![Protected Keyspout path preview](docs/ui-manual/keyspout/keyspout-28-import-path-preview.png)

![Protected Keyspout path import result](docs/ui-manual/keyspout/keyspout-29-import-path-imported.png)

![Protected Keyspout upload preview](docs/ui-manual/keyspout/keyspout-30-import-upload-preview.png)

![Protected Keyspout upload import committed](docs/ui-manual/keyspout/keyspout-31-import-upload-committed.png)

![Protected Keyspout import refusal for a missing path](docs/ui-manual/keyspout/keyspout-32-import-refused.png)

#### Import Bitwarden logins into the Protected vault

1. Use a verified `bw` executable that the Operator cannot change. Unlock Bitwarden as **Keyspout** and start
   `ksp ui` in the same terminal with `BW_SESSION` set. Follow the
   [session steps](#import-passwords-from-bitwarden) in that account.
2. Choose **Import → Import from Bitwarden**. Check the **Protected** destination
   and the warning about public names. Cancel if any login name must stay private.
   **Import passwords** copies all available login passwords.

   ![Protected Bitwarden confirmation with destination and public name warning](docs/ui-manual/keyspout/keyspout-bw-live-scope.png)

3. Compare the [result counts](#import-passwords-from-bitwarden) with the
   source. Expand the processed names and choose **View secrets** to verify
   the new versions. **Import another** starts another import.

| First import | Repeat import | View secrets |
|---|---|---|
| ![Protected import results](docs/ui-manual/keyspout/keyspout-bw-live-first.png) | ![Unchanged logins on repeat](docs/ui-manual/keyspout/keyspout-bw-live-repeat.png) | ![Protected list after import](docs/ui-manual/keyspout/keyspout-bw-live-secrets.png) |

If the import stops, check **Secrets** before retrying. For a
[missing CLI](docs/ui-manual/keyspout/keyspout-bw-missing-refusal.png) or
[failed trust check](docs/ui-manual/keyspout/keyspout-33-import-bitwarden.png),
verify the executable as Keyspout. For a [locked vault](docs/ui-manual/keyspout/keyspout-bw-locked-refusal.png)
or an [invalid session](docs/ui-manual/keyspout/keyspout-bw-expired-refusal.png),
unlock Bitwarden again and restart the service from that terminal.

### 3.6 Recovery: backup, restore, migrate and reset

Open **Recovery**. The page writes verified backups and stages restore and
migration copies into fresh directories. Staging never replaces the live vault
and never revives old tokens or private keys. Cutover completes only after
explicit setup adoption.

| Recovery overview | Recovery actions |
|---|---|
| ![Protected Recovery overview](docs/ui-manual/keyspout/keyspout-16-recovery.png) | ![Recovery with backup, restore, migration and reset](docs/ui-manual/keyspout/keyspout-34-recovery.png) |

#### Backup

1. Enter a new filename under **Backup file (fresh path)**.
2. Select **Write verified backup**. Check the backup path and the verification result.
   Keep the password you used for this backup.
3. If the [destination already exists](docs/ui-manual/keyspout/keyspout-bw-live-backup-refused.png),
   choose a new filename. The existing backup stays in place.

![Protected Keyspout verified backup written](docs/ui-manual/keyspout/keyspout-35-backup-written.png)

#### Restore into a fresh directory

1. Enter the backup archive path and a fresh restore directory.
2. Select **Restore into fresh directory**. The confirmation dialog names the
   archive, destination and the staged-copy consequence. Escape or Cancel
   stages nothing. **Restore staged copy** confirms.
3. Check the destination and vault ID under **Staged copy verified**.
   The active vault still serves requests from its original directory.

![Protected Keyspout restore confirmation dialog](docs/ui-manual/keyspout/keyspout-36-restore-dialog.png)

![Protected Keyspout restore staged card](docs/ui-manual/keyspout/keyspout-37-restore-staged.png)

Check the path and vault ID before you adopt the copy in setup.
**Clear staged notice** hides the message. The copy stays on disk.

![Protected Keyspout restore dialog cancelled with dummy paths](docs/ui-manual/keyspout/keyspout-17-restore-dialog.png)

#### Stage a Personal migration

1. Enter a Personal source directory and a fresh Protected destination.
2. Select **Stage Personal migration**. The confirmation dialog names the
   source, destination and the staged-copy consequence. Escape or Cancel stages
   nothing. **Stage migration** confirms.
3. The staged card names the migrated path and vault ID. It reminds you to stop
   the old Personal sweep job and complete setup adoption explicitly.

![Protected Keyspout migration confirmation dialog](docs/ui-manual/keyspout/keyspout-38-migrate-dialog.png)

![Protected Keyspout migration staged card](docs/ui-manual/keyspout/keyspout-39-migrate-staged.png)

#### Reset the Protected vault

1. Open **Recovery → Reset vault…**. Check that you intend to delete the
   Protected vault and its enrollment state. **Cancel** leaves the vault in place.
2. Type `reset` exactly. Enter the vault password if prompted. Choose **Reset vault**.
3. Keyspout writes and verifies an encrypted backup before deleting the old
   vault. If backup fails, the original vault stays in place. Resolve the
   backup error before you retry.
4. Under **Reset complete**, record **Backup kept at** and **New vault id**.
   Keep the old password for the backup. Unlock the fresh vault, enroll the
   agents again and import the secrets you need. Old tokens and bindings stay
   out of the new vault.

![Protected Keyspout reset dialog with submit disabled](docs/ui-manual/keyspout/keyspout-18-reset-dialog.png)

![Protected Keyspout reset dialog enabled by the exact phrase](docs/ui-manual/keyspout/keyspout-19-reset-dialog-ready.png)

![Protected Keyspout reset complete](docs/ui-manual/keyspout/keyspout-43-reset-complete.png)

### 3.7 Maintenance: sweep, team and security limits

Open **Maintenance**.

- Select **Run sweep now** to remove expired tokens and terminal review
  artifacts and write the sweep proof. The outcome reports `ran_at`,
  `interval_secs` and `removed`. A sweep records what it checked. Copies may survive deletion.
- Select **Ask the CLI** in the Team card to read why team trust is unavailable.
- The **Security limits** card states the boundaries: best-effort deletion,
  required attendance for Protected approval, and the cached-password rule.

![Protected Keyspout Maintenance view](docs/ui-manual/keyspout/keyspout-40-maintenance.png)

![Protected Keyspout sweep result](docs/ui-manual/keyspout/keyspout-41-sweep.png)

![Protected Keyspout team refusal](docs/ui-manual/keyspout/keyspout-42-team.png)

## 4. Screenshot and test-data notes

### Reproduce the screenshots

Set `KSP_UI_MANUAL_DIR` to a host directory for each run. Run the guest
workflows one at a time. Let Protected sharing finish its cleanup before
starting a Personal workflow. See [the guest testing guide](DEVELOPMENT.md#protected-request-and-import-verification).

| Guest script | What it captures |
|---|---|
| `scripts/ksp-guest-ui-e2e.sh` | Personal setup, secrets, file review, shares, expiry and reset |
| `scripts/ksp-guest-import-e2e.sh` | Personal Bitwarden confirmation, first and repeat imports, missing CLI and session errors |
| `scripts/ksp-guest-protected-sharing-e2e.sh` | Operator and Keyspout enrollment, request decisions, token use, recovery and reset |

The import script writes `ui-*.png` files. The manual uses the `personal-bw-`
prefix for the Bitwarden examples. A separate guest run supplied the Protected
Bitwarden images and occupied backup example. It used a disposable Keyspout
account and a trusted launcher for the lab CLI. See the [verification results](docs/plans/archive/2026-12-24-protected-ux.md#macos-guest-reports).

### Walkthrough checks

Use disposable data. Stop if a screenshot contains a real value or a live URL.

| Workflow | Check |
|---|---|
| Personal Secrets | Reveal a test value, then press Escape. Check that focus returns to **Reveal**. Switch tabs during a pending reveal and verify that the value clears. |
| File import | Preview a path. Change the names in the file and try to import. Verify that Keyspout asks for another review before it writes. |
| Bitwarden | Cancel the first confirmation. Import once, then repeat. Check that matching passwords count as **unchanged**. |
| Personal Shares | Inspect a short share as it expires. On an active row, verify the agent and path before you revoke the token. |
| Protected Operator | Search for a request, filter by state and return from the details. Cancel a run and check that the use count stays the same. |
| Protected Keyspout | Pin a request and cancel the decision. Verify that it stays pending. Check the request ID again after you confirm a decision. |
| Recovery | Try a backup at an occupied path. Confirm that the original file and vault remain intact. Use a fresh path for the verified backup. |
