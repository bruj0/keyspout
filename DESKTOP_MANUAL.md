# Keyspout on the Mac desktop

Open **Keyspout Operator** (paper plane) and **Keyspout Vault** (lock) from Applications. Keep both windows open on the same desktop. You can start either one first. To keep both icons visible, Control-click each Dock icon and select **Options → Keep in Dock**.

[First launch](#first-launch) · [Enroll an agent](#enroll-an-agent) · [Request access](#request-access) · [Run a command](#run-a-command) · [Secrets](#manage-secrets) · [Recovery](#backup-and-recovery) · [Troubleshooting](#troubleshooting)

[![Operator in front of Vault on one macOS desktop](docs/desktop/desktop.png)](docs/desktop/desktop.png)

## First launch

This guide covers [Keyspout 2.0.0](https://github.com/bruj0/keyspout/releases/tag/v2.0.0) on macOS 14 or later.
After setup, run `/usr/local/bin/ksp --version` in Terminal. Expect `ksp 2.0.0`.
Keep your v1 vault separate.

An administrator installs both apps once and binds the Operator login to the standard account `keyspout`. Follow the [installation guide](desktop/macos/README.md) for a new Mac or an upgrade. Only the Operator needs a desktop login. The owner service starts when Vault connects.

| Window | Use it for | Who can use it |
|---|---|---|
| Operator | Enroll agents, sign requests, fetch tokens and run commands | The bound Operator |
| Vault | Store values, review requests, approve agents and recover the vault | A trusted person with the vault password at the Operator desktop |

The Operator can see public secret names. Use names that disclose no confidential information. Both windows share your screen and keyboard. Only unlock Vault on a trusted desktop. A person with administrator or screen-control access can observe or change what you do.

![Locked Vault window](docs/desktop/locked.png)

Select **Unlock** in Vault. Enter the **vault password** in the native prompt. Use **Overview → Read status** to check the account and vault. In Operator, compare the account and vault under **Overview** before enrolling anyone.

![Vault status, password cache and lock button](docs/desktop/overview.png)

For a first vault, the desktop starts with caching off. An existing setting carries over. Set the cache lifetime in minutes and click **Save cache setting**. Confirm the change. Zero switches caching off. Vault asks again for approvals, writes and reveals. Use **Lock** before leaving the desk. Locking Vault leaves Operator usable. Issued tokens keep their own limits.

## Enroll an agent

1. In Operator, open **Agents**. Enter a short name such as `builder`, click **Enroll agent**, and confirm. The private keys stay in the Operator account.
2. Select the row to see both fingerprints. In Vault, open **Agents → Pending**, refresh and select the same name.
3. Compare every character of the recipient and request fingerprints through a trusted channel. Stop if either differs. A matching name alone cannot identify the keys.
4. Check the comparison box, select **Review enrollment**, then **Approve enrollment**. Authorize in the native prompt.
5. In Operator select **Refresh enrollment status**. An approved agent can sign a request. Each share still requires a decision.

![Operator shows the public fingerprints for builder](docs/desktop/operator-agents.png)

![Vault shows the matching pending enrollment and comparison checkbox](docs/desktop/agents.png)

To stop new requests from an agent, use **Vault → Agents → Enrolled**, select its name and review **Remove enrollment**. Its original enrollment file may appear under Pending again. Recheck both fingerprints before approving it again. Removing enrollment cannot recall copies already held by the agent.

## Request access

In Operator, **Overview → Public catalog** shows counts. Open **Requests** and filter the **Secrets** list above **My requests**. Click **Request** beside the secret, then choose an approved agent. You can also start from an agent’s row in **Agents**. Check the agent, duration and use count. The defaults are one hour and one use. Choose **Sign request**.

![Signing a request with desktop name suggestions](docs/desktop/suggestions.png)

![One-hour request with one use](docs/desktop/request.png)

**Requests** shows the request ID and state. If two requests look alike, compare their complete IDs. Signing creates a pending request. It gives the agent no secret yet.

![Operator tracks pending, approved and denied requests](docs/desktop/requests.png)

In Vault open **Requests → List requests**. Choose **Review** on the matching row. Check the secret version, agent, use count and expiry. Expand the ID and fingerprint details when comparing a request. The deadline for this review can arrive before the share expires. Review again when it expires.

![Vault lists pending requests for individual review](docs/desktop/approval-queue.png)

Choose **Approve and issue token** or **Deny request**. Read the confirmation and authorize the decision with the vault password. Cancel to leave the decision open.

![Approval confirmation with the pinned version and use count](docs/desktop/review.png)

## Run a command

1. In Operator open **Requests**, select the request and click **Refresh status**. If denied, check the reason with the vault owner. If approved, select **Fetch approved token** and confirm. Fetching consumes no use.
2. Choose **Run fetched token**. Check the name, agent and request ID. **More info** shows the complete token path. Use the advanced controls only if you already know the path and agent.
3. Enter an executable and its arguments. The example uses `/usr/bin/true` to check a successful exit without printing a value. Even a test can consume a use.
4. Click **Review and run**, check the parsed arguments, then select **Run command**. The command runs as Operator and receives the secret in its environment. Keep values out of the command line.
5. Check the exit code. **Show output** can expose secrets. Hide output before sharing your screen. Request a fresh token if the current one expires or runs out of uses.

![Selected token and reviewed arguments before execution](docs/desktop/token.png)

![Successful command with output hidden](docs/desktop/run.png)

**Settings → Save preference** stores a default command for this Mac account. Use only nonsecret arguments. **Clear default** removes it. A copied token and private key can bypass the local use count. Choose commands you trust.

## Manage secrets

In Vault open **Secrets**. Click **New secret**, enter a name and choose **Create secret**. Enter the value at the first secure prompt and the vault password at the next one. Use the pencil to save a new version. **Reveal** displays the value in a native window for up to 15 seconds. Select **Hide** to close it sooner.

![Vault shows names, version counts and actions](docs/desktop/secrets.png)

The trash button removes every version. Check the name and type it exactly to confirm. A new version does not withdraw a value already delivered to a command.

### Import

Open **Import** and choose one source. Review the names first. A changed value creates a version. The file and clipboard previews expire after two minutes. File and clipboard previews last two minutes. If you cancel or the preview expires, preview again.

- **Upload file** opens a Mac file chooser under Operator. Pick a UTF-8 file up to 256 KiB. Check the preview and authorize the import.
- **Paste .env** reads the clipboard after you confirm. Copy the file contents, choose **Preview .env from clipboard…**, then check the names. Clear the clipboard afterward. Clipboard managers may retain copies.
- **File path** reads a file as the owner account. Enter an absolute path visible to that account and select **Preview names**. Use Upload for files on the Operator desktop.
- **Bitwarden** requires a trusted `bw` CLI and an unlocked owner session. Select **Import from Bitwarden**, review **Import passwords**, then enter the vault password and session in their separate prompts. If a batch fails, inspect Secrets before retrying.

![Clipboard preview shows the name before import](docs/desktop/import.png)

![Bitwarden import in Vault](docs/desktop/bitwarden.png)

## Backup and recovery

Use **Vault → Recovery**. The chooser starts at `/Users/Shared/Keyspout Recovery`. The owner writes there. For a private location under the owner home, type the absolute path. Choose fresh destinations outside hidden folders.

- **Backup**. Select **Save as…** or type a new filename such as `/Users/Shared/Keyspout Recovery/friday.kspbak`. Select **Write verified backup** and authorize. Check for the verification result. Keep the password available separately.
- **Restore**. Select **Choose file**, choose the archive, then **Choose parent**. Check the proposed new folder. Select **Review restore** and **Restore staged copy**. Verify the staged copy before any cutover.
- **Migration**. Choose a Personal vault folder that the owner can read and a new Protected destination. Select **Review migration** and **Stage migration**. The original stays active. Arrange the switch with the administrator. Old tokens and private keys stay inactive.

![Recovery tools for writing a backup, restoring and migrating](docs/desktop/recovery.png)

![Verified backup and staged restore](docs/desktop/recovery.png)

**Reset vault…** removes the active vault and Protected state after writing and verifying an encrypted backup. It keeps configuration and backups. Cancel if you want to restore a copy. To reset deliberately, type `reset`, confirm the action and authorize it. Quit both apps and have the administrator repeat the [configuration step](desktop/macos/README.md) before reopening.

![Reset requires a typed confirmation](docs/desktop/reset.png)

## Maintenance

Open **Maintenance → Run sweep now** to check expired items. Authorize and check the last sweep time. Cleanup is best effort. Desktop setup checks the first automatic sweep. If the job goes missing, rerun `/Library/KeyspoutSetup/Setup.command` as the bound Operator with the matching 2.0.0 apps and CLI. Setup keeps the vault and the sweep interval. **Ask the CLI** reports the current limits on team support.

![Last sweep and security limits](docs/desktop/maintenance.png)

## Troubleshooting

| Symptom | Next step |
|---|---|
| Vault is locked or disconnected | Bring Vault forward and unlock. After an interrupted operation, refresh the affected list before repeating a write. |
| No agent appears in the signing dialog | Refresh enrollment in Operator. Check Pending and Key mismatch in Vault. |
| Operator still shows pending | List requests in Vault. Check the ID. After a decision, refresh status in Operator. |
| Signature error after a reset | Stop. Have the administrator check the vault identity and old exchange files. Keep the evidence for investigation. |
| A picker refuses a path | Check which account owns the file. Use the recovery folder for archives and Upload for Operator imports. |
| A command cannot run | Check the selected agent, expiry, uses and executable path. Finder launches may have a different PATH from Terminal. |

For a home page use the [full desktop capture](docs/desktop/desktop.png) or [approval dialog](docs/desktop/review.png). The examples use disposable guest data. The full desktop is 3072 × 2160 and individual windows are 2640 × 1880.
