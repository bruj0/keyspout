#!/bin/bash
# Keep root execution inside the package installed by macOS Installer.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 022
cd /Library/KeyspoutSetup
die() { echo "Keyspout: $*" >&2; exit 1; }
[[ -t 0 && -t 1 ]] || die 'Run Setup.command in a local Terminal.'
if [[ $EUID != 0 ]]; then
    echo "Keyspout needs administrator access to install the local service and both apps."
    [[ $(id -u) == "$(stat -f %u /dev/console)" ]] || die 'Run setup from the Operator desktop.'
    exec /usr/bin/sudo /usr/bin/env -i PATH="$PATH" HOME=/var/root SUDO_UID="$(id -u)" /bin/bash /Library/KeyspoutSetup/Setup.command
fi
operator=$(stat -f %Su /dev/console)
[[ $operator =~ ^[a-zA-Z_][a-zA-Z0-9._-]*$ && $operator != keyspout && $(id -u "$operator") -ge 501 ]] ||
    die 'Sign in as the intended Operator first.'
[[ ${SUDO_UID:-$(id -u "$operator")} == "$(id -u "$operator")" ]] || die 'Start setup on the Operator desktop.'
# Terminal can launch setup while the operator also starts it by hand.
# macOS retains the lock directory until exit. A reboot clears stale state.
lock=/var/run/org.keyspout.desktop.setup
mkdir -m700 "$lock" || die 'Another setup is running. Finish that Terminal session first.'
trap 'rmdir "$lock"' EXIT
for path in /Library/KeyspoutSetup /usr/local /usr/local/bin; do
    [[ ! -L "$path" ]] || die "Unexpected link at $path."
    if [[ -e "$path" ]]; then
        [[ -d "$path" && $(stat -f %u "$path") == 0 ]] || die "Expected a root-owned directory at $path."
        if sudo -n -u "$operator" test -w "$path"; then die "The Operator can write to $path."; fi
    fi
done
# Never execute code from a user-controlled staging directory or approve a stale binding.
[[ ! -L /Library/KeyspoutDesktop && ! -L /Library/LaunchDaemons/org.keyspout.desktop.vault.plist ]] || die 'Unexpected service link.'
if [[ -d /Library/KeyspoutDesktop ]]; then
    [[ -f /Library/KeyspoutDesktop/owner.uid && $(cat /Library/KeyspoutDesktop/owner.uid) == "$(id -u keyspout)" ]] ||
        die 'Vault account mismatch. Stop and review the binding.'

    [[ $(cat /Library/KeyspoutDesktop/operator.uid) == "$(id -u "$operator")" ]] || die 'Different Operator. Stop and review the binding.'
    if ! cmp -s /usr/local/bin/ksp ksp || ! cmp -s /Library/KeyspoutDesktop/service service; then
        die 'Another version is installed. Back up, quit both apps and follow the upgrade guide.'
    fi
    launchctl print system/org.keyspout.desktop.vault >/dev/null
    for role in Operator Vault; do
        codesign --verify --strict "/Applications/Keyspout $role.app"
    done
    bash configure.sh "$operator"
    echo 'Operator and Vault are already installed. Verified the sweep job.'
    exit 0
fi
for path in /Library/LaunchDaemons/org.keyspout.desktop.vault.plist "/Applications/Keyspout Operator.app" "/Applications/Keyspout Vault.app"; do
    [[ ! -L "$path" && ! -e "$path" ]] || die "Existing installation at $path. Stop and review it."
done
cli=/usr/local/bin/ksp
if [[ -e $cli || -L $cli ]]; then
    if [[ ! -f $cli || -L $cli || $(stat -f %u "$cli") != 0 ]] || ! cmp -s ksp "$cli"; then
        die "A different CLI exists at $cli. Back it up and resolve the conflict first."
    fi
fi
if [[ -e /opt/homebrew/bin/ksp || -L /opt/homebrew/bin/ksp ]]; then
    die 'Unlink the Homebrew CLI first with brew unlink ksp. Keep your vault and configuration.'
fi
for role in Operator Vault; do
    [[ ! -e "Keyspout $role.app/Contents/Resources/workflows.js" ]] || die 'Test bundle refused.'
    codesign --verify --strict "Keyspout $role.app"
done
codesign --verify --strict service
codesign --verify --strict ksp
if ! id -u keyspout >/dev/null 2>&1; then
    [[ ! -e /Users/Shared/keyspout-requests && ! -L /Users/Shared/keyspout-requests ]] ||
        die 'Found a Protected installation without its owner. Stop and inspect the binding.'

    [[ ! -e /Users/keyspout && ! -L /Users/keyspout ]] || die 'The owner home exists without an account. Have an administrator inspect it.'
    printf 'Create the standard local account keyspout for the vault? [y/N] '
    read -r consent
    case "$consent" in
        y|Y|yes|YES) ;;
        *) die 'Stopped before creating an account or configuring the vault.' ;;
    esac
    # Allocate an unused local UID. The account has no usable login password.
    uid=501
    while id -nu "$uid" >/dev/null 2>&1; do
        uid=$((uid + 1))
        [[ $uid -lt 1000 ]] || die 'No unused local UID found.'
    done
    dscl . -create /Users/keyspout
    dscl . -create /Users/keyspout Password '*'
    dscl . -create /Users/keyspout UserShell /usr/bin/false
    dscl . -create /Users/keyspout RealName "Keyspout Vault"
    dscl . -create /Users/keyspout PrimaryGroupID 20
    dscl . -create /Users/keyspout NFSHomeDirectory /Users/keyspout
    dscl . -create /Users/keyspout UniqueID "$uid"
    mkdir -m700 /Users/keyspout
    chown keyspout:staff /Users/keyspout
fi
[[ $(id -u keyspout) -ge 501 && $(id -u keyspout) != "$(id -u "$operator")" ]] || die 'Invalid keyspout account.'
[[ $(dscl . -read /Users/keyspout NFSHomeDirectory) == 'NFSHomeDirectory: /Users/keyspout' &&
   -d /Users/keyspout && ! -L /Users/keyspout && $(stat -f %u /Users/keyspout) == "$(id -u keyspout)" ]] ||
    die 'The local keyspout account needs its own home at /Users/keyspout.'
if id -Gn keyspout | tr ' ' '\n' | grep -Fxq admin; then die 'The vault owner must be a standard account.'; fi
if sudo -n -u "$operator" test -w /Users/keyspout; then die 'The Operator can write to the owner home.'; fi
for path in /usr/local /usr/local/bin; do
    if [[ ! -e "$path" ]]; then mkdir -m755 "$path"; fi
    if sudo -n -u keyspout test -w "$path"; then die "The owner can write to $path."; fi
done
if [[ ! -e $cli ]]; then install -m755 -o root -g wheel ksp "$cli"; fi
# configure.sh delegates password handling to ksp. Repeating install preserves a valid binding.
bash configure.sh "$operator"
bash install.sh "$operator"
echo 'Setup complete. Open Keyspout Operator and Keyspout Vault from Applications.'
