#!/bin/bash
# Run as root from a trusted local build after Protected setup.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
cd "$(dirname "$0")"
root=/Library/KeyspoutDesktop
name=org.keyspout.desktop.vault
plist=/Library/LaunchDaemons/$name.plist
[[ $EUID == 0 && ! -e $root && ! -L $root && ! -e $plist && ! -L $plist ]]
operator=$(id -u "${1:?Enter the bound Operator login}")
owner=$(id -u keyspout)
[[ $operator != "$owner" && $operator -gt 0 && $owner -gt 0 ]]
test -x /usr/local/bin/ksp
cmp ksp /usr/local/bin/ksp
# Refuse to authorize an unrelated console login or a half-configured installation.
[[ $(stat -f %u /dev/console) == "$operator" ]]
sudo -n -u "$1" env -i HOME="$(dscl . -read "/Users/$1" NFSHomeDirectory | cut -d" " -f2-)" PATH="$PATH" \
    /usr/local/bin/ksp --json status | /usr/bin/plutil -extract operator_account raw -o - - | grep -Fx "$1"
sudo -n -u keyspout env -i HOME=/Users/keyspout PATH="$PATH" \
    /usr/local/bin/ksp --json status | /usr/bin/plutil -extract operator_uid raw -o - - | grep -Fx "$operator"
for path in /usr/local /usr/local/bin /usr/local/bin/ksp; do
    [[ ! -L "$path" && $(stat -f %u "$path") == 0 ]]
    if sudo -n -u "$1" test -w "$path" || sudo -n -u keyspout test -w "$path"; then
        echo "Protected installation refused a writable executable or directory." >&2
        exit 1
    fi
done
for role in Operator Vault; do
    [[ ! -e "/Applications/Keyspout $role.app" && ! -L "/Applications/Keyspout $role.app" ]]
    codesign --verify --strict "Keyspout $role.app"
    if [[ -e "Keyspout $role.app/Contents/Resources/workflows.js" && ! -f /Library/LaunchDaemons/org.cirruslabs.tart-guest-daemon.plist ]]; then
        echo "Test bundles require a disposable guest." >&2
        exit 1
    fi
done
codesign --verify --strict service
umask 022
# Let Operator browse names. The owner creates and checks every output.
recovery="/Users/Shared/Keyspout Recovery"
if [[ ! -e $recovery && ! -L $recovery ]]; then
    mkdir -m700 "$recovery"
    chown keyspout:staff "$recovery"
    chmod +a "user:$1 allow list,search,readattr" "$recovery"
fi
[[ -d $recovery && ! -L $recovery && $(stat -f %u "$recovery") == "$owner" ]]
if sudo -n -u "$1" test -w "$recovery"; then
    echo "The Operator can modify the recovery directory." >&2
    exit 1
fi
mkdir -m755 "$root"
install -o root -g wheel -m755 service "$root/service"
for role in Operator Vault; do
    app="/Applications/Keyspout $role.app"
    ditto --noacl "Keyspout $role.app" "$app"
    chown -R root:wheel "$app"
    chmod -R go-w "$app"
done
pin() {
    hash=$(codesign -dvvv "$1" 2>&1 | sed -n 's/^CDHash=//p')
    [[ ${#hash} == 40 ]]
    printf %s "$hash" > "$root/$2"
}
pin "/Applications/Keyspout Operator.app" operator
pin "/Applications/Keyspout Vault.app" client
pin "$root/service" helper
pin /usr/local/bin/ksp cli
printf %s "$operator" > "$root/operator.uid"
printf %s "$owner" > "$root/owner.uid"
cat > "$plist" <<PLIST
<plist version="1.0"><dict>
<key>Label</key><string>$name</string>
<key>UserName</key><string>keyspout</string>
<key>ProgramArguments</key><array><string>$root/service</string></array>
<key>MachServices</key><dict><key>$name</key><true/></dict>
</dict></plist>
PLIST
plutil -lint "$plist"
launchctl bootstrap system "$plist"
