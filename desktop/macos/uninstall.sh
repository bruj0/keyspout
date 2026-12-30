#!/bin/bash
# Keep the CLI, agent data, signatures exchanged on disk and store intact.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
label=org.keyspout.desktop.vault
base=/Library/KeyspoutDesktop
plist=/Library/LaunchDaemons/$label.plist
[[ $EUID == 0 && -d $base && ! -L $base && -f $plist && ! -L $plist ]]
[[ $(plutil -extract Label raw -o - "$plist") == "$label" ]]
[[ $(plutil -extract ProgramArguments.0 raw -o - "$plist") == "$base/service" ]]
for role in Operator Vault; do
    bundle="/Applications/Keyspout $role.app"
    [[ -d "$bundle" && ! -L "$bundle" ]]
    [[ $(plutil -extract CFBundleIdentifier raw -o - "$bundle/Contents/Info.plist") == "org.keyspout.desktop.$role" ]]
    if pgrep -fx "$bundle/Contents/MacOS/$role" >/dev/null; then
        echo "Quit both Keyspout apps first." >&2
        exit 1
    fi
done
if launchctl print "system/$label" >/dev/null 2>&1; then
    launchctl bootout "system/$label"
fi
mkdir -p -m700 /var/root/keyspout-desktop-previous
prior=$(mktemp -d /var/root/keyspout-desktop-previous/stage.XXXXXXXX)
mv "$plist" "$base" "/Applications/Keyspout Operator.app" "/Applications/Keyspout Vault.app" "$prior/"
echo "Desktop service removed. Previous bundles saved in $prior"
