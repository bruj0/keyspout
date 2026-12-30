#!/bin/bash
# Mount read-only, inspect the real payload, and never run the system installer on the build host.
set -euo pipefail
disk=${1:?Pass the path to the release DMG}
[[ $disk == /* && -f $disk && ! -L $disk ]]
scratch=$(mktemp -d)
mounted=false
cleanup() {
    if [[ $mounted == true ]]; then hdiutil detach "$scratch/image" -quiet || return 1; fi
    rm -rf "$scratch/package"
    rmdir "$scratch/image" "$scratch"
}
trap cleanup EXIT
mkdir "$scratch/image"
(cd "$(dirname "$disk")" && shasum -a 256 -c "$(basename "$disk").sha256")
codesign --verify --strict "$disk"
hdiutil attach -nobrowse -readonly -mountpoint "$scratch/image" "$disk" >/dev/null
mounted=true
pkgutil --expand-full "$scratch/image/Keyspout.pkg" "$scratch/package"
stage="$scratch/package/Payload/Library/KeyspoutSetup"
test -x "$stage/Setup.command"
test -x "$scratch/package/Scripts/postinstall"
test -x "$scratch/package/Scripts/preinstall"
test ! -e "$stage/icons"
grep -q 'identifier="org.keyspout.desktop.setup"' "$scratch/package/PackageInfo"
for role in Operator Vault; do
    bundle="$stage/Keyspout $role.app"
    codesign --verify --strict "$bundle"
    test ! -f "$bundle/Contents/Resources/workflows.js"
    test -s "$bundle/Contents/Resources/index.html"
done
for binary in ksp service "Keyspout Operator.app/Contents/MacOS/Operator" "Keyspout Vault.app/Contents/MacOS/Vault"; do
    codesign --verify --strict "$stage/$binary"
    slices=" $(lipo -archs "$stage/$binary") "
    [[ "$slices" == *" arm64 "* && "$slices" == *" x86_64 "* ]]
done
expected=$(basename "$disk" -universal.dmg)
test "$("$stage/ksp" --version)" == "ksp ${expected#Keyspout-}"
