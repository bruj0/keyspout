#!/bin/bash
# Produce one universal, ad hoc signed disk image. Never ship guest automation.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=${1:?Pass an absolute path for the artifacts}
[[ $out == /* && $# == 1 ]]
version=$(awk -F'"' '/^version = "/ {print $2; exit}' Cargo.toml)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-beta\.[0-9]+)?$ ]]
arch=$(uname -m)
case "$arch" in arm64|x86_64) ;; *) echo "Unsupported CPU: $arch" >&2; exit 1 ;; esac
mkdir -p "$out" target
scratch=$(mktemp -d "$PWD/target/macos-pkg.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
stage="$scratch/root/Library/KeyspoutSetup"
mkdir -p "$scratch/image" "$scratch/scripts" "$scratch/root/Library"
bash desktop/macos/build.sh "$stage" --universal
rm "$stage/icons"
universal() {
    local cpus
    cpus=" $(lipo -archs "$1") "
    [[ "$cpus" == *" arm64 "* && "$cpus" == *" x86_64 "* ]] || {
        echo "Expected arm64 and x86_64 in $1. Found $cpus" >&2
        exit 1
    }
}
for role in Operator Vault; do
    rm -r "$stage/$role.iconset"
    app="$stage/Keyspout $role.app"
    [[ ! -e "$app/Contents/Resources/workflows.js" ]]
    codesign --verify --strict "$app"
    universal "$app/Contents/MacOS/$role"
done
[[ $("$stage/ksp" --version) == "ksp $version" ]]
for tool in ksp service; do
    universal "$stage/$tool"
    codesign --verify --strict "$stage/$tool"
done
cp desktop/macos/installer/{Setup.command,remove.sh} "$stage/"
cp desktop/macos/installer/{preinstall,postinstall} "$scratch/scripts/"
chmod 755 "$scratch/scripts/"* "$stage/"{Setup.command,remove.sh}
chmod -R go-w "$scratch/root"
if find "$scratch/root" -type l | grep .; then exit 1; fi
# Prevent Installer from relocating the embedded apps to a prior copy in /Applications.
pkgbuild --analyze --root "$scratch/root" "$scratch/components.plist"
python3 - "$scratch/components.plist" <<'PY'
import plistlib
import sys
from pathlib import Path
p = Path(sys.argv[1])
components = plistlib.loads(p.read_bytes())
assert len(components) == 2, components
for component in components:
    component["BundleIsRelocatable"] = False
    component["BundleOverwriteAction"] = "upgrade"
p.write_bytes(plistlib.dumps(components))
PY
pkgbuild --root "$scratch/root" --component-plist "$scratch/components.plist" \
    --identifier org.keyspout.desktop.setup --version "$version" --ownership recommended \
    --scripts "$scratch/scripts" --install-location / "$scratch/image/Keyspout.pkg"
cp desktop/macos/installer/ReadMe.txt "$scratch/image/ReadMe.txt"
name="Keyspout-$version-universal.dmg"
[[ ! -e "$out/$name" ]]
hdiutil create -quiet -fs HFS+ -volname "Keyspout $version" -srcfolder "$scratch/image" -format UDZO "$out/$name"
codesign --force --sign - "$out/$name"
codesign --verify --strict "$out/$name"
hdiutil verify -quiet "$out/$name"
(cd "$out" && shasum -a 256 "$name" > "$name.sha256")
echo "Local signature only. No Apple notarization. $out/$name"
