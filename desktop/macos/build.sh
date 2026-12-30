#!/bin/bash
# Build the two installed roles from the same web assets and Rust binary.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=${1:?Pass an absolute path to a new staging directory}
[[ $out == /* && ( ${2:-} == --guest-test || ${2:-} == --universal || $# == 1 ) ]]
# Use the project toolchain even if a parent profile points Cargo elsewhere.
export CARGO_TARGET_DIR="$PWD/target"
mkdir "$out"
(cd web && npm run build)
# The downstream sync renames the CLI package. Both trees expose the same bin.
package=$(awk -F'"' '/^name = "/ {print $2; exit}' crates/keyspout-cli/Cargo.toml)
version=$(awk -F'"' '/^version = "/ {print $2; exit}' Cargo.toml)
app_version=${version%%-*}
# CFBundleVersion permits three numeric components, with a beta suffix.
build_number=${version/-beta./b}
if [[ ${2:-} == --guest-test ]]; then
    cargo build --offline -p "$package"
    cp target/debug/ksp "$out/ksp"
else
    if [[ ${2:-} == --universal ]]; then
        export MACOSX_DEPLOYMENT_TARGET=14.0
        for cpu in aarch64 x86_64; do
            cargo build --offline --locked --release -p "$package" --target "$cpu-apple-darwin"
        done
        lipo -create target/{aarch64,x86_64}-apple-darwin/release/ksp -output "$out/ksp"
    else
        cargo build --offline --locked --release -p "$package"
        cp target/release/ksp "$out/ksp"
    fi
    codesign -fs - --options runtime "$out/ksp"
fi
clang -fobjc-arc -Wall -Werror -framework AppKit desktop/macos/Icons.m -o "$out/icons"
arch_flags=()
if [[ ${2:-} == --universal ]]; then
    arch_flags=(-arch arm64 -arch x86_64)
fi
compile() {
    clang ${arch_flags[@]+"${arch_flags[@]}"} -mmacosx-version-min=14 -Wall -Werror -fobjc-arc -framework AppKit -framework WebKit -framework Security \
        -framework SystemConfiguration desktop/macos/Session.m "$@"
}
for role in Vault Operator; do
    bundle="$out/Keyspout $role.app/Contents"
    mkdir -p "$bundle/MacOS" "$bundle/Resources"
    cat > "$bundle/Info.plist" <<PLIST
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>$role</string>
<key>CFBundleIdentifier</key><string>org.keyspout.desktop.$role</string>
<key>CFBundleName</key><string>Keyspout $role</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleIconFile</key><string>Role.icns</string>
<key>CFBundleShortVersionString</key><string>$app_version</string>
<key>CFBundleVersion</key><string>$build_number</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
    mkdir "$out/$role.iconset"
    "$out/icons" "$role" "$out/$role.iconset"
    python3 desktop/macos/icons.py "$out/$role.iconset" "$bundle/Resources/Role.icns"
    page=protected-keyspout
    if [[ $role == Operator ]]; then page=protected-operator; fi
    sed -e 's@/assets/@assets/@g' -e '/<script /d' \
        -e '/<head>/a\
<meta http-equiv="Content-Security-Policy" content="default-src '\''none'\''; script-src '\''self'\''; style-src '\''self'\'' '\''unsafe-inline'\''; img-src data:; form-action '\''none'\''; base-uri '\''none'\''">
' "web/$page.html" > "$bundle/Resources/index.html"
    cp -R web/dist/assets "$bundle/Resources/"
    flags=(-DDESKTOP)
    if [[ ${2:-} == --guest-test ]]; then
        flags+=(-DGUEST_TEST)
        cp desktop/macos/tests/workflows.js "$bundle/Resources/"
    fi
    compile "${flags[@]}" "-D$(echo "$role" | tr '[:lower:]' '[:upper:]')" desktop/macos/App.m desktop/macos/VaultControls.m -o "$bundle/MacOS/$role"
    codesign -fs - --options runtime "$out/Keyspout $role.app"
done
compile desktop/macos/Service.m -o "$out/service"
codesign -fs - --options runtime "$out/service"
cp desktop/macos/{install,configure,uninstall}.sh "$out/"
