#!/bin/bash
# Build ad-hoc test packages or check a pair of finished release assets.
# Never sign the originals, submit, publish, install or launch the app.
set -euo pipefail
umask 077
fail_check() {
    echo "Packaging check failed. $*" >&2
    exit 1
}
if [[ $# == 1 && -d "$1/Contents" ]]; then
    mode=local
elif [[ $# == 3 && "$1" == "--verify-release" && -f "$2" && -f "$3" ]]; then
    mode=release
else
    echo "Usage: $0 /path/to/unsigned/Flapsy.app" >&2
    echo "       $0 --verify-release /path/to/Flapsy.zip /path/to/Flapsy.dmg" >&2
    exit 2
fi
root="$(cd "$(dirname "$0")/.." && pwd -P)"
work="$(mktemp -d "${TMPDIR:-/tmp}/Flapsy-Package-Test.XXXXXXXX")"
echo "Temporary package checks: $work"
mkdir "$work/stage" "$work/unpacked" "$work/mount"
if [[ "$mode" == release ]]; then
    zip="$(cd "$(dirname "$2")" && pwd -P)/$(basename "$2")"
    dmg="$(cd "$(dirname "$3")" && pwd -P)/$(basename "$3")"
    team="$(awk '$1 == "DEVELOPMENT_TEAM:" {gsub(/"/, "", $2); print $2}' "$root/project.yml")"
    [[ "$team" =~ ^[A-Z0-9]{10}$ ]] || fail_check "Missing signing team in project.yml."
    # Apple TN3127, Developer ID Application certificate under Apple's
    # Developer ID intermediate, constrained to this project's team.
    requirement="anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"$team\""
    codesign --verify --strict "-R=$requirement" "$dmg" || fail_check "Check the DMG signature and signing team."
    xcrun stapler validate "$dmg"
    spctl --assess --type open --context context:primary-signature --verbose=2 "$dmg"
    ditto -x -k "$zip" "$work/unpacked"
    app="$work/unpacked/Flapsy.app"
else
    export COPYFILE_DISABLE=1
    app="$work/stage/Flapsy.app"
    ditto "$1" "$app"
fi
identifier="$(plutil -extract CFBundleIdentifier raw "$app/Contents/Info.plist")"
version="$(plutil -extract CFBundleShortVersionString raw "$app/Contents/Info.plist")"
build="$(plutil -extract CFBundleVersion raw "$app/Contents/Info.plist")"
[[ "$identifier" == "com.knox.app" ]] || fail_check "Unexpected bundle identifier."
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$build" =~ ^[0-9]+$ ]] || fail_check "Invalid version or build number."
expected_version="$(awk '$1 == "MARKETING_VERSION:" {gsub(/"/, "", $2); print $2}' "$root/project.yml")"
expected_build="$(awk '$1 == "CURRENT_PROJECT_VERSION:" {gsub(/"/, "", $2); print $2}' "$root/project.yml")"
if [[ "$version" != "$expected_version" || "$build" != "$expected_build" ]]; then
    echo "Bundle version $version ($build) differs from project.yml $expected_version ($expected_build)" >&2
    exit 1
fi
[[ "$(plutil -extract CFBundleExecutable raw "$app/Contents/Info.plist")" == "Flapsy" ]] || fail_check "Unexpected executable name."
test_content="$(find "$app" \( -name '*.xctest' -o -name 'Legacy2610.json' \) -print -quit)"
[[ -z "$test_content" ]] || fail_check "Test content in the app bundle."
[[ "$(plutil -extract LSMinimumSystemVersion raw "$app/Contents/Info.plist")" == 14.0* ]] || fail_check "Unexpected deployment target."
[[ "$(plutil -extract LSUIElement raw "$app/Contents/Info.plist")" == "true" ]] || fail_check "Expected a menu bar app."
[[ -x "$app/Contents/MacOS/Flapsy" ]] || fail_check "Missing app executable."
echo "Checking $identifier $version ($build)"
if [[ "$mode" == local ]]; then
    codesign --force --sign - --timestamp=none --options runtime \
        --entitlements "$root/dist-entitlements.plist" "$app"
fi
check_entitlements() {
    codesign --display --arch "$2" --xml --entitlements - "$1" > "$work/signed.plist"
    python3 - "$root/dist-entitlements.plist" "$work/signed.plist" <<'PY'
import plistlib
import sys
with open(sys.argv[1], 'rb') as expected, open(sys.argv[2], 'rb') as actual:
    requested, embedded = plistlib.load(expected), plistlib.load(actual)
if requested != embedded or embedded.get("com.apple.security.get-task-allow"):
    raise SystemExit("Unexpected distribution entitlements")
PY
}

check_app() {
    local bundle="$1"
    codesign --verify --strict --deep --all-architectures "$bundle"
    if [[ "$mode" == release ]]; then
        codesign --verify --strict --all-architectures "-R=$requirement and identifier \"com.knox.app\"" "$bundle"
        xcrun stapler validate "$bundle"
        syspolicy_check distribution "$bundle"
    fi
    local architectures
    architectures="$(lipo -archs "$bundle/Contents/MacOS/Flapsy")"
    [[ "$architectures" == "arm64 x86_64" || "$architectures" == "x86_64 arm64" ]] || fail_check "Expected Apple silicon and Intel."
    for arch in arm64 x86_64; do
        codesign --display --verbose=4 --arch "$arch" "$bundle" 2>&1 | grep 'flags=.*runtime' >/dev/null ||
            fail_check "Missing Hardened Runtime on $arch."
        check_entitlements "$bundle" "$arch"
    done
    cmp "$app/Contents/MacOS/Flapsy" "$bundle/Contents/MacOS/Flapsy"
    cmp "$app/Contents/Info.plist" "$bundle/Contents/Info.plist"
}
check_app "$app"

if [[ "$mode" == local ]]; then
    zip="$work/TEST-ONLY-Flapsy-$version.zip"
    dmg="$work/TEST-ONLY-Flapsy-$version.dmg"
    ditto -c -k --keepParent "$app" "$zip"
    ditto -x -k "$zip" "$work/unpacked"
    check_app "$work/unpacked/Flapsy.app"
    ln -s /Applications "$work/stage/Applications"
    hdiutil create -quiet -volname "Flapsy Packaging Test" -srcfolder "$work/stage" \
        -fs HFS+ -format UDZO "$dmg"
    codesign --force --sign - --timestamp=none --identifier "$identifier.packaging-test" "$dmg"
fi
echo "ZIP app checks passed"
codesign --verify --strict "$dmg"
hdiutil verify -quiet "$dmg"
hdiutil attach -quiet -readonly -nobrowse -noautoopen -mountpoint "$work/mount" "$dmg"
trap 'hdiutil detach -quiet "$work/mount"' EXIT
check_app "$work/mount/Flapsy.app"
echo "DMG app checks passed"
if [[ "$mode" == release ]]; then
    shasum -a 256 "$zip" "$dmg"
else
    echo "Ad-hoc QA copies only. Never distribute these files."
fi
