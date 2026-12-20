#!/bin/bash
# Verify a final, already signed and stapled DMG; never modify Gatekeeper or
# execute the payload. Run on a Mac with the matching native architecture.
set -euo pipefail
export LC_ALL=C

fail() { printf '%s\n' "$1" >&2; exit 1; }
[[ $# -eq 4 ]] || fail "Usage: $0 <absolute-dmg-path> <arm64|x86_64> <Apple-Team-ID> <expected-sha256>"
dmg=$1
architecture=$2
team=$3
digest=$4
[[ "$dmg" == /*.dmg && -f "$dmg" && ! -L "$dmg" ]] || fail 'Expected an absolute path to a regular DMG.'
[[ "$architecture" == arm64 || "$architecture" == x86_64 ]] || fail 'Unsupported architecture.'
[[ "$team" =~ ^[A-Z0-9]{10}$ ]] || fail 'Invalid Apple Team ID.'
[[ "$digest" =~ ^[a-f0-9]{64}$ ]] || fail 'Expected a lowercase SHA-256 digest.'
[[ "$(/usr/bin/uname -s)" == Darwin && "$(/usr/bin/uname -m)" == "$architecture" ]] || fail 'A matching native macOS host is required.'

scratch=$(/usr/bin/mktemp -d /private/tmp/cyberaudit-distribution.XXXXXX)
image="$scratch/installer.dmg"
mount="$scratch/mounted"
mounted=false
cleanup() {
    if $mounted; then
        /usr/bin/hdiutil detach "$mount" >/dev/null || return 1
    fi
    /bin/rm -f "$image"
    /bin/rmdir "$mount" "$scratch"
}
trap cleanup EXIT
/bin/mkdir "$mount"
/bin/cp "$dmg" "$image"
actual=$(/usr/bin/shasum -a 256 "$image")
[[ "${actual%% *}" == "$digest" ]] || fail 'DMG SHA-256 does not match the release manifest.'
/usr/bin/hdiutil verify "$image"

# Apple TN3127: require the Developer ID CA and Developer ID Application leaf,
# and pin the team instead of accepting any valid Apple-issued signature.
developer_id="anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"$team\""
/usr/bin/codesign --verify --strict -R="$developer_id" "$image"
/usr/bin/xcrun stapler validate "$image"
[[ "$(/usr/sbin/spctl --status)" == 'assessments enabled' ]] || fail 'Gatekeeper assessments must be enabled.'
/usr/sbin/spctl --assess --type open --context context:primary-signature "$image"

/usr/bin/hdiutil attach -nobrowse -readonly -mountpoint "$mount" "$image" >/dev/null
mounted=true
app="$mount/CyberAudit OS.app"
executable="$app/Contents/MacOS/cyberaudit-desktop"
[[ -d "$app" && ! -L "$app" && -f "$executable" && ! -L "$executable" ]] || fail 'CyberAudit app bundle not found.'
[[ "$(/usr/bin/lipo -archs "$executable")" == "$architecture" ]] || fail 'Unexpected app executable architecture.'
/usr/bin/codesign --verify --deep --strict "$app"
/usr/bin/codesign --verify --strict -R="$developer_id and identifier \"com.pixart.cyberaudit\"" "$app"
/usr/bin/xcrun stapler validate "$app"
/usr/sbin/spctl --assess --type execute "$app"

printf 'PASS macOS installer verification (%s, SHA-256 %s).\n' "$architecture" "$digest"
