#!/usr/bin/env bash
# Checks a built and signed APK: signature, alignment, and that it holds nothing
# but this app. Usage: SDK=/path/to/sdk test/apk.sh APK [SHA-256 of the certificate]
set -euo pipefail
apk=$1
BT="${SDK:?set SDK to the Android SDK}/build-tools/34.0.0"
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT

same() {
    diff "$W/want" "$W/have" || { echo "FAIL $1 (< expected, > in the APK)"; exit 1; }
    echo "ok   $1"
}

"$BT/aapt2" dump badging "$apk" > "$W/badging"
min=$(sed -n "s/^\(minSdkVersion\|sdkVersion\):'\(.*\)'/\2/p" "$W/badging")
grep '^package:' "$W/badging"
if grep -q debuggable "$W/badging"; then echo "FAIL debuggable"; exit 1; fi

"$BT/apksigner" verify --verbose --print-certs --min-sdk-version "$min" "$apk" > "$W/sig"
grep -E '^Verified using|certificate (DN|SHA-256)' "$W/sig"
printf '%s\n' "Verified using v1 scheme (JAR signing): true" "Verified using v2 scheme (APK Signature Scheme v2): true" "Number of signers: 1" > "$W/want"
grep -E '^Verified using v[12] |^Number of signers' "$W/sig" > "$W/have" || true
same "signed with v1 and v2, valid from Android API $min on"
if [ -n "${2:-}" ]; then
    echo "$2" > "$W/want"
    sed -n 's/^Signer #1 certificate SHA-256 digest: //p' "$W/sig" > "$W/have"
    same "certificate"
fi
"$BT/zipalign" -c 4 "$apk"
echo "ok   aligned"

printf '%s\n' AndroidManifest.xml META-INF/MANIFEST.MF META-INF/SIGNER.RSA META-INF/SIGNER.SF classes.dex resources.arsc > "$W/want"
unzip -Z1 "$apk" | sed -E 's,^META-INF/[^/]+\.(RSA|SF)$,META-INF/SIGNER.\1,' | LC_ALL=C sort > "$W/have"
same "files"

printf '%s\n' android.permission.READ_EXTERNAL_STORAGE android.permission.WRITE_EXTERNAL_STORAGE > "$W/want"
"$BT/aapt2" dump permissions "$apk" | sed -n "s/^uses-permission[^:]*: name='\([^']*\)'.*/\1/p" | sort > "$W/have"
same "permissions"

unzip -q -o "$apk" classes.dex -d "$W"
"$BT/dexdump" "$W/classes.dex" | sed -n "s/^ *Class descriptor *: '\(.*\)'/\1/p" > "$W/classes"
[ -s "$W/classes" ]
: > "$W/want"
grep -v '^Lorg/htcsurvey/' "$W/classes" > "$W/have" || true
same "classes, $(wc -l < "$W/classes"), all of org.htcsurvey"
