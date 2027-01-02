#!/usr/bin/env bash
#
# Command-line build: aapt2 link -> javac -> d8 -> zipalign -> apksigner.
# Needs an Android SDK with platforms;android-23 and build-tools;34.0.0, and JDK 17.
#   SDK=/path/to/sdk KS=/path/to/release.keystore ./build.sh
# KS=none stops before signing and leaves build/app-unsigned.apk.
# An update installs over an older version only when signed with the same key.
#
set -euo pipefail

SDK="${SDK:-${ANDROID_HOME:?set SDK to the Android SDK}}"
BT="$SDK/build-tools/34.0.0"
PLATFORM="$SDK/platforms/android-23/android.jar"

HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

OUT="build"
KS="${KS:-$HERE/signing.keystore}"
rm -rf "$OUT"
mkdir -p "$OUT/gen" "$OUT/classes"

echo "[1/6] aapt2 link (resources + manifest -> base.apk)"
"$BT/aapt2" link \
    -o "$OUT/base.apk" \
    -I "$PLATFORM" \
    --manifest AndroidManifest.xml \
    --java "$OUT/gen" \
    --min-sdk-version 9 \
    --target-sdk-version 23

echo "[2/6] javac"
find src "$OUT/gen" -name '*.java' > "$OUT/sources.txt"
javac -source 1.8 -target 1.8 -encoding UTF-8 \
    -bootclasspath "$PLATFORM" \
    -d "$OUT/classes" @"$OUT/sources.txt"

echo "[3/6] d8 (-> classes.dex)"
CLASSES="$(find "$OUT/classes" -name '*.class')"
"$BT/d8" --min-api 9 --lib "$PLATFORM" --output "$OUT" $CLASSES

echo "[4/6] add classes.dex into apk"
cp "$OUT/base.apk" "$OUT/app-unaligned.apk"
( cd "$OUT" && "$BT/aapt" add app-unaligned.apk classes.dex >/dev/null )

echo "[5/6] zipalign"
"$BT/zipalign" -f 4 "$OUT/app-unaligned.apk" "$OUT/app-unsigned.apk"

if [ "$KS" = none ]; then
    echo "[6/6] not signed: $OUT/app-unsigned.apk"
    exit 0
fi
echo "[6/6] sign"
if [ ! -f "$KS" ]; then
    echo "no keystore at $KS: making a new one (this APK will not install over other builds)"
    keytool -genkeypair -keystore "$KS" -storepass android -keypass android \
        -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
        -dname "CN=Android Debug,O=Android,C=US" >/dev/null 2>&1
fi
"$BT/apksigner" sign \
    --ks "$KS" --ks-pass pass:android --key-pass pass:android \
    --min-sdk-version 9 \
    --out "$OUT/device-survey.apk" "$OUT/app-unsigned.apk"

echo
"$BT/apksigner" verify --verbose "$OUT/device-survey.apk" | head -n 8 || true
echo
echo "Built: $OUT/device-survey.apk"
ls -l "$OUT/device-survey.apk"
sha256sum "$OUT/device-survey.apk"
