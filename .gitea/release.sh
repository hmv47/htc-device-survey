#!/usr/bin/env bash
# For release.yml, which sets SDK, TOKEN and CERT_SHA256.
#   .gitea/release.sh check APK      the version fits the tag and is newer than every release
#   .gitea/release.sh publish APK    makes the release from the signed APK
set -euo pipefail
apk=$2
tag=$GITHUB_REF_NAME
api=$GITHUB_SERVER_URL/api/v1/repos/$GITHUB_REPOSITORY

w=$(mktemp -d)
draft=
finish() {
    rm -rf "$w"
    # a release that did not get finished must not stay behind
    if [ -n "$draft" ]; then call -X DELETE "$api/releases/$draft"; fi
}
trap finish EXIT

call() { curl -fsS -K <(printf 'header = "Authorization: token %s"\n' "$TOKEN") "$@"; }
badge() { "$SDK/build-tools/34.0.0/aapt2" dump badging "$1" | sed -n "s/^package:.* $2='\([^']*\)'.*/\1/p"; }

name=$(badge "$apk" versionName)
code=$(badge "$apk" versionCode)

case $1 in
check)
    [ "$tag" = "v$name" ] || { echo "the tag is $tag, but versionName in AndroidManifest.xml is $name"; exit 1; }
    call "$api/releases?limit=50" > "$w/list"
    jq -r '.[] | select(.draft | not) | .tag_name as $t | .assets[] | select(.name == "device-survey.apk") | $t + " " + .browser_download_url' "$w/list" > "$w/old"
    while read -r t url; do
        call -L -o "$w/old.apk" "$url"
        c=$(badge "$w/old.apk" versionCode)
        echo "$t has versionCode $c"
        [ "$code" -gt "$c" ] || { echo "versionCode $code is not higher than that of $t: raise it in AndroidManifest.xml"; exit 1; }
    done < "$w/old"
    echo "ok: $tag, versionCode $code"
    ;;
publish)
    [ "$(git cat-file -t "$tag")" = tag ] || { echo "$tag has no message: make it with git tag -a"; exit 1; }
    mkdir "$w/files" "$w/back"
    cp "$apk" "$w/files/device-survey.apk"
    (cd "$w/files" && sha256sum device-survey.apk > ../SHA256SUMS && mv ../SHA256SUMS .)
    sum=$(cut -d' ' -f1 "$w/files/SHA256SUMS")
    {
        git tag -l --format='%(contents)' "$tag"
        echo
        echo "- Package org.htcsurvey, version $name, versionCode $code"
        echo "- SHA-256 of device-survey.apk: \`$sum\`"
        echo "- SHA-256 of the signing certificate: \`$CERT_SHA256\`"
        echo "- Built from commit $(git rev-parse HEAD) by the build runner"
    } > "$w/notes"

    # as a draft first, so that nobody sees a release without its files
    jq -n --arg tag "$tag" --rawfile body "$w/notes" '{tag_name: $tag, name: $tag, body: $body, draft: true}' > "$w/new"
    draft=$(call -H 'Content-Type: application/json' --data-binary "@$w/new" "$api/releases" | jq -e .id)
    for f in device-survey.apk SHA256SUMS; do
        call -o "$w/answer" -F "attachment=@$w/files/$f" "$api/releases/$draft/assets?name=$f"
        call -L -o "$w/back/$f" "$(jq -er .browser_download_url "$w/answer")"
        cmp "$w/files/$f" "$w/back/$f"
    done
    call -o /dev/null -X PATCH -H 'Content-Type: application/json' --data '{"draft": false}' "$api/releases/$draft"
    draft=
    echo "released $tag: device-survey.apk $sum"
    ;;
esac
