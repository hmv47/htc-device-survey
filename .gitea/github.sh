#!/usr/bin/env bash
# Copies a release from the Gitea to GitHub: .gitea/github.sh TAG
# The push mirror brings the commits and the tag there, this brings the files.
# The workflows set TOKEN (the token of the job), GH_TOKEN (the secret
# GH_RELEASE_TOKEN) and GH_REPO. A release that is there is only compared.
# TEST=true tries it all out on a draft that nobody sees, and deletes it.
set -euo pipefail
tag=$1
[[ $tag =~ ^v[0-9][0-9.]*$ ]] || { echo "not a version tag: $tag"; exit 1; }
[ -n "${GH_TOKEN:-}" ] || { echo "there is no secret GH_RELEASE_TOKEN: nothing is copied to GitHub"; exit 0; }
here=$GITHUB_SERVER_URL/api/v1/repos/$GITHUB_REPOSITORY
there=${GH_API:-https://api.github.com}/repos/$GH_REPO

w=$(mktemp -d)
draft=
finish() {
    # a release that did not get finished must not stay behind
    if [ -n "$draft" ]; then hub -X DELETE "$there/releases/$draft" || true; fi
    rm -rf "$w"
}
trap finish EXIT

tea() { curl -fsS -K <(printf 'header = "Authorization: token %s"\n' "$TOKEN") "$@"; }
hub() { curl -fsS -K <(printf 'header = "Authorization: Bearer %s"\n' "$GH_TOKEN") "$@"; }

# every file of the release here must be the same there; $1 is the release there
compare() {
    for f in "$w"/files/*; do
        url=$(jq -r --arg n "${f##*/}" '.assets[] | select(.name == $n) | .url' "$1")
        [ -n "$url" ] || { echo "${f##*/} is missing on GitHub"; return 1; }
        hub -L -H 'Accept: application/octet-stream' -o "$w/back" "$url"
        cmp "$f" "$w/back" || { echo "${f##*/} is different on GitHub"; return 1; }
        echo "same on GitHub: ${f##*/}"
    done
}

hub -D "$w/head" -o /dev/null "$there" || {
    echo "GitHub refuses the token. Is it expired? Make a new one, see Releases in README.md."
    exit 1
}
# what kind of token it is, without showing it
until=$(sed -n 's/^github-authentication-token-expiration: *//Ip' "$w/head" | tr -d '\r')
echo "the GitHub token is valid until: ${until:-GitHub names no end}"
case $GH_TOKEN in
github_pat_*) echo "it is a fine-grained token" ;;
*) echo "it is not a fine-grained token and may be able to do more than this needs" ;;
esac

tea "$here/releases/tags/$tag" > "$w/release"
jq -r '.assets[] | .name + " " + .browser_download_url' "$w/release" > "$w/list"
mkdir "$w/files"
while read -r name url; do tea -L -o "$w/files/${name##*/}" "$url"; done < "$w/list"
[ -e "$w/files/device-survey.apk" ] || { echo "the release $tag here has no device-survey.apk"; exit 1; }
if [ -e "$w/files/SHA256SUMS" ]; then (cd "$w/files" && sha256sum -c SHA256SUMS); fi

# without the right tag GitHub would make one of its own, on the newest commit
want=$(tea "$here/git/refs/tags/$tag" | jq -er --arg r "refs/tags/$tag" 'if type == "array" then .[] else . end | select(.ref == $r) | .object.sha')
have=
for _ in $(seq "${GH_TRIES:-30}"); do
    have=$(hub "$there/git/ref/tags/$tag" 2>/dev/null | jq -r .object.sha) || have=
    if [ "$have" = "$want" ]; then break; fi
    sleep 10
done
[ "$have" = "$want" ] || { echo "the tag $tag is ${have:-missing} on GitHub and $want here: look at the push mirror"; exit 1; }

code=$(hub -o "$w/there" -w '%{http_code}' "$there/releases/tags/$tag" 2>/dev/null) || true
if [ "${TEST:-}" = true ] && [ "$code" = 200 ]; then code=404; fi
case $code in
200)
    compare "$w/there"
    echo "$tag is already on GitHub, nothing to do"
    ;;
404)
    # as a draft first, so that nobody sees a release without its files
    jq '{tag_name, name, body, prerelease, draft: true}' "$w/release" > "$w/new"
    hub -H 'Content-Type: application/json' --data-binary "@$w/new" "$there/releases" > "$w/made"
    draft=$(jq -er .id "$w/made")
    upload=$(jq -er '.upload_url | sub("\\{.*"; "")' "$w/made")
    for f in "$w"/files/*; do
        case $f in *.apk) type=application/vnd.android.package-archive ;; *) type=text/plain ;; esac
        hub -o /dev/null -H "Content-Type: $type" --data-binary "@$f" "$upload?name=${f##*/}"
    done
    hub "$there/releases/$draft" > "$w/there"
    compare "$w/there"
    if [ "${TEST:-}" = true ]; then
        hub -X DELETE "$there/releases/$draft"
        draft=
        echo "test passed, the draft is deleted"
        exit 0
    fi
    hub -o /dev/null -X PATCH -H 'Content-Type: application/json' --data '{"draft": false, "make_latest": "legacy"}' "$there/releases/$draft"
    draft=
    echo "copied to GitHub: https://github.com/$GH_REPO/releases/tag/$tag"
    ;;
*)
    echo "GitHub answered $code"
    exit 1
    ;;
esac
