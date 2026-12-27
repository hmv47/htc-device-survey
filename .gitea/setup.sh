#!/usr/bin/env bash
# For the workflows, not for a normal computer: installs a JDK and the parts of
# the Android SDK that build.sh needs. JDK 17, because d8 34.0.0 fails on classes
# made by javac 21. Usage: .gitea/setup.sh SDK_FOLDER
set -euo pipefail
sdk=$1

apt-get update -q
apt-get install -y -q --no-install-recommends openjdk-17-jdk-headless python3 jq unzip

# name, SHA-256 (Google publishes the SHA-1 in repository2-3.xml, compared on
# 2026-12-28), folder in the archive, folder in the SDK
get() {
    curl -fsS --retry 3 -o "/tmp/$1" "https://dl.google.com/android/repository/$1"
    echo "$2  /tmp/$1" | sha256sum -c
    unzip -q "/tmp/$1" -d /tmp/sdk-part
    mkdir -p "$(dirname "$sdk/$4")"
    mv "/tmp/sdk-part/$3" "$sdk/$4"
    rm -r "/tmp/$1" /tmp/sdk-part
}
get build-tools_r34-linux.zip e858c4b60069d0431051b225d384413b1643e1289b00a4825aed347f25bd510f android-14 build-tools/34.0.0
get platform-23_r03.zip 4b4bcddead3319708275c54c76294707bfaa953d767e34f1a5b599f3edd0076c android-6.0 platforms/android-23
