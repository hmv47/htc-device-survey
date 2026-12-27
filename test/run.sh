#!/usr/bin/env bash
# Tests that need no phone: the reader classes on this machine, then whole
# reports from a made-up phone tree. Needs a JDK and python3.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT

mkdir -p "$W/classes" "$W/host"
javac -nowarn -d "$W/classes" "$HERE"/src/org/htcsurvey/{Source,Formats,Redactor,Props,Survey,Cli}.java "$HERE/test/HostTest.java"
java -cp "$W/classes" org.htcsurvey.HostTest "$W/host"

run() {
    mode=$1; shift
    python3 "$HERE/test/mkroot.py" "$W/$mode" $([ "$mode" = stale ] && echo stale)
    java -cp "$W/classes" org.htcsurvey.Cli --root "$W/$mode" --out "$W/$mode.txt" "$@" 2>/dev/null
    python3 "$HERE/test/check.py" "$W/$mode.txt" "$W/$mode.expect.json" "$mode"
}
run plain
run stale
run raw --raw
run open --no-redact
python3 "$HERE/tools/report2json.py" "$W/plain.txt" | python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["summary"]["security"]=="S-ON, LOCKED"; print("json: ok")'
[ -n "${KEEP:-}" ] && cp "$W/plain.txt" "$KEEP"
echo "all tests passed"
