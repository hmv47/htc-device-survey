#!/usr/bin/env python3
# report2json.py REPORT.txt [...]: a format 2 survey report as JSON on standard output.
# Each section becomes an object; a key that repeats becomes a list.
import json
import sys


def parse(text):
    out, cur = {}, None
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            cur = out.setdefault(line[1:-1], {})
            continue
        key, sep, value = line.partition(" = ")
        if cur is None or not sep:
            if line.endswith(" ="):
                key, value = line[:-2], ""
            else:
                raise SystemExit("not a report line: %r" % line[:80])
        if key in cur:
            if not isinstance(cur[key], list):
                cur[key] = [cur[key]]
            cur[key].append(value)
        else:
            cur[key] = value
    if out.get("survey", {}).get("format") != "2":
        raise SystemExit("not a format 2 report")
    return out


if __name__ == "__main__":
    reports = [parse(open(f, encoding="utf-8", errors="replace").read()) for f in sys.argv[1:]]
    json.dump(reports[0] if len(reports) == 1 else reports, sys.stdout, indent=1)
    print()
