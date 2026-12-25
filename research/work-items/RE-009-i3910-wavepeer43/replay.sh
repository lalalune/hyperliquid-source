#!/usr/bin/env bash
# Repository root. All transient outputs go into one private scratch directory.
set -eu
p=$(cd "$(dirname "$0")" && pwd)
d=$(mktemp -d)
trap 'rm -f "$d/replacements.json" "$d/reserve-replacements.json" "$d/stream-replacements.json" "$d/offline.log"; rmdir "$d"' EXIT
validate() {
    if command -v sha256sum >/dev/null; then
        sha256sum -c "$1"
    else
        shasum -a 256 -c "$1"
    fi
}
(cd "$p" && validate MANIFEST.sha256)
python3 -B "$p/historical.py" --proposals "$d" >"$d/offline.log"
cmp "$p/offline.log" "$d/offline.log"
cat "$d/offline.log"
if [ "$#" -eq 1 ]; then
    for n in replacements.json reserve-replacements.json stream-replacements.json; do
        cmp "$d/$n" "$1/$n"
    done
fi
