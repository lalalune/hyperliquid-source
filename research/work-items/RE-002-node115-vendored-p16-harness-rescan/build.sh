#!/usr/bin/env bash
# Build every harness listed in plan.json "builds" into DIR/<crate>; prints the DIRS argument census.py takes (features "" is written as -).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
mkdir -p "$1"; out=$(cd "$1" && pwd)
dirs=""
while IFS=$'\t' read -r manifest features crate; do
    fa=""; [ "$features" != - ] && fa="--features $features"
    RUSTFLAGS="${EXTRA_RUSTFLAGS:-} -C save-temps" cargo +1.95.0 build --release --offline --locked $fa --manifest-path "$root/$manifest" --target-dir "$out/$crate" >&2
    dirs="$dirs${dirs:+,}$out/$crate/release/deps@$crate"
done < <(python3 -c 'import json,sys; [print(b["manifest"], b["features"] or "-", b["crate"], sep="\t") for b in json.load(open(sys.argv[1]))["builds"]]' "$here/plan.json")
echo "$dirs"
