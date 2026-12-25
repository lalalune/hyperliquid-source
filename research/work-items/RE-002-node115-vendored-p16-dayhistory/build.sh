#!/usr/bin/env bash
# Build each harness of plan.json (or of $PLAN) "builds" into DIR/<crate> and print the DIRS argument census.py takes.
# A build with "patch" is made from a copy of its harness in DIR/<crate>-src: the one-line replacement is applied
# to that copy, and its relative Cargo paths are rewritten to the repository root. The source harness is not changed.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
plan=${PLAN:-$here/plan.json}
mkdir -p "$1"; out=$(cd "$1" && pwd)
dirs=""
while IFS=$'\t' read -r manifest features crate; do
    fa=""; [ "$features" != - ] && fa="--features $features"
    m=$(python3 "$here/patch.py" "$root" "$plan" "$crate" "$out/$crate-src")
    RUSTFLAGS="${EXTRA_RUSTFLAGS:-} -C save-temps" cargo +1.95.0 build --release --offline --locked $fa --manifest-path "$m" --target-dir "$out/$crate" >&2
    dirs="$dirs${dirs:+,}$out/$crate/release/deps@$crate"
done < <(python3 -c 'import json,sys; [print(b["manifest"], b["features"] or "-", b["crate"], sep="\t") for b in json.load(open(sys.argv[1]))["builds"]]' "$plan")
echo "$dirs"
