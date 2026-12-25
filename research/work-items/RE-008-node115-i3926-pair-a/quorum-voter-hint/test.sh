# SPDX-License-Identifier: MIT
set -eu
q=$(dirname "$0")
w=$1
rc=$(rustup which rustc --toolchain 1.95.0)
for dir in "$w/a" "$w/a/hint"; do
    "$rc" --edition=2021 -O -Coverflow-checks=yes --crate-type=rlib --crate-name=vote_quorum_probe \
        "$w/joined.rs" --extern base="$dir/libbase.rlib" -o "$dir/libprobe.rlib"
    "$rc" --edition=2021 -O --test "$q/tests.rs" --extern base="$dir/libbase.rlib" \
        --extern vote_quorum_probe="$dir/libprobe.rlib" -L dependency="$dir" -o "$dir/hints"
done
if "$w/a/hints" > "$w/negative" 2>&1; then exit 1; fi
grep -F 'left: (0, None)' "$w/negative"
grep -F 'right: (5, Some(5))' "$w/negative"
"$w/a/hint/hints"
