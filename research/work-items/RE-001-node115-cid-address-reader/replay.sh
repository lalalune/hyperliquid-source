#!/usr/bin/env bash
# Run from the project root with the rustc-hex 2.1.0 source archive available locally.
set -eu
packet=research/work-items/RE-001-node115-cid-address-reader
archive=${1:?supply the local rustc-hex-2.1.0.crate path}
printf '%s  %s\n' 3e75f6a532d0fd9f7f13144f392b6ad56a32696bfcd9c78f797f16bbb6f072d6 "$archive" | sha256sum --check --status
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
tar -xOf "$archive" rustc-hex-2.1.0/src/lib.rs >"$build/iterator.rs"
rustc +1.95.0 --edition 2018 --crate-type rlib --crate-name rustc_hex --cfg 'feature="std"' "$build/iterator.rs" -o "$build/librustc_hex.rlib"
compare() {
    rustc +1.95.0 --edition 2024 --crate-type rlib --crate-name address_text "$1" -o "$build/libaddress_text.rlib"
    rustc +1.95.0 --edition 2024 "$packet/compare.rs" --extern rustc_hex="$build/librustc_hex.rlib" --extern address_text="$build/libaddress_text.rlib" -o "$build/compare"
}
source_file=src/node115-base/src/address_text.rs
compare "$source_file"
"$build/compare"
# Every mutant is compiled before the differential runs; a build failure fails the replay.
for change in padding prefix order; do
    case $change in
        padding) sed "s/b != b'0'/b != b'1'/" "$source_file" >"$build/changed.rs";;
        prefix)  sed 's/strip_prefix("0x")/strip_prefix("0X")/' "$source_file" >"$build/changed.rs";;
        order)   sed 's/nibble(pair\[0\])? << 4/nibble(pair[0])? << 3/' "$source_file" >"$build/changed.rs";;
    esac
    compare "$build/changed.rs"
    if "$build/compare" >"$build/negative.log" 2>&1; then
        echo "undetected $change mutation" >&2
        exit 1
    fi
    grep -Fq 'assertion `left == right` failed' "$build/negative.log"
    echo "corruption control caught: $change"
done
