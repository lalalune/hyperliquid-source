#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dir=${1:?compiled build directory}
out="$dir/fixture"
mkdir -p "$out"
d="$dir/deps/release/deps"
flags=(+1.95.0 --edition=2021 -Copt-level=1 -Coverflow-checks=yes -L "dependency=$d")
for pkg in chrono serde rmp_serde tikv_jemallocator; do
    lib=("$d"/lib$pkg-*.rlib)
    test "${#lib[@]}" = 1
    flags+=(--extern "$pkg=${lib[0]}")
done
rustc "${flags[@]}" --crate-name=rocksdb --crate-type=rlib "$here/recorder.rs" -o "$out/librocksdb.rlib"
flags+=(--extern "rocksdb=$out/librocksdb.rlib" -L "dependency=$out")
rustc "${flags[@]}" --crate-name=table --crate-type=rlib "$here/table.rs" -o "$out/libtable.rlib"
flags+=(--extern "table=$out/libtable.rlib" --cfg fixture --test)
rustc "${flags[@]}" "$here/archive.rs" -o "$out/tests"
"$out/tests" --test-threads=1
for cfg in ctl_equal ctl_height ctl_format; do
    rustc "${flags[@]}" --cfg "$cfg" "$here/archive.rs" -o "$out/$cfg"
    if "$out/$cfg" --test-threads=1 > "$out/$cfg.log" 2>&1; then
        echo "Control $cfg passed unexpectedly"
        exit 1
    fi
    case "$cfg" in
        ctl_equal) expected=stale_equal_advance_and_saturation ;;
        ctl_height|ctl_format) expected=height_big_endian_and_named ;;
    esac
    grep -Fqx "test fixture::$expected ... FAILED" "$out/$cfg.log"
    echo "$cfg"
    grep -E '^(test fixture::.*FAILED|test result: FAILED)' "$out/$cfg.log"
done
