#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
out=$(mktemp -d work/reader.XXXXXXXX)
rustc +1.95.0 -Vv
cargo +1.95.0 -V
export RUSTFLAGS="--remap-path-prefix=$PWD=."
cargo +1.95.0 build --manifest-path src/node115-risk-question-rmp/Cargo.toml --release --locked --offline -j4 --target-dir work/risk-reader-deps >"$out/cargo.log" 2>&1
d=work/risk-reader-deps/release/deps
args=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ldependency="$d")
for dep in serde rmp_serde tikv_jemallocator; do
    files=("$d"/lib"$dep"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$dep=${files[0]}")
done
for build in a b c d short tree slice; do
    case "$build" in
        a|b) flags=(-Ccodegen-units=16) ;;
        c|d) flags=(--cfg nested_iter -Ccodegen-units=4 -Cllvm-args=-import-instr-limit=300) ;;
        short) flags=(--cfg nested_iter -Ccodegen-units=4) ;;
        tree) flags=(--cfg nested_iter --cfg outer_iter -Ccodegen-units=4) ;;
        slice) flags=(--cfg nested_iter -Ccodegen-units=16 -Cllvm-args=-import-instr-limit=50) ;;
    esac
    mkdir "$out/$build"
    rustc +1.95.0 "${args[@]}" "${flags[@]}" -Csave-temps --out-dir "$out/$build" "$p/probe.rs"
done
rustc +1.95.0 "${args[@]}" -Ccodegen-units=16 --test "$p/probe.rs" -o "$out/tests"
"$out/tests" --test-threads=1 | sed 's/; finished in .*//'
python3 -B "$p/compare.py" "$out" "$@"
