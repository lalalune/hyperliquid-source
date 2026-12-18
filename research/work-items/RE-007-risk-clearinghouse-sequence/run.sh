#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
out=$(mktemp -d work/clearing-seq.XXXXXXXX)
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
# Share the exact type declarations through Oracle.
oracle=$p/../RE-007-risk-oracle-sequence/probe.rs
sed '/^pub type Bytes/,$d' "$oracle" >"$out/probe.rs"
cat "$p/fields.rs" >>"$out/probe.rs"
for build in a b c d; do
    flags=()
    case "$build" in
        c|d) flags=(--cfg more_iters) ;;
    esac
    mkdir "$out/$build"
    rustc +1.95.0 "${args[@]}" "${flags[@]}" -Ccodegen-units=16 -Csave-temps --out-dir "$out/$build" "$out/probe.rs"
done
rustc +1.95.0 "${args[@]}" -Ccodegen-units=16 --test "$out/probe.rs" -o "$out/tests"
"$out/tests" --test-threads=1 | sed 's/; finished in .*//'
python3 -B "$p/compare.py" "$out" "$@"
