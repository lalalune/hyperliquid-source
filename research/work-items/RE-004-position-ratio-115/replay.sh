#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
base=src/node115-risk-spot-keyed-refresh
num=research/work-items/RE-004-i3908-qtys-finite-clamp-scale/harness/hl_num.rs
mkdir -p work
o=$(mktemp -d work/ratio.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys,capstone,elftools; print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
(cd "$p" && sha256sum ratio.rs output.rs)
sha256sum "$base/Cargo.lock" "$num"
cargo +1.95.0 build --offline --locked --release -j4 --manifest-path "$base/Cargo.toml" --target-dir work/rayon28t
d=work/rayon28t/release/deps
libs=("$d"/libtikv_jemallocator-*.rlib)
test "${#libs[@]}" = 1
idx=("$d"/libindexmap-*.rlib)
test "${#idx[@]}" = 1
flags=(--edition 2021 -Copt-level=3 -Coverflow-checks=yes)
for b in first second; do
    mkdir "$o/$b"
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=1 -Cembed-bitcode=yes --crate-type rlib "$num" --out-dir "$o/$b"
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=1 -Cembed-bitcode=yes --crate-type rlib "$p/output.rs" --out-dir "$o/$b"
    args=(--extern "indexmap=${idx[0]}" --extern "output=$o/$b/liboutput.rlib" -Clto=thin -Ccodegen-units=16 --crate-name ratio -L "dependency=$d" --extern "tikv_jemallocator=${libs[0]}" --extern "hl_num=$o/$b/libhl_num.rlib")
    if [ "$b" = first ]; then
        rustc +1.95.0 "${flags[@]}" "${args[@]}" --test "$p/ratio.rs" -o "$o/tests"
        "$o/tests" --test-threads=1
    fi
    rustc +1.95.0 "${flags[@]}" "${args[@]}" --crate-type cdylib -Csave-temps "$p/ratio.rs" --out-dir "$o/$b"
    python3 -B "$p/compare.py" "$o/$b" "$@"
    set --
done
