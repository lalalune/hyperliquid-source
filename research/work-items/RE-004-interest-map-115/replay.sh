#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
base=src/node115-risk-spot-keyed-refresh
num=research/work-items/RE-004-i3908-qtys-finite-clamp-scale/harness/hl_num.rs
gate=research/work-items/RE-004-interest-limit-115/gate.rs
mkdir -p work
o=$(mktemp -d work/map115.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys,capstone,elftools; print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
sha256sum "$base/Cargo.lock" "$num" "$gate"
(cd "$p" && sha256sum sort.rs view.rs)
grep -Fxq '    v.sort_by_key(|r| r.0);' "$gate"
sed 's/^    v.sort_by_key(|r| r\.0);$/    sort::order(\&mut v);/' "$gate" > "$o/gate.rs"
cat "$p/view.rs" >> "$o/gate.rs"
(cd "$o" && sha256sum gate.rs)
cargo +1.95.0 build --offline --locked --release -j4 --manifest-path "$base/Cargo.toml" --target-dir work/rayon28t
d=work/rayon28t/release/deps
libs=("$d"/libtikv_jemallocator-*.rlib)
test "${#libs[@]}" = 1
flags=(--edition 2024 -Copt-level=3 -Coverflow-checks=yes)
for b in first second; do
    mkdir "$o/$b"
    for lib in "$num" "$p/sort.rs"; do
        rustc +1.95.0 "${flags[@]}" -Ccodegen-units=1 -Cembed-bitcode=yes --crate-type rlib "$lib" --out-dir "$o/$b"
    done
    args=(-Clto=thin -Ccodegen-units=16 --crate-name gate -L "dependency=$d" --extern "tikv_jemallocator=${libs[0]}" --extern "hl_num=$o/$b/libhl_num.rlib" --extern "sort=$o/$b/libsort.rlib")
    if [ "$b" = first ]; then
        rustc +1.95.0 "${flags[@]}" "${args[@]}" --test "$o/gate.rs" -o "$o/tests"
        "$o/tests" --test-threads=1
    fi
    rustc +1.95.0 "${flags[@]}" "${args[@]}" --crate-type cdylib -Csave-temps "$o/gate.rs" --out-dir "$o/$b"
    python3 -B "$p/check_map.py" "$o/$b" "$@"
    set --
done
