#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
h=research/work-items/RE-004-i3908-b19-wire-asset-and-scaled-product/harness
mkdir -p work
out=$(mktemp -d work/capped-order.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys,capstone,elftools; print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
sha256sum "$p/cap.rs" "$p/controls.rs" "$h/Cargo.lock"
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked --offline -j4 --target x86_64-unknown-linux-gnu --manifest-path "$h/Cargo.toml" --target-dir work/address8 >"$out/deps.log" 2>&1 || { tail -40 "$out/deps.log"; exit 1; }
d=work/address8/x86_64-unknown-linux-gnu/release/deps
libs=("$d"/libtikv_jemallocator-*.rlib)
test "${#libs[@]}" = 1
flags=(--remap-path-prefix "$p/=" --edition 2021 --crate-name probe -Copt-level=3 -Ccodegen-units=4 -Coverflow-checks=yes
       -L "dependency=$d" --extern "tikv_jemallocator=${libs[0]}" -Cllvm-args=-threads=1)
for build in first second; do
    dir="$out/$build"
    mkdir "$dir"
    rustc +1.95.0 "${flags[@]}" -Clto=thin -Cllvm-args=-inline-threshold=325 --crate-type=staticlib -o "$dir/libcap.a" "$p/cap.rs"
    ar t "$dir/libcap.a" | grep '^libcap\.probe\..*\.o$' > "$dir/members"
    while read -r member; do
        ar p "$dir/libcap.a" "$member" > "$dir/$member"
    done < "$dir/members"
    unlink "$dir/libcap.a"
done
rustc +1.95.0 "${flags[@]}" --test "$p/cap.rs" -o "$out/test"
"$out/test" --test-threads=1
python3 -B "$p/check_cap.py" "$out" "$@"
