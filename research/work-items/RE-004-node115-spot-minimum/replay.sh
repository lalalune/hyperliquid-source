#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
model=research/work-items/RE-004-node115-pair-indices/harness
mkdir -p work
out=$(mktemp -d work/minimum.XXXXXXXX)
unset RUSTFLAGS
rustc +1.95.0 -Vv
python3 -c 'import platform,capstone,elftools; print(platform.python_version(),capstone.__version__,elftools.__version__)'
sha256sum artifacts/node/115/hl-node "$model"/{Cargo.toml,Cargo.lock,bin/Cargo.toml} "$p/probe.rs" \
    research/work-items/RE-004-node115-perp-twap-trigger/census.py
rustfmt +1.95.0 --edition 2021 --check "$p/probe.rs"
cargo +1.95.0 build --offline --locked -j4 --release --target x86_64-unknown-linux-gnu \
    --manifest-path "$model/Cargo.toml" --target-dir "$out/target"
d="$out/target/x86_64-unknown-linux-gnu/release/deps"
jem=("$d"/libtikv_jemallocator-*.rlib)
test "${#jem[@]}" = 1
sysroot=$(rustc +1.95.0 --print sysroot)
commit=$(rustc +1.95.0 -Vv | sed -n "s/^commit-hash: //p")
flags=(--remap-path-prefix "$p/=" --remap-path-prefix "$sysroot/lib/rustlib/src/rust=/rustc/$commit" --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=4
       -Ldependency="$d" --extern tikv_jemallocator="${jem[0]}")
rustc +1.95.0 "${flags[@]}" --test "$p/probe.rs" -o "$out/tests"
"$out/tests" --test-threads=1
for pass in a b changed; do
    mkdir "$out/$pass"
    src="$p/probe.rs"
    if [[ $pass == changed ]]; then
        sed 's/user == \[238; 20\]/user == [237; 20]/' "$src" >"$out/probe.rs"
        src="$out/probe.rs"
        cp -r "$p/l1" "$out/l1"
    fi
    rustc +1.95.0 "${flags[@]}" --crate-type cdylib -Clto=thin -Csave-temps -Cllvm-args=-threads=2 \
        --out-dir "$out/$pass" "$src"
done
python3 -B "$p/census.py" "$out" "$@"
