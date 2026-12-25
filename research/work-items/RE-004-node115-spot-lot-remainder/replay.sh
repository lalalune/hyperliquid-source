#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
base=research/work-items/RE-010-node115-system-full-balance-identity/harness
index=src/node115-risk-spot-hold-reserve
mkdir -p work
out=$(mktemp -d work/lot-remainder.XXXXXXXX)
unset RUSTFLAGS
rustc +1.95.0 -Vv
python3 -c 'import platform,capstone,elftools; print(platform.python_version(),capstone.__version__,elftools.__version__)'
sha256sum "$index"/{Cargo.toml,Cargo.lock} artifacts/node/115/hl-node "$base"/{Cargo.toml,Cargo.lock,bin/Cargo.toml,l1/Cargo.toml,l1/src/lib.rs} \
   research/work-items/RE-004-node115-perp-twap-trigger/census.py
rustfmt +1.95.0 --edition 2021 --check "$p/lots.rs" "$p/address.rs"
cargo +1.95.0 build --offline --locked -j4 --release --manifest-path "$base/Cargo.toml" --target-dir "$out/target"
CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256 cargo +1.95.0 build \
    --offline --locked -j4 --release --manifest-path "$index/Cargo.toml" --target-dir "$out/index"
d="$out/target/release/deps"
j="$out/index/release/deps"
ix=("$j"/libindexmap-*.rlib)
jem=("$d"/libtikv_jemallocator-*.rlib)
test "${#ix[@]}" = 1
test "${#jem[@]}" = 1
sed -f "$p/model.sed" "$base/l1/src/lib.rs" >"$out/probe.rs"
cat "$p/address.rs" "$p/lots.rs" >>"$out/probe.rs"
cp -r "$p/l1" "$out/l1"
(cd "$out" && sha256sum probe.rs)
sysroot=$(rustc +1.95.0 --print sysroot)
commit=$(rustc +1.95.0 -Vv | sed -n "s/^commit-hash: //p")
flags=(--remap-path-prefix="$sysroot/lib/rustlib/src/rust=/rustc/$commit" --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=256
       --remap-path-prefix="$out"=lot --remap-path-prefix="$out/l1"=l1 -Ldependency="$j" -Ldependency="$d"
       --extern tikv_jemallocator="${jem[0]}" --extern indexmap="${ix[0]}")
rustc +1.95.0 "${flags[@]}" --test "$out/probe.rs" -o "$out/tests"
"$out/tests" --test-threads=1
for pass in a b changed; do
    mkdir "$out/$pass"
    if [[ $pass == changed ]]; then
        sed -i 's/let user = \[255; 20\]/let user = [254; 20]/' "$out/probe.rs"
    fi
    rustc +1.95.0 "${flags[@]}" --crate-type cdylib -Cllvm-args=-inlinehint-threshold=325 -Clto=thin -Csave-temps -Cllvm-args=-threads=2 \
        --out-dir "$out/$pass" "$out/probe.rs"
done
python3 -B "$p/census.py" "$out" "$@"
