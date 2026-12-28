#!/usr/bin/env bash
# RE-001 #3914. Use the existing vote model with vendored rmp 0.8.14.
set -euo pipefail
d=$(realpath "$1")
p="$d/probe"
mkdir "$p"
cp -r research/work-items/RE-008-node115-consensus-identity-batch-31/harness/{Cargo.toml,Cargo.lock,src,base_l1map} "$p/"
sed -i "s|../../../../src/|$PWD/src/|g;s|node-runtime/vendor/rmp-0.8.15|node115-db/vendor/rmp-0.8.14|;s/=0.8.15/=0.8.14/" "$p/Cargo.toml"
echo "paste = { path = \"$PWD/src/node115-l1-block-number-precompile/vendor/paste-1.0.15\" }" >>"$p/Cargo.toml"
CARGO_HOME="$d/home" cargo +1.95.0 update --offline --manifest-path "$p/Cargo.toml" -p rmp
mkdir "$d/b31.objects"
export KEEP="$d/b31.objects" CARGO_TARGET_DIR="$d/target" CARGO_INCREMENTAL=0 CARGO_HOME="$d/home"
export RUSTFLAGS="-Clinker=$PWD/research/work-items/RE-001-node115-five-record-names/keep.sh --cap-lints allow --remap-path-prefix=$HOME=~"
for lib in serde_core-1.0.229 rmp-serde-1.3.0;do
 RUSTFLAGS+=" --remap-path-prefix=$PWD/src/node-runtime/vendor/$lib=/home/ubuntu/hl/code_Mainnet/z_vendor/${lib%-*}"
done
cargo +1.95.0 --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' build -j3 --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path "$p/Cargo.toml"
lib="$d"/target/x86_64-unknown-linux-gnu/release/deps
args=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Cembed-bitcode=yes -L dependency="$lib" -L dependency="$d/target/release/deps" --remap-path-prefix="$HOME=~")
for dep in consensus_rmp_batch31 serde rmp_serde tikv_jemallocator;do
 r=("$lib"/lib"$dep"-*.rlib)
 test "${#r[@]}" = 1
 args+=(--extern "$dep=${r[0]}")
done
sed -e 's/UniqueKeyState<(), B32, B20, ()>/UniqueKeyState<(), B20, B20, ()>>();\n    pin::<UniqueKeyState<(), B104, B72, ()>>();\n    pin::<UniqueKeyState<(), B32, NoVoter, ()>/' research/work-items/RE-008-node115-consensus-identity-batch-31/harness/src/main.rs >"$d/families.rs"
for n in 12;do
 export KEEP="$d/units$n.objects"
 mkdir "$KEEP"
 rustc +1.95.0 --crate-name consensus_rmp_batch31 "${args[@]}" -Ccodegen-units="$n" -Clto=thin -Clinker="$PWD/research/work-items/RE-001-node115-five-record-names/keep.sh" "$d/families.rs" -o "$d/f$n"
done
