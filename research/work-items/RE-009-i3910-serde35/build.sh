#!/usr/bin/env bash
# Historical MIT-licensed Cargo probe. Build offline in a private target directory.
set -euo pipefail
root=$(pwd)
work=$(realpath -m "$1")
src=research/work-items/RE-002-node115-deps-wave-newtypes
mkdir -p "$work"/{cargo,target}
export CARGO_HOME="$work/cargo" CARGO_TARGET_DIR="$work/target" CARGO_NET_OFFLINE=true
export CARGO_BUILD_JOBS=1 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
unset CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER
export RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src --remap-path-prefix=$work/tree=/src/newtype/tree"
rustc +1.95.0 -vV
sha256sum "$src"/{Cargo.toml,Cargo.lock,jem/Cargo.toml,src/main.rs} research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs
mkdir -p "$work/tree/$src/src" "$work/tree/$src/jem"
cp "$src"/{Cargo.toml,Cargo.lock} "$work/tree/$src/"
cp "$src/jem/Cargo.toml" "$work/tree/$src/jem/"
jem=research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness
mkdir -p "$work/tree/$jem"
cp "$jem/jem_abi.rs" "$work/tree/$jem/"
# Restrict generics to live diagnostic and Content users in this experiment.
sed '/^    cases!(/,$d' "$src/src/main.rs" > "$work/tree/$src/src/main.rs"
cat >> "$work/tree/$src/src/main.rs" <<'RS'
    cases!(bool, u64, String, Vec<u64>, Vec<String>, BTreeMap<String, u64>,
           Choice<String, u64>, Record2<String, u64>, Record2<u64, u64>, [u64; 3]);
}
RS
sha256sum "$work/tree/$src/src/main.rs"
echo 'Offline release, ThinLTO, 16 CGUs, one build job, save-temps'
cargo +1.95.0 --config 'source.crates-io.replace-with="vendored"' \
 --config "source.vendored.directory=\"$root/src/node-runtime/vendor\"" \
 build --release --offline --locked --jobs=1 --manifest-path "$work/tree/$src/Cargo.toml"
mkdir -p "$work/objects"
cd "$work/target/release/deps"
for p in deps_newtype-*.deps_newtype.*-cgu.{00,02,09,13,14}.rcgu.o \
         deps_newtype-*.core-*.core.*-cgu.0.rcgu.o.rcgu.o \
         deps_newtype-*.serde_json-*.serde_json.*-cgu.02.rcgu.o.rcgu.o \
         deps_newtype-*.jem_abi-*.jem_abi.*-cgu.0.rcgu.o.rcgu.o; do
    sha256sum "$p"
    cp "$p" "$work/objects/"
done
