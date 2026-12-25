#!/usr/bin/env bash
# From the repository root. Refuse a previously used output directory.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
out=${1:?supply a fresh output directory below work}
mkdir "$out"
out=$(cd "$out" && pwd)
w=research/work-items
digest=a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
echo "$digest  artifacts/node/115/hl-node" | sha256sum -c -
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RUSTUP_TOOLCHAIN=1.95.0
rustc +1.95.0 -vV
cargo +1.95.0 --version
ar --version | head -1
cache=${CARGO_HOME:-$HOME/.cargo}/registry
index=index.crates.io-1949cf8c6b5b557f
(cd "$cache/cache/$index" && sha256sum -c - <<'SUMS'
4b0485bab839b018a8f1723fc5391819fea5f8f0f32288ef8a735fd096b6160c  const-hex-1.14.0.crate
228ed7c16fa39782c3b3468e974aec2795e9089153cd08ee2e9aefb3613334c4  rmp-0.8.14.crate
52e599a477cf9840e92f2cde9a7189e67b42c57532749bf90aea6ec10facd4db  rmp-serde-1.3.0.crate
SUMS
)
export CARGO_TARGET_DIR="$out/base"
RUSTFLAGS="-Cmetadata=writer_base -Cembed-bitcode=yes -Coverflow-checks=yes" \
    cargo +1.95.0 build --offline --locked --release -j1 --lib --manifest-path src/node115-base/Cargo.toml
export CARGO_TARGET_DIR="$out/target"
remap="--remap-path-prefix=$cache/src/$index=/source/vendor"
export RUSTFLAGS="-Cembed-bitcode=yes -Coverflow-checks=yes $remap"
mkdir "$out/probe"
cp -r "$w"/RE-009-node115-db-table-delete/{Cargo.toml,Cargo.lock,src} "$out/probe/"
manifest=$out/probe/Cargo.toml
sed -i '/^rocksdb =/d; /^librocksdb-sys =/d; /^tikv-jemallocator =/d; /^base64 =/d' "$manifest"
cargo +1.95.0 update --offline --manifest-path "$manifest" -p bytes --precise 1.11.1
cargo +1.95.0 update --offline --manifest-path "$manifest" -p const-hex --precise 1.14.0
(cd "$out/probe" && echo 'a8443678fe148d805f40411722612824937ecdcd44dcccb7fb2e519ba76fb25a  Cargo.lock' | sha256sum -c -)
cargo +1.95.0 build --offline --locked --release -j1 --manifest-path "$manifest" \
    -p alloy-primitives -p serde -p revm-bytecode -p rmp-serde
j=$CARGO_TARGET_DIR/release/deps
serde=$(echo "$j"/libserde-*.rlib)
test -f "$serde"
r=$w/RE-002-node115-reward-serialize-entry
mkdir "$out/json"
cp -r "$r/harness/src" "$r/controls/serde_json-1.0.154"/Cargo.* "$out/json/"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256 cargo +1.95.0 build --offline --locked --release -j1 \
    --manifest-path "$out/json/Cargo.toml" --features serde/rc
echo "$serde" > "$out/serde"

# Add two inlining hints only in scratch, preserving the published rmp code.
mkdir "$out/mp"
for package in rmp-0.8.14 rmp-serde-1.3.0; do
    tar xf "$cache/cache/$index/$package.crate" -C "$out/mp"
done
(
    cd "$out/mp"
    sed -i '/^pub fn write_bin\(_len\)\?</i #[inline]' rmp-0.8.14/src/encode/bin.rs
    echo '1d88f54c51c59616b553656dc03b037286f6ae3f4a525cd2529eeff6dfed7dbb  rmp-0.8.14/src/encode/bin.rs' | sha256sum -c -
)
flags=(+1.95.0 --edition=2021 --crate-type rlib -Ccodegen-units=256 -Copt-level=3 -Coverflow-checks=yes
       -Clinker-plugin-lto -L dependency="$j" -L dependency="$out/mp" --out-dir "$out/mp"
       --remap-path-prefix="$out/mp=/source/vendor" --extern byteorder="$(echo "$j"/libbyteorder-*.rlib)")
CARGO_PKG_VERSION=0.8.14 rustc "${flags[@]}" --crate-name rmp --cfg 'feature="default"' --cfg 'feature="std"' \
    --extern num_traits="$(echo "$j"/libnum_traits-*.rlib)" --extern paste="$(echo "$j"/libpaste-*.so)" \
    "$out/mp/rmp-0.8.14/src/lib.rs"
CARGO_PKG_VERSION=1.3.0 rustc "${flags[@]}" --crate-name rmp_serde --extern serde="$serde" \
    --extern rmp="$out/mp/librmp.rlib" "$out/mp/rmp-serde-1.3.0/src/lib.rs"
rustc +1.95.0 --edition=2024 --crate-type=rlib -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 \
    -Clinker-plugin-lto "$w/RE-009-i3910-journal-frames/lf.rs" --out-dir "$out"
bash "$p/compile.sh" "$out"
