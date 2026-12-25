#!/usr/bin/env bash
# Run from the repository root. Cargo builds the probe. The ELF files are only read.
set -euo pipefail
evidence=$(dirname "$0")
sha256sum --quiet --check "$evidence/PINNED.sha256"
mkdir -p work
stage=$(mktemp -d work/decode-full.XXXXXXXX)
echo "Probe source and target directory in $stage"
python3 -B "$evidence/stage.py" "$stage/probe"
export CARGO_TARGET_DIR="$PWD/$stage/target" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
export RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0 -Cllvm-args=-threads=1 -Clink-arg=-Wl,--emit-relocs"
for dir in src/node115-db/vendor/serde{,_core}-1.0.228 src/node-runtime/vendor/rmp-serde-1.3.0; do
    v=${dir##*/}
    RUSTFLAGS+=" --remap-path-prefix=$PWD/$dir=/home/ubuntu/hl/code_Mainnet/z_vendor/${v%-*}"
done
cargo +1.95.0 build --manifest-path "$stage/probe/Cargo.toml" --release --locked --offline -j1 --target x86_64-unknown-linux-gnu
release="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release"
python3 -B "$evidence/replay.py" --built "$release"
python3 -B "$evidence/children.py" --built "$release"
