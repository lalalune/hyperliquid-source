#!/usr/bin/env bash
# Re-use the existing repository-only alternate harness. Its stand-in
# linker saves the post-LTO object files. No target binary is run.
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
repo=$PWD
mkdir -p "${1:?provide scratch directory}"
dest=$(mktemp -d "$(cd "$1" && pwd)/snapshot.XXXXXXXX")
base=research/work-items
c=$base/RE-009-i3910-storage-dec24-unwind-wave2/harness/snapshot
# Freeze the original checkpoint table source. The current reader has
# three additional text admission guards checked in checkpoint-table.
python3 -B "$repo/$base/RE-009-i3910-checkpoint-table/prepare.py" "$dest/inputs"
ln -s "$dest/inputs/before-tree/src" "$dest/src"
mkdir -p "$dest/$base/RE-009-i3910-storage-dec24-unwind-wave2/harness"
cp -R "$c" "$dest/$c"
cp -R "$base/RE-009-i3910-storage-dec24-unwind-wave2/harness/blake3" "$dest/$c/.."
for study in RE-009-node115-current-evm-snapshot RE-009-node115-db-router-construction \
             RE-009-node115-owned-dir-lifetime RE-009-node115-archive-index-clone \
             RE-012-node115-tcp-write-polls RE-012-i3911-gossip-exchange-poll \
             RE-009-i3923-abci-dec24-lthash-tables RE-009-i3910-b-writer-native; do
    ln -s "$repo/$base/$study" "$dest/$base/$study"
done
cd "$dest"
echo "fresh output $dest"
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
export CARGO_HOME="$dest/home" CARGO_TARGET_DIR="$dest/target" CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
export CARGO_NET_OFFLINE=true RUSTUP_TOOLCHAIN=1.95.0 LIBCLANG_PATH="${LIBCLANG_PATH:-/usr/lib/llvm-18/lib}"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="$PWD/$base/RE-012-i3911-gossip-exchange-poll/cc"
rustc +1.95.0 -Vv
sha256sum -c "$packet/snapshot-inputs.sha256"
cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu -j1 \
    --manifest-path "$c/Cargo.toml" --bin current-evm-snapshot
python3 -B "$packet/snapshot.py"
