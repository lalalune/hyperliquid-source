#!/bin/bash
set -euo pipefail
# Work only below a clean scratch directory with the archived harness and a src symlink.
export CAPTURE=$PWD/$1 NATIVE="$(realpath "${NATIVE:?}")"
export CARGO_HOME=$PWD/cargo-home CARGO_TARGET_DIR=$PWD/build CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=$PWD/cc RUSTFLAGS=''
export TMPDIR=$PWD/tmp RAYON_NUM_THREADS=1 RUSTUP_AUTO_INSTALL=0 PYTHONDONTWRITEBYTECODE=1 MAKEFLAGS=-j1
unset CARGO_ENCODED_RUSTFLAGS JEMALLOC_OVERRIDE ROCKSDB_LIB_DIR SNAPPY_LIB_DIR
mkdir "$CAPTURE"
mkdir -p "$TMPDIR" "$CARGO_HOME"
chmod +x link.py
test -L cc || ln -s link.py cc
rustc +1.95.0 -Vv
cargo +1.95.0 -V
p=research/work-items/RE-009-i3910-storage-checkpoint-group/harness
sha256sum "$p"/{Cargo.lock,Cargo.toml,app/src/main.rs,base/src/fu.rs,db/src/db_hub.rs}
cargo +1.95.0 build --offline --locked --release -j1 --target x86_64-unknown-linux-gnu --manifest-path "$p/app/Cargo.toml" >"$CAPTURE/cargo.log" 2>&1 || { tail -50 "$CAPTURE/cargo.log";exit 1; }
tail -1 "$CAPTURE/cargo.log"
cat "$CAPTURE/libs.sha256"
sha256sum "$CAPTURE/"*.elf
grep -E 'undefined symbol|undefined reference' "$CAPTURE/without-native.log" | sort -u | head -20
