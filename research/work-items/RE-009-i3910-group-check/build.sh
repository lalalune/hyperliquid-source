#!/bin/bash
set -euo pipefail
p=research/work-items/RE-009-i3910-storage-checkpoint-group
export NATIVE="$(realpath "${NATIVE:?}")"
export RAW="$PWD/${1:?result label}"
mkdir "$RAW"
export CARGO_HOME="$PWD/home" CARGO_TARGET_DIR="$PWD/target"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="$PWD/cc"
export CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RAYON_NUM_THREADS=1
export CARGO_BUILD_JOBS=1 PYTHONDONTWRITEBYTECODE=1 RUSTFLAGS='' TMPDIR="$PWD/tmp"
unset CARGO_ENCODED_RUSTFLAGS JEMALLOC_OVERRIDE ROCKSDB_LIB_DIR SNAPPY_LIB_DIR
export PATH="$HOME/.cargo/bin:$PATH"
mkdir -p "$CARGO_HOME" "$TMPDIR"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
sha256sum "$NATIVE"/lib{rocksdb,snappy}.a "$p/harness"/{base/src/fu.rs,db/src/db_hub.rs,app/src/main.rs}
chmod +x link.py
if [[ ! -e cc ]]; then ln -s link.py cc; fi
cargo +1.95.0 build -j 1 --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path "$p/harness/app/Cargo.toml" >"$RAW/cargo.log" 2>&1 || { tail -20 "$RAW/cargo.log"; tail -15 "$RAW/linked.log" || true; exit 1; }
tail -1 "$RAW/cargo.log"
cd "$RAW"
sha256sum normal.elf linked.elf
cat gc.log
readelf -hW linked.elf | grep -E 'Type|Machine|Entry point'
printf 'Unassisted link status: '; cat status.txt
grep -E 'undefined symbol|undefined reference' unassisted.log |sort -u |head -20
du -sh linked.elf objects
