#!/usr/bin/env bash
# From repository root. Only the local Rust tests are executed.
set -eu
q=research/work-items/RE-010-i3912-voteexec-queue
mkdir -p work
tmp=$(mktemp -d "$PWD/work/votequeue.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
uname -sm
rustc -Vv
cargo -V
python3 --version
ar --version | head -1
if command -v gobjdump >/dev/null; then gobjdump --version | head -1; else objdump --version | head -1; fi
sha256sum artifacts/node/115/hl-node
compiler=59807616e1fa2540724bfbac14d7976d7e4a3860
rustc -Vv | grep -Fx "commit-hash: $compiler"
export RUSTFLAGS="--remap-path-prefix=$(rustc --print sysroot)/lib/rustlib/src/rust=/rustc/$compiler"
export CARGO_INCREMENTAL=0
rustfmt --edition 2021 --check "$q/queue.rs"
for build in first second; do
    export CARGO_TARGET_DIR="$tmp/$build"
    cargo build -j1 --quiet --release --locked --offline --manifest-path "$q/Cargo.toml"
done
cargo test -j1 --quiet --locked --offline --manifest-path "$q/Cargo.toml"
cargo clippy -j1 --quiet --locked --offline --manifest-path "$q/Cargo.toml" --no-deps --all-targets -- -D warnings
mkdir "$tmp/control"
cp "$q/Cargo.toml" "$q/Cargo.lock" "$tmp/control/"
# The first hypothesis treated three separate fields as a single byte array.
sed -e '/    pub small: u32,/c\    pub address: Address,' \
    -e '/    pub first: u64,/d' -e '/    pub second: u64,/d' \
    -e '/offset_of!(Details, small)/d' -e '/offset_of!(Details, first)/d' \
    -e '/offset_of!(Details, second)/d' -e '/^#\[cfg(test)\]/,$d' \
    "$q/queue.rs" > "$tmp/control/queue.rs"
CARGO_TARGET_DIR="$tmp/negative" cargo build -j1 --quiet --release --locked --offline --manifest-path "$tmp/control/Cargo.toml"
python3 "$q/verify.py" --archive "$tmp/first/release/libvotequeue.rlib" \
    --negative "$tmp/negative/release/libvotequeue.rlib" "$@"
python3 "$q/verify.py" --archive "$tmp/second/release/libvotequeue.rlib"
python3 tools/unwind_compare_115.py "$q/helper.bin" call_mut 561b850
python3 tests/test_action_wire_voteexec_queue_115.py -v
