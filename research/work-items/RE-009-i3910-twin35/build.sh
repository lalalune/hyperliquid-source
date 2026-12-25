#!/bin/bash
# MIT. Build post-ThinLTO objects only. The generated probe never runs.
set -euo pipefail
d=$1
q=research/work-items/RE-009-node115-restore-directory-copy
export CARGO_TARGET_DIR="$d/target" CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
export CARGO_INCREMENTAL=0 RAYON_NUM_THREADS=1 RUSTFLAGS="-C save-temps"
unset CARGO_ENCODED_RUSTFLAGS
rustc +1.95.0 -Vv
cargo +1.95.0 -V
cargo +1.95.0 rustc --release --offline --locked --manifest-path "$q/Cargo.toml" --bin restore-words -- -Ccodegen-units=8
exe=$(find "$d/target/release/deps" -name 'restore_words-*' -samefile "$d/target/release/restore-words")
test -f "$exe"
mkdir "$d/post"
cp "$exe".*.o "$d/post/"
nm -SC "$exe" |grep -E 'drop_in_place<.*(QuoteError|LazyLock.*backtrace)'|cut -c1-240
