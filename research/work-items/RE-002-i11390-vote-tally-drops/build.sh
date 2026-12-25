#!/bin/sh
# build.sh OUT [cfg]: builds the harness offline; the post-ThinLTO objects end up in OUT/objs.
# cfg: no_sharing or no_filler, the two variants that do not match (README).
set -eu
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1/objs"; out=$(cd "$1" && pwd); rm -f "$out"/objs/*
flags="-C save-temps"; [ $# -lt 2 ] || flags="$flags --cfg $2"
cd "$here/harness"
CARGO_TARGET_DIR="$out/target" CARGO_INCREMENTAL=0 RUSTFLAGS="$flags" cargo +1.95.0 build --release --offline --locked -j "${JOBS:-4}"
for f in "$out"/target/release/deps/keep-*; do case $f in *.rcgu.o | *.thin-lto-after-pm.bc) mv "$f" "$out/objs/" ;; esac; done
rm -rf "$out/target"
