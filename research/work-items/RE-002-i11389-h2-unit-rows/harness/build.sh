#!/usr/bin/env bash
# build.sh VENDOR WORK client|server : build one of the two unit-grouping harnesses; the objects of the final link go to WORK/<name>/objects.
# Run from the repository root. VENDOR is a cargo directory source with the packages of packages.tsv. Nothing is downloaded and nothing built is run.
set -euo pipefail
P=research/work-items/RE-002-i11389-h2-unit-rows/harness
V=$(realpath "$1"); mkdir -p "$2/$3"; W=$(realpath "$2/$3")
if [ "$3" = client ]; then
  python3 -B $P/client_gen.py "$W/h" "$V"
  # the modules named here stay unpadded and share one unit; every other module gets a unit of its own
  PADS=36 RV=600 python3 -B $P/client_drv.py "$W/h" 8 "h2.codec h2.h2_conn h2.prioritize h2.counts h2.recv h2.framed_read h2.settings"
else
  python3 -B $P/client_gen.py "$W/c" "$V"
  python3 -B $P/server_gen.py "$W/h" "$V" "$W/c"
  # here the list is the other way round: the modules named in server_padded.txt get a unit of their own, all others share one
  HEAD=$P/axum_head.rs PADS=110 RV=900 python3 -B $P/server_drv.py "$W/h" 8 "$(cat $P/server_padded.txt)"
fi
rm -rf "$W/t/release/deps"/{*cons-*,hl_*_probe-*} "$W/objects"; mkdir -p "$W/objects"
(cd "$W/h" && CARGO_TARGET_DIR="$W/t" CARGO_BUILD_JOBS=4 CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps --cap-lints allow" cargo +1.95.0 build --release --offline)
cp "$W"/t/release/deps/hl_*_probe-*.rcgu.o "$W/objects/"
