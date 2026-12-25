#!/usr/bin/env bash
# Build the foundation harnesses whose objects feed replay.py. Usage: build.sh <out dir>
set -u
export CARGO_INCREMENTAL=0
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=-Csave-temps
out=${1:?pass an output directory}
mkdir -p "$out"
here=research/work-items
while read -r i p; do
  cargo +1.95.0 build --release --locked --offline --target x86_64-unknown-linux-gnu \
    --manifest-path "$here/$p/Cargo.toml" --target-dir "$out/b$i" >"$out/build$i" 2>&1 \
    || { echo "build $i $p failed"; tail -3 "$out/build$i"; }
  echo "$i $p $(tail -1 "$out/build$i")"
done <<LIST
1 RE-002-node115-elf-json-struct-readers
2 RE-002-i3929-p01-api-secrets-readers/harness
3 RE-001-node115-foundation-small-map-json-wave4
4 RE-002-node115-vendored-p16-json-readers
18 RE-012-i3912-signed-indexed-download/harness
6 RE-001-node115-foundation-small-map-json-wave2
7 RE-002-node115-elf-rmp-action-readers
8 RE-001-node115-foundation-l1-map-serde-visitors/harness
9 RE-002-node115-elf-rmp-message-readers
11 RE-009-node115-foundation-state-writer-inline-values/probe
12 RE-002-i3929-p12-aqav2-record-json
14 RE-002-i3929-p01-crit-msg-rmp-encoders/harness
15 RE-005-i3912-l1map-rmp-visitors-2/harness
16 RE-001-node115-foundation-registration-retry
17 RE-001-node115-foundation-lock-sender-scope/tokio
LIST
