#!/bin/sh
# Rebuild the five RE-002 reader harnesses into $1 with their own build scripts, then run extract.py on the frozen previous.json.
# The final link of serde-family-b fails (no allocator); its objects are complete before that, so its failure is ignored.
set -eu
root=$(cd "$(dirname "$0")/../../.." && pwd)
out=$(mkdir -p "${1:?usage: build.sh <output-directory>}" && cd "$1" && pwd)
here=$root/research/work-items/RE-010-i3919-exchange-reader-links
for item in elf-rmp-message-readers elf-json-struct-readers elf-rmp-action-readers elf-rmp-struct-readers; do
  bash "$root/research/work-items/RE-002-node115-$item/build.sh" "$out/$item"
done
p=$root/research/work-items/RE-002-node115-serde-family-b
for b in $(cat "$p/builds.txt"); do
  CARGO_INCREMENTAL=0 CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
  CARGO_TARGET_DIR="$out/serde-family-b/$(echo "$b" | tr : -)" CARGO_PROFILE_RELEASE_CODEGEN_UNITS="${b#*:}" \
    cargo +1.95.0 build -q --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$p/harness/Cargo.toml" --features "$(echo "${b%:*}" | tr + ,)" || true
done
python3 "$here/extract.py" "$out"
