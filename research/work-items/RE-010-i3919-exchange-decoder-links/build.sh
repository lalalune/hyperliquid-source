#!/bin/sh
# Rebuild the six pinned decoder harnesses into $1 (about 7 GB), then run extract.py on it.
set -eu
root=$(cd "$(dirname "$0")/../../.." && pwd)
mkdir -p "${1:?usage: build.sh <output-directory>}"
out=$(cd "$1" && pwd)
for item in alt-exchange-book-records alt-top-state-trackers alt-oracle-hip3-template alt-spot-evm-outcome \
    alt-epoch-records alt-vault-oracle-meta; do
  flags="-C save-temps -C symbol-mangling-version=v0"
  [ "$item" = alt-top-state-trackers ] && flags="$flags -C link-arg=-fuse-ld=lld"
  # alt-spot-evm-outcome leaves _rjem_* undefined at the final link. Its objects are complete before that.
  CARGO_TARGET_DIR="$out/$item" RUSTFLAGS="$flags" cargo +1.95.0 build --release --offline --locked \
    --manifest-path "$root/research/work-items/RE-008-$item/harness/Cargo.toml" || [ "$item" = alt-spot-evm-outcome ]
done
python3 "$root/research/work-items/RE-010-i3919-exchange-decoder-links/extract.py" "$out"
