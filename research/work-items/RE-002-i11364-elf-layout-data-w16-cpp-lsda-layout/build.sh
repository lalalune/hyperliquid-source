#!/bin/bash
# RE-002 #11364 elf-layout-data w16: rebuild the RocksDB/Snappy C++ objects and collect them in OUT/objects.
# MIT. The harness is the one RE-002-node115-unwind-comparison built as work/native/rocksdb0210-zlib131
# (census probe rocksdb0210 + the zlib 1.3.1 lock of RE-002-node115-rocksdb-snappy-source-link).
# libz-sys 1.1.22 of that lock is not in the local cargo cache; 1.1.33 is. libz-sys only builds the C
# zlib library, which has no exception tables, so the C++ objects do not depend on that choice.
# Offline, no download, no final link (-C linker=/usr/bin/true, as in the comparison).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
OUT=$(realpath -m "${1:?usage: build.sh OUT}")
TRIPLE=x86_64-unknown-linux-gnu
rm -rf "$OUT"
mkdir -p "$OUT/objects"
H=$OUT/harness
cp -R "$ROOT/research/work-items/RE-002-node115-native-libs-wave2-census/rocksdb0210" "$H"
cp "$ROOT/research/work-items/RE-002-node115-rocksdb-snappy-source-link/rocksdb-zlib131.lock" "$H/Cargo.lock"
(cd "$H" && cargo +1.95.0 update -p libz-sys --precise 1.1.33 --offline -q)
(cd "$H" && CARGO_TARGET_DIR="$OUT/target" CARGO_NET_OFFLINE=true \
  RUSTFLAGS='-C save-temps --cap-lints allow -C linker=/usr/bin/true' \
  nice cargo +1.95.0 build -q -j8 --release --offline --locked --target $TRIPLE)
B="$OUT/target/$TRIPLE/release/build"
# Objects that the cc crate wrote below build/<crate>-<hash>/out. The name keeps the crate (without the
# cargo hash) and the path below out/, which holds cc's own per-directory prefix.
find "$B" -path '*/out/*' -name '*.o' | LC_ALL=C sort | while read -r f; do
  rel=${f#"$B"/}
  crate=${rel%%/*}
  crate=${crate%-*}
  rest=${rel#*/out/}
  cp "$f" "$OUT/objects/${crate}__${rest//\//__}"
done
ls "$OUT/objects" | wc -l
