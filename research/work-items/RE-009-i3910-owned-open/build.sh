#!/usr/bin/env bash
set -euo pipefail
case "$1" in a|b) ;; *) exit 2;; esac
p=$PWD/work/core13-$1
src=research/work-items/RE-009-node115-core-open
mkdir "$p" "$p/objects" "$p/native"
cp -R "$src"/{cache,Cargo.toml,Cargo.lock,probe.rs,open-build.sh} "$p/"
sed -i 's|../../../src|../../src|;s|../RE-009-node115-db-hub-ownership|../../research/work-items/RE-009-node115-db-hub-ownership|' "$p/Cargo.toml"
# Inspect the Rust objects only. No native RocksDB implementation is linked.
ar rcs "$p/native/librocksdb.a"
export ROCKSDB_LIB_DIR="$p/native" CARGO_TARGET_DIR="$p/target" CARGO_BUILD_JOBS=5
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
export OPEN_PROFILE=separate RUSTC_WRAPPER="$p/open-build.sh"
for units in 2 3; do
    cargo +1.95.0 rustc --manifest-path "$p/Cargo.toml" --bin core-open --offline --release --locked -- -C codegen-units="$units"
    python3 - "$p" "$units" <<'PY'
from pathlib import Path
import sys
root = Path(sys.argv[1])
deps = root/'target/release/deps'
binary, = (f for f in deps.glob('core_open-*') if '.' not in f.name and f.samefile(root/'target/release/core-open'))
out = root/'objects'/sys.argv[2]
out.mkdir()
for path in deps.glob(binary.name+'.*.rcgu.o'):
    if path.read_bytes().startswith(b'\x7fELF'):
        (out/path.name).symlink_to(path)
PY
done
