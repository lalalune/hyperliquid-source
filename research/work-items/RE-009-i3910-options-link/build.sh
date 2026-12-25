#!/usr/bin/env bash
# Compile a private copy of the existing native-hub-fold fixture. Do not run the link.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
d=${1:?fresh output directory under work}
mkdir "$d"
d=$(cd "$d" && pwd)
mkdir -p "$d"/{native,objects,input/research/work-items/RE-009-node115-native-hub-fold}
ln -s "$PWD/src" "$d/input/src"
fixture=research/work-items/RE-009-node115-native-hub-fold
cp "$fixture"/{linked.rs,local.rs,probe.rs,Cargo.toml} "$d/input/$fixture/"
cp "$p/Cargo.lock" "$d/input/$fixture/"
ar rcs "$d/native/librocksdb.a"
ar rcs "$d/native/libjemalloc_pic.a"
export CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="$d/target" CARGO_BUILD_JOBS=1
export ROCKSDB_LIB_DIR="$d/native" JEMALLOC_OVERRIDE="$d/native/libjemalloc_pic.a"
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
cd "$d/input"
rustc +1.95.0 -vV
cargo +1.95.0 -V
sha256sum "$fixture"/{Cargo.toml,Cargo.lock,linked.rs,local.rs,probe.rs} src/node115-db/rocksdb-checkpoint/owned.rs
cargo +1.95.0 rustc --locked --offline --release --manifest-path "$fixture/Cargo.toml" \
  --bin native-hub-fold --config profile.release.package.node115-rocksdb-checkpoint.codegen-units=4 \
  --config profile.release.package.native-hub-fold.codegen-units=4 -- -C link-arg=-Wl,--emit-relocs
cd "$d"
python3 -B - <<'PY'
from pathlib import Path
d = Path('target/release')
stem, = (p.name for p in (d / 'deps').glob('native_hub_fold-*') if p.samefile(d / 'native-hub-fold'))
for p in sorted((d/'deps').glob(stem+'.*.rcgu.o')):
    with p.open('rb') as f:
        if f.read(4) == b'\x7fELF':
            (Path('objects') / p.name).symlink_to(p.resolve())
PY
