#!/usr/bin/env bash
# Native archive stub for a static ThinLTO inspection link. Do not run the output.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
d=${1:?use a fresh output directory under work}
mkdir "$d"
d=$(cd "$d" && pwd)
mkdir -p "$d"/{native,objects,input/research/work-items}
fixture=research/work-items/RE-009-node115-db-shard-guards
mkdir "$d/input/$fixture"
cp "$fixture"/{Cargo.toml,home.rs,roots.rs} "$d/input/$fixture/"
ln -s "$PWD/src" "$d/input/src"
cp "$p/Cargo.lock" "$d/input/$fixture/"
python3 -B "$p/generate.py" "$d/input/$fixture" "${2:-85}"
ar rcs "$d/native/libjemalloc_pic.a"
export CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="$d/target" CARGO_BUILD_JOBS=1
export JEMALLOC_OVERRIDE="$d/native/libjemalloc_pic.a"
export RUSTFLAGS="--remap-path-prefix=$d/input/src/global-constants=global_constants -C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
cd "$d/input/$fixture"
rustc +1.95.0 -vV
cargo +1.95.0 -V
sha256sum Cargo.toml Cargo.lock home.rs roots.rs db/src/db_home.rs
cargo +1.95.0 rustc --locked --offline --release --bin storage-guards \
    --config "profile.release.package.storage-guards.codegen-units=${3:-4}" -- -C link-arg=-Wl,--emit-relocs
cd "$d"
python3 -B - <<'PY'
from pathlib import Path
d = Path('target/release')
stem, = (p.name for p in (d / 'deps').glob('storage_guards-*') if p.samefile(d / 'storage-guards'))
for p in sorted((d/'deps').glob(stem+'.*.rcgu.o')):
    with p.open('rb') as f:
        if f.read(4) == b'\x7fELF':
            (Path('objects') / p.name).symlink_to(p.resolve())
PY
