#!/usr/bin/env bash
# Only emit Rust objects and a link for inspecting reachability. Never execute that link.
set -euo pipefail
p=research/work-items/RE-009-node115-open-family-cleanup
d=${1:?give a fresh output directory in work/}
mkdir "$d"
d=$(cd "$d" && pwd)
mkdir "$d"/{native,input,target,objects}
cp "$p"/{Cargo.lock,Cargo.toml,open.rs,probe.rs} "$d/input/"
cd "$d"
ar rcs native/librocksdb.a
ar rcs native/libjemalloc_pic.a
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$d/target"
export ROCKSDB_LIB_DIR="$d/native" JEMALLOC_OVERRIDE="$d/native/libjemalloc_pic.a"
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
if [[ ${REMAP_ROCKSDB:-0} == 1 ]]; then
    rocks=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/rocksdb-0.21.0)
    test "${#rocks[@]}" = 1
    test -f "${rocks[0]}/src/db_options.rs"
    vendor=/home/ubuntu/hl/code_Mainnet/z_vendor/rocksdb
    export RUSTFLAGS="$RUSTFLAGS --remap-path-prefix=${rocks[0]}=$vendor"
    echo "Remapped rocksdb-0.21.0 to $vendor"
fi
rustc +1.95.0 -vV
cargo +1.95.0 -V
sha256sum input/*
cargo +1.95.0 rustc --manifest-path input/Cargo.toml --release --locked --offline \
    --bin family-open --config profile.release.package.family-open.codegen-units=5 \
    -- -C link-arg=-Wl,--emit-relocs
python3 -B - <<'PY'
from pathlib import Path
d = Path('target/release')
exe = d / 'family-open'
stem, = (p.name for p in (d/'deps').glob('family_open-*') if p.samefile(exe))
for p in sorted((d / 'deps').glob(stem + '.*.rcgu.o')):
    with p.open('rb') as f:
        if f.read(4) == b'\x7fELF':
            (Path('objects') / p.name).symlink_to(p.resolve())
PY
nm -S --defined-only target/release/family-open | grep '7open_cf17h'
