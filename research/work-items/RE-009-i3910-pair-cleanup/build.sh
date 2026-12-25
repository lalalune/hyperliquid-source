#!/usr/bin/env bash
# Linux x86-64, Cargo 1.95.0, from the checkout root. Neither PIE is launched.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
root=$PWD
w=research/work-items
s=$w/RE-009-i3910-scan-pair
r=$w/RE-009-i3910-archive-scan
: "${1:?new work directory}"
: "${NATIVE_DIR:?directory with the checkpoint RocksDB and Snappy archives}"
mkdir "$1"
out=$(realpath "$1")
unset CARGO_ENCODED_RUSTFLAGS RUSTFLAGS CARGO_TARGET_DIR RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTC_BOOTSTRAP
export RUSTUP_TOOLCHAIN=1.95.0 PYTHONDONTWRITEBYTECODE=1
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 RAYON_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' |sha256sum -c -
(cd "$s" && sha256sum -c --quiet MANIFEST.sha256)
sha256sum -c --quiet "$s/inputs.sha256"
rustc -Vv
cargo -V
native=$(realpath "$NATIVE_DIR")
(cd "$native" && sha256sum lib{rocksdb,snappy}.a)
export ROCKSDB_LIB_DIR="$native" SNAPPY_LIB_DIR="$native" ROCKSDB_STATIC=1 SNAPPY_STATIC=1
PYTHONPATH=$w/RE-009-i3910-scan-reference python3 -B -c \
    'import stage,sys;stage.archive(stage.Path(sys.argv[1]))' "$out"
export CARGO_TARGET_DIR="$out/target"
cp "$s/prelink.sh" "$out/prelink"
chmod +x "$out/prelink"
export RUSTC_WRAPPER="$out/prelink" PAIR_CASE=251
(
    cd "$out/tree"
    reader=src/node115-db/archive-block/reader.rs
    for name in cold46 key3; do
        d="$out/$name"
        mkdir "$d"
        flags=(-Cllvm-args=-inline-cold-callsite-threshold=46 -Cremark=inline)
        if [[ $name == key3 ]]; then
            python3 -B - "$reader" <<'PY'
from pathlib import Path
import sys
file = Path(sys.argv[1])
text = file.read_text()
anchor = '        type Inner = UniqueMap<Input, Output>;'
if text.count(anchor) != 1:
    raise ValueError("retained users")
file.write_text(text.replace(anchor, anchor + """
        black_box(Prefix::key as fn(&Prefix, u64) -> Vec<u8>);
        black_box(Prefix::key_prefix as fn(&Prefix) -> Vec<u8>);"""))
PY
            flags=(-Copt-level=3)
        fi
        export PAIR_MARKER="$d/archive-library-run"
        touch "$reader"
        sha256sum "$reader" >"$d/source.sha256"
        cat "$d/source.sha256"
        cargo rustc --release --offline --locked -j1 --manifest-path "$r/Cargo.toml" \
            --config profile.release.package.node115-archive-block.codegen-units=32 \
            --config profile.release.package.node115-archive-block.opt-level=3 -- \
            -Copt-level=2 -Csave-temps -Clink-arg=-Wl,--threads=1 "-Clink-arg=-Wl,-Map=$d/link.map" \
            -Clink-arg=-lstdc++ "${flags[@]}" >"$d/build.log" 2>&1 || { tail -20 "$d/build.log"; exit 1; }
        test "$(cat "$PAIR_MARKER")" = 251
        cp "$CARGO_TARGET_DIR/release/archive-scan" "$d/probe"
        (cd "$d" && sha256sum probe)
        (cd "$root" && python3 -B "$p/extract.py" --copy "$d")
    done
)
python3 -B "$p/extract.py" "$out"
python3 -B "$p/verify_edges.py" "$out/evidence"
