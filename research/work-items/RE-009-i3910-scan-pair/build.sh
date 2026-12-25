#!/usr/bin/env bash
# From the checkout root. Compile four unmodified copies of the same reader. Never launch the links.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
w=research/work-items
r=$w/RE-009-i3910-archive-scan
s=$w/RE-009-i3910-scan-reference
: "${1:?fresh output directory}"
mkdir "$1"
out=$(realpath "$1")
unset CARGO_ENCODED_RUSTFLAGS RUSTFLAGS CARGO_TARGET_DIR RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTC_BOOTSTRAP
unset ROCKSDB_LIB_DIR SNAPPY_LIB_DIR ROCKSDB_STATIC SNAPPY_STATIC
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 RAYON_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
export RUSTUP_TOOLCHAIN=1.95.0 PYTHONDONTWRITEBYTECODE=1
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum -c --quiet "$p/inputs.sha256"
rustc -Vv
cargo -V
"$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld" -flavor gnu --version
g++ --version | sed -n '1p'
python3 -B -c 'import sys,numpy,capstone;print("Python",sys.version.split()[0],"numpy",numpy.__version__,"Capstone",capstone.__version__)'
PYTHONPATH="$s" python3 -B -c 'import stage,sys;stage.archive(stage.Path(sys.argv[1]))' "$out"
if [[ -z "${NATIVE_DIR:-}" ]]; then
    CARGO_PROFILE_DEV_DEBUG=0 CARGO_TARGET_DIR="$out/native" \
        cargo build -j1 --locked --offline --manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml
    files=("$out"/native/debug/build/librocksdb-sys-*/out/librocksdb.a)
    [[ ${#files[@]} == 1 && -f "${files[0]}" ]]
    NATIVE_DIR=${files[0]%/*}
fi
native=$(realpath "$NATIVE_DIR")
(cd "$native" && sha256sum lib{rocksdb,snappy}.a)
export ROCKSDB_LIB_DIR="$native" SNAPPY_LIB_DIR="$native" ROCKSDB_STATIC=1 SNAPPY_STATIC=1
export CARGO_TARGET_DIR="$out/target"
cp "$p/prelink.sh" "$out/prelink"
chmod +x "$out/prelink"
export RUSTC_WRAPPER="$out/prelink"
(
    cd "$out/tree"
    lib=src/node115-db/archive-block
    sha256sum "$lib"/{Cargo.toml,wire.rs,scan.rs,reader.rs} "$r"/{Cargo.toml,Cargo.lock,probe.rs}
    for name in stock 250 251 lean; do
        echo "Compiling $name"
        d="$out/$name"
        mkdir "$d"
        export PAIR_CASE="$name" PAIR_MARKER="$d/archive-library-run"
        # Cargo does not fingerprint arbitrary environment values read by rustc wrappers.
        touch "$lib/reader.rs"
        cargo rustc --release --offline --locked -j1 --manifest-path "$r/Cargo.toml" \
            --config profile.release.package.node115-archive-block.codegen-units=32 \
            --config profile.release.package.node115-archive-block.opt-level=3 -- \
            -Copt-level=2 -Csave-temps -Clink-arg=-Wl,--threads=1 "-Clink-arg=-Wl,-Map=$d/link.map" \
            -Clink-arg=-lstdc++ >"$d/build.log" 2>&1 || { tail -20 "$d/build.log"; exit 1; }
        test "$(cat "$PAIR_MARKER")" = "$name"
        cp "$CARGO_TARGET_DIR/release/archive-scan" "$d/probe"
        (cd "$d" && sha256sum probe)
        python3 -B - "$d" <<'PY'
import re
import shutil
import sys
from pathlib import Path
d = Path(sys.argv[1])
members = {Path(m[1]) for line in (d/"link.map").read_text().splitlines()
           if (m := re.search(r'\s(/\S+\.rcgu\.o):\(', line))}
if not members:
    raise ValueError("no link members")
for i, src in enumerate(sorted(members)):
    shutil.copyfile(src, d/f"group.{i:04d}.o")
print("Copied", len(members), "actual linker inputs")
PY
    done
)
python3 -B "$p/capture.py" "$out"
python3 -B "$p/check.py" "$out/evidence"
