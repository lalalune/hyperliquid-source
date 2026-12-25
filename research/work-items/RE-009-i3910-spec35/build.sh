#!/usr/bin/env bash
# Compile and inspect the existing offline reader. No generated reader is executed.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
w=research/work-items
s=$w/RE-009-i3910-scan-reference
r=$w/RE-009-i3910-archive-scan
: "${1:?new empty output directory}"
mkdir "$1"
out=$(realpath "$1")
mkdir "$out/evidence"
unset CARGO_ENCODED_RUSTFLAGS RUSTFLAGS CARGO_TARGET_DIR RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTC_BOOTSTRAP
unset ROCKSDB_LIB_DIR SNAPPY_LIB_DIR ROCKSDB_STATIC SNAPPY_STATIC
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 RAYON_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
export RUSTUP_TOOLCHAIN=1.95.0 PYTHONDONTWRITEBYTECODE=1
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum -c --quiet "$p/inputs.sha256"
echo "inputs $(wc -l < "$p/inputs.sha256")"
rustc -Vv
cargo -V
b=$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin
"$b/rust-lld" -flavor gnu --version
"$b/opt" --version | head -n 2
"$b/llc" --version | sed -n '1,2p'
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
cases=(stock explicit dce adce)
export CARGO_TARGET_DIR="$out/target"
if [[ -n "${2:-}" ]]; then
    # Optional independent source staging, reusing only the first build's private cache.
    first=$(realpath "$2")
    test -d "$first/target" && test -s "$first/evidence/links.json"
    export CARGO_TARGET_DIR="$first/target"
    cases=(dce)
fi
cp "$p/prelink.sh" "$out/prelink"
chmod +x "$out/prelink"
export RUSTC_WRAPPER="$out/prelink"
(
    cd "$out/tree"
    lib=src/node115-db/archive-block
    sha256sum "$lib"/{Cargo.toml,wire.rs,scan.rs,reader.rs} "$r"/{Cargo.toml,Cargo.lock,probe.rs}
    for name in "${cases[@]}"; do
        echo "Compiling $name"
        d="$out/$name"
        mkdir "$d"
        export PROFILE_KEY="$name" PROFILE_DIR="$d"
        # Cargo does not fingerprint environment variables read by a compiler wrapper.
        touch "$lib/reader.rs"
        cargo rustc --release --offline --locked -j1 --manifest-path "$r/Cargo.toml" \
            --config profile.release.package.node115-archive-block.codegen-units=32 \
            --config profile.release.package.node115-archive-block.opt-level=3 -- \
            -Copt-level=2 -Csave-temps -Clink-arg=-Wl,--threads=1 "-Clink-arg=-Wl,-Map=$d/link.map" \
            -Clink-arg=-lstdc++ > "$d/compiler.log" 2>&1 || { tail -20 "$d/compiler.log"; exit 1; }
        test -s "$d/archive.cmd"
        test -s "$d/application.cmd"
        cp "$CARGO_TARGET_DIR/release/archive-scan" "$d/probe"
        (cd "$d" && sha256sum probe compiler.log link.map)
        python3 -B "$p/keep.py" "$d" "$CARGO_TARGET_DIR/release/deps"
    done
)
python3 -B "$p/collect.py" "$out" "${cases[@]}"
python3 -B "$p/logs.py" "$out"
python3 -B "$p/pipeline.py" "$out" "${cases[@]}" | tee "$out/evidence/pipeline.log"
if [[ -n "${first:-}" ]]; then
    python3 -B "$p/replay.py" "$first/evidence" "$out/evidence"
else
    python3 -B "$p/replay.py" "$out/evidence"
fi
