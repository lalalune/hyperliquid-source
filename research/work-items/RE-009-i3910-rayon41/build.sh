#!/usr/bin/env bash
# Linux x86-64, rustc 1.95.0. No final link or probe execution.
set -euo pipefail
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 RAYON_NUM_THREADS=1
p=$(cd "$(dirname "$0")" && pwd)
mkdir "$1"
d=$(cd "$1" && pwd)
export TMPDIR="$d" CARGO_TARGET_DIR="$d/target" group="$d/root"
python3 -B "$p/stage.py" "$d" copy
export CARGO_HOME="$d/cargo"
cd "$d/research/work-items/RE-002-node115-rayon-user-rows/harness"
rustc +1.95.0 -vV
cargo +1.95.0 -V
cargo +1.95.0 fetch --offline --locked
python3 -B "$p/stage.py" "$d" inline
cat >"$d/collect" <<'LINKER'
#!/usr/bin/env bash
set -eu
mkdir -p "$group"
for arg in "$@"; do
    case "$arg" in
        *.rayon_user_rows*.rcgu.o) cp "$arg" "$group";;
    esac
done
LINKER
chmod +x "$d/collect"
cargo +1.95.0 --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' rustc \
    --offline --locked --release --manifest-path Cargo.toml -p rayon_user_rows -j1 -- \
    -Clinker="$d/collect" -Csymbol-mangling-version=v0 -Ccodegen-units=2 --cfg=bulk --cfg=join
cd "$d"
tar czf root.tgz root/*.o
echo "captured $(find root -name '*.o' | wc -l) whole ThinLTO objects"
