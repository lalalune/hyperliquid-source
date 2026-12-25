#!/usr/bin/env bash
# Run at the repository root. Capture compiler objects without linking or running a node.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
mkdir "$1"
d=$(cd "$1" && pwd)
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 RAYON_NUM_THREADS=1 TMPDIR="$d"
export CARGO_TARGET_DIR="$d/target" capture="$d/objects"
mkdir "$capture"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
rustc +1.95.0 --edition=2021 --crate-type=lib --emit=obj -Copt-level=3 -Coverflow-checks=yes \
    -o "$d/stage.o" "$p/stage.rs"
cargo +1.95.0 build --offline --locked --release -j1 \
    --manifest-path research/work-items/RE-008-node115-consensus-stage-debug-forwarder/harness/Cargo.toml
cat >"$d/collect" <<'SH'
#!/usr/bin/env bash
set -eu
for file in "$@"; do
    case "$file" in *.rcgu.o) cp "$file" "$capture/";; esac
done
test -n "$(find "$capture" -name '*.o' -print -quit)"
SH
chmod +x "$d/collect"
vendor="$PWD/src/node115-risk-spot-keyed-refresh/vendor/rayon-1.10.0"
export RUSTFLAGS="--remap-path-prefix=$PWD=. --remap-path-prefix=$vendor=/home/ubuntu/hl/code_Mainnet/z_vendor/rayon"
cargo +1.95.0 --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' rustc \
    --offline --locked --release --manifest-path research/work-items/RE-009-i3910-b-root-dispatch/Cargo.toml \
    -j1 -- -Clinker="$d/collect"
du -sh "$d"
