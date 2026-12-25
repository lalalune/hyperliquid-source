#!/usr/bin/env bash
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
r=research/work-items
prior=$r/RE-009-i3910-writer-reference
forward=$r/RE-009-i3910-forward-followup
archive=$r/RE-009-i3910-archive-cross
pair=$r/RE-009-i3910-archive-pair-drop
mkdir "${1:?provide a fresh work folder}"
w=$(cd "$1" && pwd)
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_TARGET_DIR RUSTC_BOOTSTRAP
export RUSTUP_TOOLCHAIN=1.95.0 PYTHONDONTWRITEBYTECODE=1 RAYON_NUM_THREADS=1
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
sha256sum -c --quiet "$p/inputs.sha256"
sha256sum -c --quiet "$forward/source-inputs.sha256"
rustc -Vv
cargo -V
"$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld" -flavor gnu --version
ar --version | sed -n '1p'
python3 -B -c 'import sys, numpy, capstone, elftools; print("Python",sys.version.split()[0],"numpy",numpy.__version__,"Capstone",capstone.__version__,"pyelftools",elftools.__version__)'
if [[ -n "${ARCHIVE_DEPS:-}" ]]; then
    deps=$(cd "$ARCHIVE_DEPS" && pwd)
    echo 'Reusing archive-cross dependencies'
else
    deps="$w/support"
    test "$(grep -c '^while read -r name args;' "$archive/build.sh")" = 1
    bash -c "$(sed '/^while read -r name args;/,$d' "$archive/build.sh")" "$archive/build.sh" "$deps"
fi
if [[ -n "${PAIR_DEPS:-}" ]]; then
    TX=$(cd "$PAIR_DEPS" && pwd)
    echo 'Reusing archive-pair-drop dependencies'
else
    cargo +1.95.0 build --offline --locked --release -j1 --target-dir "$w/target" --manifest-path "$pair/Cargo.toml"
    TX="$w/target/release/deps"
fi
export TX
(cd "$TX" && sha256sum lib{alloy_consensus,alloy_primitives,once_cell}-*.rlib)
export PROJECTION="$(realpath "$forward/project.py")" COMPOSE="$p/prepare.py"
export DESTRUCTOR="$(realpath "$r/RE-011-evm-archive-row-drop-230e6e0/roots.rs")"
bash "$prior/clock.sh" "$deps" "$w/clock" 16
python3 -B "$p/prepare.py" "$w/builder"
for mode in fixed generic original; do
    echo "Building $mode"
    units=51
    export TRACKER="$w/builder/fixed.rs"
    if [[ "$mode" == generic ]]; then TRACKER="$w/builder/generic.rs"; fi
    if [[ "$mode" == original ]]; then units=37; fi
    python3 -B "$w/builder/forward.py" "$deps" "$w/$mode" "$w/clock" library "$units" local
    (cd "$w/$mode" && sha256sum tracker.rs src/{probe,projection,evm,row}.rs)
    bash "$p/link.sh" "$w/$mode"
done
python3 -B "$p/collect.py" "$w" "$w/proof"
python3 -B "$p/check.py" "$w/proof"
