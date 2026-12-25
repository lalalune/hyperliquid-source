#!/usr/bin/env bash
# Offline compiler and ELF inspection. Never start an artifact.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
x=research/work-items
prior=$x/RE-009-i3910-writer-reference
archive=$x/RE-009-i3910-archive-cross
mkdir "${1:?fresh work directory}"
w=$(cd "$1" && pwd)
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 RAYON_NUM_THREADS=1
export RUSTUP_TOOLCHAIN=1.95.0 PYTHONDONTWRITEBYTECODE=1
sha256sum -c --quiet "$p/inputs.sha256"
# The previous packet also pinned its own historical comparison input. This experiment
# reads its selected writers instead. Keep all prior source and verifier pins intact.
sed '\|  research/work-items/RE-009-i3910-storage-reference-check/records\.json$|d' \
    "$prior/inputs.sha256" | sha256sum -c --quiet -
rustc -Vv
cargo -V
"$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld" -flavor gnu --version
ar --version | sed -n '1p'
python3 -B -c 'import sys, numpy, capstone; print("Python",sys.version.split()[0],"numpy",numpy.__version__,"Capstone",capstone.__version__)'
if [[ -n "${2:-}" ]]; then
    deps=$(cd "$2" && pwd)
    echo 'Using prebuilt archive-cross dependencies'
else
    deps="$w/deps-build"
    test "$(grep -c '^while read -r name args;' "$archive/build.sh")" = 1
    bash -c "$(sed '/^while read -r name args;/,$d' "$archive/build.sh")" "$archive/build.sh" "$deps"
fi
bash "$prior/clock.sh" "$deps" "$w/clock16" 16
(cd "$w/clock16" && sha256sum libchrono.rlib)
for mode in marker original byte; do
    echo "Profile $mode, writer-reference library 39 local"
    bash "$p/codec.sh" "$deps" "$w/codec-$mode" "$mode"
    python3 -B "$prior/forward.py" "$w/codec-$mode" "$w/$mode" "$w/clock16" library 39 local
    bash "$p/link.sh" "$w/$mode"
    if [[ "$mode" == marker ]]; then
        python3 -B "$p/collect.py" "$w/$mode" "$w/proof"
    else
        python3 -B "$p/collect.py" "$w/$mode" "$w/proof" "$mode"
    fi
done
python3 -B "$p/check.py" "$w/proof"
