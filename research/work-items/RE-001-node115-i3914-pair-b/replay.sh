#!/usr/bin/env bash
# MIT. Run from repository root. Build only the three existing local probes.
set -euo pipefail
D=research/work-items/RE-001-node115-i3914-pair-b
W=work/i3914-pair-b
mkdir -p "$W"
export TMPDIR="$PWD/$W" CARGO_HOME="$PWD/$W/cargo-home" CARGO_NET_OFFLINE=true
export CARGO_BUILD_JOBS=1 RUSTUP_NO_UPDATE_CHECK=1 PYTHONDONTWRITEBYTECODE=1 LC_ALL=C
echo "RE-001-node115-i3914-pair-b / Linux x86-64 node #115"
echo "bash $D/replay.sh"
sha256sum artifacts/node/115/hl-node
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -V
objdump --version | head -n 1
for pass in try check; do
    for probe in signature-tracker-add signature-tracker-pair-add l1-shared-quorum-and-get-twins; do
        cargo +1.95.0 build --offline --locked --release -j 1 --quiet \
            --manifest-path "research/work-items/RE-010-node115-$probe/probe/Cargo.toml" \
            --target-dir "$W/$pass/$probe"
    done
done
python3 -B "$D/verify.py" "$@"
