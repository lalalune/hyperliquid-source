#!/bin/bash
# Build the set-visitor variant of RE-008-staking-byte-sequences (its README, Replay) and keep the objects.
#   byte_sequences.sh work/NAME     (run at the worktree root; the harness needs this folder depth for its vendored paths)
set -euo pipefail
p=research/work-items/RE-008-staking-byte-sequences
mkdir -p "$1/g"
out=$(cd "$1" && pwd)
cp -R research/work-items/RE-008-alt-global-votes/harness "$out/g/"
patch --fuzz=0 -p1 -d "$out" < "$p/epoch.patch"
sed -n "/^--- a\/g\//,\$p" "$p/diagnostics.patch" | patch --fuzz=0 -p1 -d "$out"
patch --fuzz=0 -p1 -d "$out" < "$p/set.patch"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_TARGET_DIR="$out/g/build"
cd "$out/g/harness"
cargo +1.95.0 build -j3 --release --offline --locked --config "profile.release.package.alt_state_decode.codegen-units=16"
