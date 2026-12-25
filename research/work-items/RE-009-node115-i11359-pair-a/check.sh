#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-i11359-pair-a
w=work/i11359-pair-a
mkdir -p "$w"
export TMPDIR="$PWD/$w" CARGO_TARGET_DIR="$PWD/$w/target" CARGO_HOME="$PWD/$w/cargo"
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
echo "RE-009 #11359 | bash $p/check.sh"
git rev-parse HEAD
uname -sm
python3 -V
rustc --version
cargo --version
sha256sum artifacts/node/115/hl-node tools/x86_115.py src/node115-abci/Cargo.lock \
  src/hl-node/src/checkpoint_root/{reserve_accumulators,ring_maps/trees}.rs \
  src/node115-abci/src/state/state_trackers.rs "$p/child.rs" "$p/verify.py"
set -x
cargo build --quiet --locked --offline -j 1 --lib --manifest-path src/node115-abci/Cargo.toml
for pass in child repeat; do
    rustc --edition=2024 "$p/child.rs" -L dependency="$w/target/debug/deps" \
      --extern node115_abci="$w/target/debug/libnode115_abci.rlib" -o "$w/$pass"
done
cmp "$w/child" "$w/repeat"
python3 -B "$p/verify.py"
