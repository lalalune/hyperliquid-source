#!/bin/bash
set -euo pipefail
packet=$(dirname "$0")
(cd "$packet/.." && sha256sum --quiet -c MANIFEST.sha256)
(cd "$packet/../average-placement" && sha256sum --quiet -c MANIFEST.sha256)
rustc +1.95.0 -Vv
mkdir -p work/i3908/state
h=work/i3908/state/harness
mkdir -p "$h"
cp -R "$packet"/../harness/{Cargo.toml,Cargo.lock,l1,bin} "$h/"
sed -i -e 's/only_isolated: bool/only_isolated: u8/' \
       -e 's/if only_isolated {/if only_isolated != 0 {/' \
       -e 's/max_leverage: u8/max_leverage: u32/' \
       -e 's/tier.max_leverage.min/(tier.max_leverage as u8).min/' "$h/l1/src/leverage.rs"
sha256sum "$h/l1/src/leverage.rs"
for run in 1 2; do
    CARGO_TARGET_DIR="$PWD/work/i3908/state/build$run" CARGO_BUILD_JOBS=4 RUSTFLAGS="-C save-temps" \
        cargo +1.95.0 build --release --target x86_64-unknown-linux-gnu --offline --locked \
        --manifest-path "$h/Cargo.toml"
done
python3 -B "$packet/place.py"
cat "$packet/cases.rs" >>"$h/l1/src/leverage.rs"
CARGO_TARGET_DIR="$PWD/work/i3908/state/tests" cargo +1.95.0 test --offline --locked \
    --manifest-path "$h/l1/Cargo.toml" --lib placement_tests -- --test-threads=1
