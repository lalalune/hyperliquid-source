#!/bin/bash
set -eu
p=$(dirname "$0")
d=research/work-items/RE-004-i3908-b9-price-band-and-average
(cd "$d" && sha256sum --quiet -c MANIFEST.sha256)
(cd "$d/average-placement" && sha256sum --quiet -c MANIFEST.sha256)
rustc +1.95.0 -Vv
w=work/i3908/joint/harness/l1/src
mkdir -p work/i3908/joint/harness
cp -Rp "$d"/harness/{Cargo.toml,Cargo.lock,l1,bin} work/i3908/joint/harness/
sed -e 's/only_isolated: bool/only_isolated: u8/' -e 's/if only_isolated {/if only_isolated != 0 {/' \
 -e 's/max_leverage: u8/max_leverage: u32/' -e 's/tier.max_leverage.min/(tier.max_leverage as u8).min/' \
 -e 's/pad18: \[u64; 7\],/pad18: [u64; 3], pub custom: Tables,/' \
 -e 's/pub(crate) tiers: SmallMap<Tier>,/pub extra: u64,/' \
 -e '49,61d' "$d/harness/l1/src/leverage.rs" > "$w/leverage.rs"
echo 'pub use crate::perp_meta::{Table, Tables, tiers, Tiers};' >> "$w/leverage.rs"
# Preserve both original panic source coordinates in the b9 padding.
line=$(grep -n 'view(meta.custom' "$p/table.rs" | cut -d: -f1)
before=$((247-line))
{
 head -n $((before-1)) "$d/harness/l1/src/perp_meta.rs"
 echo 'use crate::{smallmap::SmallMap,leverage::Tier};'
 sed '/view(meta.custom/s/\.unwrap()/                                 .unwrap()/' "$p/table.rs"
 tail -n +$((before+1+$(wc -l < "$p/table.rs"))) "$d/harness/l1/src/perp_meta.rs"
} > "$w/perp_meta.rs"
sha256sum "$w"/{perp_meta,leverage}.rs
for i in 1 2; do
 CARGO_TARGET_DIR="$PWD/work/i3908/joint/build$i" CARGO_BUILD_JOBS=4 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --target x86_64-unknown-linux-gnu --offline --locked --manifest-path work/i3908/joint/harness/Cargo.toml
done
python3 -B "$p/check.py"
cat "$p/cases.rs" >> "$w/leverage.rs"
CARGO_TARGET_DIR="$PWD/work/i3908/joint/tests" cargo +1.95.0 test --offline --locked \
 --manifest-path work/i3908/joint/harness/l1/Cargo.toml --lib chain_tests
