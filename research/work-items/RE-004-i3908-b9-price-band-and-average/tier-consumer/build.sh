#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
p=$(dirname "$q")
r=research/work-items/RE-007-risk-tier-115
a=research/work-items/RE-007-risk-builtin-tier-aligned
z=work/i3908/consumer
w=$z/harness/l1/src
mkdir -p "$z"
for dir in "$r" "$a" "$p/table-chain" "$p/state-search-chain"; do
 (cd "$dir"; sha256sum --quiet -c MANIFEST.sha256)
done
sed -e 's|work/i3908/joint|work/i3908/consumer|g' -e '/^p=/c p=research/work-items/RE-004-i3908-b9-price-band-and-average/table-chain' -e '/^sha256sum/,$d' "$p/table-chain/build.sh" > "$z/setup.sh"
bash "$z/setup.sh"
sed -i 's/inline(never)/inline(always)/' "$w/smallmap.rs"
# Use the original risk Table and Value in both the resolver and the reader.
cp "$a/tiers.rs" "$w/tiers.rs"
echo 'mod tiers; mod storage;' >> "$w/lib.rs"
sed -e '/^#\[global_allocator\]/,+1d' -e 's/^use tiers::/use crate::tiers; use tiers::/' \
 -e 's/^enum Table/pub(crate) enum Table/' -e 's/^static BUILTINS/pub(crate) static BUILTINS/' "$r/margin.rs" > "$w/storage.rs"
sed -i '/^static DEFAULTS:/,/^});$/c use crate::storage::{BUILTINS as DEFAULTS, Table as Storage};' "$w/perp_meta.rs"
sed -i 's/SmallMap<Tier>/Storage/g;s/use crate::{smallmap::SmallMap,leverage::Tier};//;s/use std::sync::LazyLock;//' "$w/perp_meta.rs"
sed -i '/^pub struct Tier {/,/^}/d; s/(tier.max_leverage as u8)/tier.leverage.get()/;' "$w/leverage.rs"
sed -i '/^#\[repr(C)\]$/{N;s/^#\[repr(C)\]\n$//;P;D;}' "$w/leverage.rs"
sed -i "191r /dev/stdin" "$w/perp_meta.rs" < <(printf "\n%.0s" {1..14})
cat "$q/first.rs" >> "$w/storage.rs"
sha256sum "$w"/{leverage,perp_meta,storage,tiers}.rs
sed -n '/^for i in/,/^done/p' "$p/table-chain/build.sh" | sed 's|work/i3908/joint|work/i3908/consumer|g' > "$z/build.sh"
bash -e "$z/build.sh"
cat "$q/cases.rs" >> "$w/leverage.rs"
CARGO_TARGET_DIR="$PWD/$z/tests" cargo +1.95.0 test --offline --locked \
 --manifest-path "$z/harness/l1/Cargo.toml" --lib -- --test-threads=1 --nocapture >"$z/tests.log"
grep -E "selected |test result:" "$z/tests.log"
# Reuse the reviewed five-body comparator with this build and static symbol.
sed -n '/^# Follow/,/^cat .*width.py/p' "$p/state-search-chain/build.sh" > "$z/gen.sh"
(
 d=$p
 q=$d/state-search-chain
 p=$d/table-chain
 source "$z/gen.sh"
)
sed -i 's|work/i3908/joint|work/i3908/consumer|g; s/"DEFAULTS"/"BUILTINS"/' "$z/check.py"
cat "$q/observe.py" >> "$z/check.py"
python3 -B "$z/check.py"
