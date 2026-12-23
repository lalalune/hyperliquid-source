#!/bin/bash
# Usage (from the repository root): bash research/work-items/RE-005-i3912-staking-link-tuple-p02/rebuild.sh OUTDIR
# Builds the unchanged RE-005-i3912-l1map-rmp-visitors-2 harness, probes the five #115 starts, builds one control with
# the earlier four-variant StakingLink stand-in, then rechecks the saved packet against the fresh build.
set -euo pipefail
P=research/work-items/RE-005-i3912-staking-link-tuple-p02
H=research/work-items/RE-005-i3912-l1map-rmp-visitors-2/harness
OUT=$(realpath -m "${1:?usage: rebuild.sh OUTDIR}")
SMALL=$H/l/src/small.rs
NEW='pub enum StakingLink { Requested { staking_user: User }, TradingUser { staking_user: User }, StakingUser { trading_user: User } }'
OLD='pub enum StakingLink { Requested { staking_user: User }, Linked { staking_user: User }, Staker { trading_user: User }, None }'
swap() { python3 -c 'import sys; p,a,b=sys.argv[1:]; s=open(p).read(); assert s.count(a)==1, (p,a); open(p,"w").write(s.replace(a,b))' "$@"; }
build() {
  name=$1
  echo "== build $name"
  (cd $H && CARGO_TARGET_DIR="$OUT/$name" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0' \
     cargo +1.95.0 build --release --offline --locked --features rmp 2>&1 | grep -E '^ *(Finished|error: could not compile)' || true)
  echo '(the final link of family_b_bin fails on the jemalloc symbols, as in RE-005-i3912-l1map-rmp-visitors-2; the objects are written before it)'
  python3 $P/census.py --probe "$OUT/$name/release/deps"
}
restore() { swap $SMALL "$OLD" "$NEW" 2>/dev/null || true; }
trap restore EXIT
build packet
echo '== control: four-variant StakingLink stand-in (RE-005-i3912-l1map-rmp-visitors-2 before c2ee6e1714)'
swap $SMALL "$NEW" "$OLD"; build control; swap $SMALL "$OLD" "$NEW"
echo '== saved packet against the fresh packet build'
python3 $P/census.py --verify --rebuild "$OUT/packet/release/deps"
