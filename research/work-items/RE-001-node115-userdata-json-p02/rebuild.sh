#!/bin/bash
# Usage (from the repository root): bash research/work-items/RE-001-node115-userdata-json-p02/rebuild.sh OUTDIR
# Builds the packet harness and two controls, probes the #115 start, then rechecks the saved packet.
set -euo pipefail
P=research/work-items/RE-001-node115-userdata-json-p02
OUT=$(realpath -m "${1:?usage: rebuild.sh OUTDIR}")
BOOK=$P/harness/l/src/book.rs
EXCH=$P/harness/l/src/exch.rs
FIELDS_EA='pub struct UserData { #[serde(default)] pub e: Ntl, #[serde(default)] pub a: SeqMap<Perp, PerpData> }'
FIELDS_AE='pub struct UserData { #[serde(default)] pub a: SeqMap<Perp, PerpData>, #[serde(default)] pub e: Ntl }'
DEF_NEW='SeqMap(IndexMap::default())'
DEF_OLD='SeqMap(IndexMap::with_hasher(S::default()))'
swap() { python3 -c 'import sys; p,a,b=sys.argv[1:]; s=open(p).read(); assert s.count(a)==1, (p,a); open(p,"w").write(s.replace(a,b))' "$@"; }
build() {
  name=$1
  echo "== build $name"
  (cd $P/harness && CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$OUT/$name" RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0' \
     cargo +1.95.0 build --release --offline --locked 2>&1 | grep -E '^ *(Finished|error)')
  rm -rf "$OUT/$name-objs"; mkdir -p "$OUT/$name-objs"
  for o in "$OUT/$name"/release/deps/alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o; do
    b=$(basename "$o"); cp "$o" "$OUT/$name-objs/${b/_bin-/_bin-release-}"
  done
  nm -S -C "$OUT/$name/release/alt_state_decode_bin" | grep 'book::UserData as serde_core::de::Deserialize>::deserialize::__Visitor' \
    | grep -E 'deserialize_struct' | awk '{printf "size 0x%s = %d  %s\n", $2, strtonum("0x"$2), substr($0, index($0,$4), 120)}'
  python3 $P/census.py --probe "$OUT/$name-objs"
}
restore() { swap $BOOK "$FIELDS_AE" "$FIELDS_EA" 2>/dev/null || true; swap $EXCH "$DEF_OLD" "$DEF_NEW" 2>/dev/null || true; }
trap restore EXIT
build packet
echo '== control A: source field order a, e (as in RE-001-node115-state-json-readers)'
swap $BOOK "$FIELDS_EA" "$FIELDS_AE"; build control-a; swap $BOOK "$FIELDS_AE" "$FIELDS_EA"
echo '== control B: SeqMap::default via IndexMap::with_hasher (as in RE-001-node115-state-json-readers)'
swap $EXCH "$DEF_NEW" "$DEF_OLD"; build control-b; swap $EXCH "$DEF_OLD" "$DEF_NEW"
echo '== saved packet against the fresh packet build'
python3 $P/census.py --verify --rebuild "$OUT/packet-objs"
