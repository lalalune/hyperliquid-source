#!/bin/bash
# levelkey.sh NAME EDIT [UNITS]: build the state harness with a Python edit of book.rs (EDIT = file, or "none"),
# the library at UNITS codegen units if given, then first-diff.py for the L1Map MessagePack map readers 0x5990340,
# 0x5980c10 (shape 980) and 0x5984e20, 0x5982040 (shape 889). Run at the repository root; the copy and the target
# folder are removed afterwards.
set -euo pipefail
n=$1; e=$2; u=${3:-}
p=research/work-items/RE-008-fam-a-order-decoders; c=research/work-items/zz-levelkey-$n; o=$PWD/work/levelkey/target-$n
rm -rf "$c" "$o"; mkdir -p "$c" work/levelkey
cp -R "$p/state" "$p/build.sh" "$c/"
[ "$e" = none ] || python3 - "$c/state/l/src/book.rs" "$e" <<'PY'
import sys
s = open(sys.argv[1]).read(); exec(open(sys.argv[2]).read()); open(sys.argv[1], 'w').write(s)
PY
ca=; [ -z "$u" ] || ca="--config profile.release.package.fam_a_decode.codegen-units=$u"
d=$(CARGO_ARGS="$ca" JOBS=${JOBS:-5} LOG=$PWD/work/levelkey/$n.build.log "$c/build.sh" state "$o")
k='Rows<.*, fam_a_decode::book::Level<.*visit_map::<&mut rmp_serde'
for a in 5990340 5980c10; do python3 -B "$p/lane-a/first-diff.py" "$d" $a "$k" 8; done
for a in 5984e20 5982040; do python3 -B "$p/lane-a/first-diff.py" "$d" $a 'Rows<.*visit_map::<&mut rmp_serde' 8; done
rm -rf "$c" "$o"
