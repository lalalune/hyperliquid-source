#!/bin/bash
# Usage (from the repository root): bash research/work-items/RE-012-node115-ip-overrides-reader-p02/rebuild.sh OUTDIR
# Builds the packet harness and the negative control, prints the reader sizes, rechecks the saved packet and its callees.
set -euo pipefail
P=research/work-items/RE-012-node115-ip-overrides-reader-p02
OUT=$(realpath -m "${1:?usage: rebuild.sh OUTDIR}")
READER='any_inner::<<ip_overrides::IpOverrides as serde_core::de::Deserialize>::deserialize::__Visitor>'
sizes() {
  nm -S -C "$1/release/ip_overrides" | grep -F -e "$READER" -e 'any_num::<' | grep -E 'IpOverrides|BoolVisitor' \
    | awk '{printf "size %d  %s\n", strtonum("0x"$2), substr($0, index($0,$4), 150)}' | sort -k3
}
echo '== packet build: lib crate + bin crate, thin LTO, -C llvm-args=-import-instr-limit=70'
python3 $P/run.py --build "$OUT/packet" 2>&1 | grep -E '^ *(Finished|error)' || true
sizes "$OUT/packet"
echo '== saved packet against the fresh packet build'
python3 $P/run.py --verify --rebuild "$OUT/packet/release/deps"
echo '== callees of the saved windows (target FDE length against harness symbol size)'
python3 $P/callees.py "$OUT/packet/release/deps"
echo '== control: the same source without -import-instr-limit=70'
python3 $P/run.py --build "$OUT/control" --control 2>&1 | grep -E '^ *(Finished|error)' || true
sizes "$OUT/control"
python3 $P/run.py --verify --rebuild "$OUT/control/release/deps" || echo 'control: saved windows not reproduced (expected)'
