#!/bin/sh
# RE-010-node115-set-sub-deployers-adapter: run the #115 adapter 0x29467e0 from its
# entry on raw 11 (setSubDeployers) in tools/x86_115.py, once with the dispatcher
# call at 0x294767d hooked (records.tsv) and once with the dispatcher and its
# bodies run from their bytes (the 29 records of the action packet's oracle.tsv
# must come back unchanged). Run from the repository root. Only the offline
# interpreter runs; the captured node never does.
set -eu
packet=research/work-items/RE-010-node115-set-sub-deployers-adapter
sha256sum artifacts/node/115/hl-node
python3 --version
python3 -c 'import capstone; print("capstone", capstone.__version__)'
python3 "$packet/verify.py" --target artifacts/node/115/hl-node
if python3 "$packet/verify.py" --target "$packet/replay.sh" > /dev/null 2>&1; then
    echo 'digest control not detected'; exit 1
fi
echo 'digest control: verify.py refuses another input'
