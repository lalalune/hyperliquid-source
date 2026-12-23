#!/bin/bash
# Linux x86-64. Run from the repository root. No final link or execution.
set -eu
p=research/work-items/RE-010-node115-i3919-pair-b
w=work/i3919-pair-b
mkdir -p "$w"
export TMPDIR="$PWD/$w" LC_ALL=C PYTHONDONTWRITEBYTECODE=1
echo 'RE-010-node115-i3919-pair-b #3919 exchange'
echo "bash $p/replay.sh"
uname -sm
set -x
sha256sum artifacts/node/115/hl-node
rustc +1.95.0 -Vv
python3 -V
objdump --version | head -1
for pass in a b; do
    rustc +1.95.0 --edition=2021 --crate-type=rlib --crate-name=node115_first_party_byte_census \
        -C opt-level=3 -C overflow-checks=yes -C codegen-units=1 --emit=obj \
        -o "$w/$pass.o" src/node115-first-party-byte-census/src/lib.rs
done
cmp "$w/a.o" "$w/b.o"
sha256sum "$w/a.o" "$w/b.o"
python3 -B "$p/verify.py" "$w/a.o" "$w/tables.bin" > "$w/records.json"
sha256sum "$w/records.json" "$w/tables.bin"
cmp "$w/tables.bin" "$p/tables.bin"
cmp "$w/records.json" "$p/records.json"
set +x
echo 'PASS two identical objects and byte-for-byte records and table replay'
python3 -B - "$w/records.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
for v in r['records']:
    print(v['pc'], v['fde_va'], v['unique_table'], 'rejected', v['rejected'])
print(r['result'])
PY
