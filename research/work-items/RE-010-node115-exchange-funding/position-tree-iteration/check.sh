set -euo pipefail
p=$(dirname "$0")
w=work/ex-position-tree
mkdir -p "$w"
rustc -Vv
python3 -V
objdump --version | head -1
sha256sum src/node115-funding-settlement-user/{Cargo.lock,lib.rs} "$p"/{positions.rs,compare.rs,probe.py,../settlement.py}
python3 -B "$p/probe.py" | tee "$w/probe"
grep '^[67][15] ' "$w/probe" >"$w/target"
test "$(wc -l <"$w/target")" = 35
rustc --edition 2021 --crate-type rlib -O --crate-name settlement src/node115-funding-settlement-user/lib.rs -o "$w/libsettlement.rlib"
for run in a b; do
    rustc --edition 2021 --crate-type rlib -O --emit=obj="$w/$run.o",link="$w/libpositions.rlib" "$p/positions.rs"
    objcopy --dump-section .text.next_position="$w/$run.bin" "$w/$run.o"
    rustc --edition 2021 -O --extern settlement="$w/libsettlement.rlib" --extern positions="$w/libpositions.rlib" "$p/compare.rs" -o "$w/compare"
    "$w/compare" >"$w/$run.rows"
    cmp "$w/$run.rows" "$w/target"
done
cmp "$w/a.bin" "$w/b.bin"
sha256sum "$w"/{a.bin,b.bin,a.rows,b.rows,target}
nm -S "$w/a.o" | grep next_position
objdump -wdr -Mintel "$w/a.o"
python3 - "$w" <<'PY'
from pathlib import Path
import sys
w = Path(sys.argv[1])
src = (w/'a.bin').read_bytes()
dst = bytes.fromhex(next(line for line in (w/'probe').read_text().splitlines() if line.startswith('target '))[7:])
print('compiler', src.hex())
print('full comparison: source',len(src),'target',len(dst),'equal',src==dst)
assert len(src)==604 and len(dst)==588 and src!=dst
PY
for pair in 42053a4:42053dc 42054fa:420551c 45050e0:450532c; do
    objdump -w -Mintel -d --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node
done
