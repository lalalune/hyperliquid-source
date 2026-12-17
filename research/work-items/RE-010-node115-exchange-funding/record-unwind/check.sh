set -euo pipefail
p=$(dirname "$0")
w=work/exgrow
s=src/node115-funding-settlement-user
mkdir -p "$w"
rustc -Vv
python3 -V
objdump --version | head -1
sha256sum "$s"/{Cargo.lock,lib.rs} "$p"/{check.sh,compare.rs,probe.py,../settlement.py}
python3 -B "$p/probe.py" | tee "$w/probe"
grep '^[0-4] ' "$w/probe" >"$w/target"
test "$(wc -l <"$w/target")" = 20
for opt in 0 3; do
    rustc --edition 2021 --crate-type rlib -Copt-level=$opt --crate-name settlement "$s/lib.rs" -o "$w/libsettlement.rlib"
    rustc --edition 2021 -Copt-level=$opt --extern settlement="$w/libsettlement.rlib" "$p/compare.rs" -o "$w/compare"
    "$w/compare" >"$w/$opt.rows"
    cmp "$w/target" "$w/$opt.rows"
done
sha256sum "$w"/{target,0.rows,3.rows}
for pair in 391419a:391419f 42057e0:42057e6 43bc2f0:43bc354 4205d82:4205dde 635de30:635de49 63f0a50:63f0a60; do
    objdump -w -Mintel -d --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node
done
rustc --edition 2021 -O --crate-type=rlib --crate-name settlement "$s/lib.rs" --emit=obj -o "$w/settle.o"
nm -S "$w/settle.o" | grep grow_one
objdump -dr -Mintel "$w/settle.o" | grep -B10 rust_dealloc
