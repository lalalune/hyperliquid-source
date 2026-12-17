set -euo pipefail
p=$(dirname "$0")
w=work/ex-frontier
s=src/node115-funding-settlement-user
mkdir -p "$w"
rustc -Vv
python3 -V
objdump --version | head -1
sha256sum "$s"/{Cargo.lock,lib.rs} "$p"/{check.sh,compare.rs,probe.py,../settlement.py}
python3 -B "$p/probe.py" | tee "$w/probe"
grep '^[0-4] ' "$w/probe" >"$w/target"
test "$(wc -l <"$w/target")" = 200
for opt in 0 3; do
    rustc --edition 2021 --crate-type rlib -Copt-level=$opt --crate-name settlement "$s/lib.rs" -o "$w/libsettlement.rlib"
    rustc --edition 2021 -Copt-level=$opt --extern settlement="$w/libsettlement.rlib" "$p/compare.rs" -o "$w/compare"
    "$w/compare" >"$w/$opt.rows"
    cmp "$w/target" "$w/$opt.rows"
done
sha256sum "$w"/{target,0.rows,3.rows}
for pair in 391419a:391419f 42054ff:420550d 420561d:4205676 4205754:42057a0 42059f4:4205a11 4205a90:4205ae1 4205d82:4205da8; do
    objdump -w -Mintel -d --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node
done
