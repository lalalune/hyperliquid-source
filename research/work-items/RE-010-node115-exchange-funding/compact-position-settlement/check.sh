set -euo pipefail
p=$(dirname "$0")
w=work/ex-compact-settlement
s=src/node115-funding-settlement-user
mkdir -p "$w"
rustc -Vv
python3 -V
objdump --version | head -1
sha256sum "$s"/{Cargo.lock,lib.rs} "$p"/{check.sh,compare.rs,probe.py,../settlement.py}
python3 -B "$p/probe.py" | tee "$w/probe"
grep '^[0-4] ' "$w/probe" >"$w/target"
awk '{for(i=1;i<=2+$2;i++)printf "%s%s",$i,(i==2+$2?"\n":" ")}' "$w/target" >"$w/inputs"
test "$(wc -l <"$w/inputs")" = 145
for opt in 0 3; do
    rustc --edition 2021 --crate-type rlib -Copt-level=$opt --crate-name settlement "$s/lib.rs" -o "$w/libsettlement.rlib"
    rustc --edition 2021 -Copt-level=$opt --extern settlement="$w/libsettlement.rlib" "$p/compare.rs" -o "$w/compare"
    "$w/compare" <"$w/inputs" >"$w/$opt.rows"
    cmp "$w/target" "$w/$opt.rows"
done
sha256sum "$w"/{target,0.rows,3.rows}
for pair in 391419a:391419f 42053dc:4205439 42054fa:420551c 45050e0:4505125 4205be2:4205bf3 4205c51:4205cae; do
    objdump -w -Mintel -d --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node
done
