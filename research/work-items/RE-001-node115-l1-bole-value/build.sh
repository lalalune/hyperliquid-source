set -eu
p=$(dirname "$0")
out=$1
mkdir "$out"
items=research/work-items
flags=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=4 -Cllvm-args=-import-instr-limit=50 --crate-type=rlib -Adead_code --out-dir "$out" --remap-path-prefix="$out=probe")
rustc "${flags[@]}" "$items/RE-010-node115-exchange-utilization/report.rs"
rustc "${flags[@]}" "$items/RE-010-node115-claim-settlement/native.rs" --emit=link,obj
cat "$items/RE-010-node115-exchange-three-bodies/leg.rs" "$p/account.rs" >"$out/account.rs"
rustc "${flags[@]}" "$out/account.rs" --extern report="$out/libreport.rlib" --extern native="$out/libnative.rlib" --emit=obj
for i in 0 1 2; do
    sed "s/debt > v.weights\[$i\]/debt >= v.weights[$i]/" "$out/account.rs" >"$out/edge$i.rs"
    rustc "${flags[@]}" "$out/edge$i.rs" --extern report="$out/libreport.rlib" --extern native="$out/libnative.rlib" --emit=obj
done
