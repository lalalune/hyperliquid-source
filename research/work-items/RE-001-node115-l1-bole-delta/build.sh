#!/usr/bin/env bash
set -eu
here=$(dirname "$0")
out=$1
mkdir "$out"
leg=research/work-items/RE-010-node115-exchange-three-bodies/leg.rs
report=research/work-items/RE-010-node115-exchange-utilization/report.rs
flags=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1
       --crate-type=rlib -Adead_code --out-dir "$out" --remap-path-prefix="$out=probe")
rustc "${flags[@]}" "$report"
cat "$leg" "$here/reserve.rs" > "$out/reserve.rs"
rustc "${flags[@]}" "$out/reserve.rs" --extern report="$out/libreport.rlib" --emit=link,obj
cat "$leg" "$here/guard.rs" > "$out/guard.rs"
for model in guard reverse strict floor reversed_cmp; do
    case $model in
        reverse) sed 's/if decrease/if !decrease/' "$out/guard.rs" > "$out/$model.rs";;
        strict) sed 's/previous > current/previous >= current/' "$out/guard.rs" > "$out/$model.rs";;
        floor) sed 's/index, SCALE, borrow/index, SCALE, false/' "$out/guard.rs" > "$out/$model.rs";;
        reversed_cmp) sed 's/previous > current/current < previous/' "$out/guard.rs" > "$out/$model.rs";;
    esac
    rustc "${flags[@]}" "$out/$model.rs" -L "$out" --extern reserve="$out/libreserve.rlib" --emit=obj
done
sed '/^    #\[inline(always)\]$/{N; /fn inner/s/.*\n//; P; D;}; s/let (d, s) = pair(r)?;/let debt = mul_div(r[8], r[11], SCALE, true); let supply = mul_div(r[12], r[15], SCALE, false); let (d, s) = (debt?, supply?);/' "$out/reserve.rs" >"$out/separate.rs"
rustc "${flags[@]}" "$out/separate.rs" --extern report="$out/libreport.rlib" --emit=obj
