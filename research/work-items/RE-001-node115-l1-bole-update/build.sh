set -eu
p=$(dirname "$0")
out=$1
mkdir "$out"
flags=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1 --crate-type=rlib -Adead_code --out-dir "$out" --remap-path-prefix="$out=probe")
rustc "${flags[@]}" research/work-items/RE-010-node115-exchange-utilization/report.rs
cat research/work-items/RE-010-node115-exchange-three-bodies/leg.rs "$p/update.rs" > "$out/update.rs"
for k in compact full; do
    if [[ "$k" == full ]]; then sed -i "s/^fn change(/pub fn change(/" "$out/update.rs"; fi
    rustc "${flags[@]}" --cfg "$k" --crate-name "$k" "$out/update.rs" --extern report="$out/libreport.rlib" --emit=obj
done
