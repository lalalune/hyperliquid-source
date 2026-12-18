set -eu
root=work/i75pretty
base=research/work-items/RE-006-node115-orderbook-twap-writers
for run in first repeat; do
    for market in Perp Spot; do
        folder="$root/$run-$market"
        mkdir -p "$folder"
        cp -R "$base/harness" "$folder/"
        sed -i 's|../../RE-012-|../../../../research/work-items/RE-012-|g' "$folder/harness/Cargo.toml"
    done
done
bash research/work-items/RE-001-node115-residual-twap-json/states.sh "$root"
p=research/work-items/RE-001-node115-residual-twap-json
for f in build orders slices; do bash "$p/$f.sh" work/i75orders; done
