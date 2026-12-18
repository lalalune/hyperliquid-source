#!/usr/bin/env bash
# Run at repository root. Build only, no probe execution.
set -eu
here=$(dirname "$0")
orig=research/work-items/RE-001-i3912-outcome-deploy-clone/probe
out=$1
deps=$out/cache/release/deps
RUSTFLAGS=-Csave-temps cargo +1.95.0 build -j 4 --quiet --offline --release --locked --lib \
    --manifest-path "$orig/Cargo.toml" --target-dir "$out/cache"
for units in 9 1; do
    dir=$out/$units
    mkdir -p "$dir"
    cp "$orig/src/"{lib,l1_map}.rs "$dir"
    cat >>"$dir/lib.rs" <<'RS'
#[unsafe(no_mangle)]
pub fn operation(v: &OutcomeDeployOperation) -> OutcomeDeployOperation { v.clone() }
#[unsafe(no_mangle)]
pub fn operation_box(v: &OutcomeDeployOperation) -> Box<OutcomeDeployOperation> { Box::new(v.clone()) }
RS
    sed 's/UnvalidatedCollection<Vec<SetSubDeployerInput>>/DeploymentRows/' \
        "$orig/src/action.rs" >"$dir/action.rs"
    if [ "$units" = 1 ]; then
        sed -i -E 's/UnvalidatedCollection<Vec<(NameAndDescription|Template|TemplateInstance)>>/UnvalidatedCollection<Rows<\1>>/g' "$dir/action.rs"
    fi
    cat "$here/rows.rs" >>"$dir/action.rs"
    flags=(+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units="$units" -Ldependency="$deps")
    rustc "${flags[@]}" --crate-name vote_clones --crate-type=lib --out-dir "$dir" \
        --extern base_types="$(echo "$deps"/libbase_types-*.rlib)" \
        --extern tikv_jemallocator="$(echo "$deps"/libtikv_jemallocator-*.rlib)" "$dir/lib.rs"
    rustc "${flags[@]}" --crate-name probe -Clto=thin -Csave-temps --out-dir "$dir" \
        --extern vote_clones="$dir/libvote_clones.rlib" "$orig/src/bin/vote_clones_probe.rs"
done
