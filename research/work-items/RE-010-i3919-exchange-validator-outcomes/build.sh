#!/usr/bin/env bash
set -eu
prior=research/work-items/RE-010-i3919-exchange-vote-outcomes
orig=research/work-items/RE-001-i3912-outcome-deploy-clone/probe
out=$1
deps=$out/cache/release/deps
RUSTFLAGS=-Csave-temps cargo +1.95.0 build -j 4 --quiet --offline --release --locked --lib \
    --manifest-path "$orig/Cargo.toml" --target-dir "$out/cache"
dir=$out/nested
mkdir -p "$dir"
cp "$orig/src/l1_map.rs" "$dir/"
sed -E 's/UnvalidatedCollection<Vec<SetSubDeployerInput>>/DeploymentRows/;s/UnvalidatedCollection<Vec<(NameAndDescription|Template|TemplateInstance)>>/UnvalidatedCollection<Rows<\1>>/g' \
    "$orig/src/action.rs" >"$dir/action.rs"
cat "$prior/rows.rs" >>"$dir/action.rs"
sed -e 's/use action::{.*};/use action::ValidatorL1VoteAction;/' -e '/^pub fn keep()/,$d' "$orig/src/lib.rs" >"$dir/lib.rs"
cat >>"$dir/lib.rs" <<'RS'
pub fn keep() {
    use action::{Rows, Template, TemplateInstance, NameAndDescription};
    black_box(Rows::<Template>::clone as *const ());
    black_box(Rows::<NameAndDescription>::clone as *const ());
    black_box(Rows::<TemplateInstance>::clone as *const ());
    clones! { ValidatorL1VoteAction; }
}
RS
flags=(+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=3 -Ldependency="$deps")
rustc "${flags[@]}" --crate-name vote_clones --crate-type=lib --out-dir "$dir" \
    --extern base_types="$(echo "$deps"/libbase_types-*.rlib)" \
    --extern tikv_jemallocator="$(echo "$deps"/libtikv_jemallocator-*.rlib)" "$dir/lib.rs"
rustc "${flags[@]}" --crate-name probe -Clto=thin -Csave-temps --out-dir "$dir" \
    --extern vote_clones="$dir/libvote_clones.rlib" "$orig/src/bin/vote_clones_probe.rs"
