#!/bin/sh
# Rust mutation controls for the dispatcher replay: each edit of a temporary
# copy of one crate (src/dex-registry or src/hl-node; the other crates are
# linked, not copied) must fail its replay of dispatch.tsv.
set -u
root=$(pwd)
tmp=$(mktemp -d "$root/work/i3920-mut.XXXXXX")
mkdir -p "$tmp/src"
ln -s "$root/research" "$tmp/research"
while IFS='|' read -r crate file test spec; do
  [ -z "$crate" ] && continue
  for d in "$root"/src/*; do
    name=$(basename "$d")
    rm -rf "$tmp/src/$name"
    if [ "$name" = "$crate" ]; then
      mkdir -p "$tmp/src/$name"
      (cd "$d" && tar cf - --exclude=./target .) | (cd "$tmp/src/$name" && tar xf -)
    else
      ln -s "$d" "$tmp/src/$name"
    fi
  done
  sed -i "$spec" "$tmp/$file"
  if cmp -s "$root/$file" "$tmp/$file"; then echo "MUTANT NOT APPLIED: $spec"; exit 1; fi
  if (cd "$tmp/src/$crate" && CARGO_TARGET_DIR="$root/work/target-mut" cargo test --offline --locked -q $test >"$tmp/log" 2>&1); then
    echo "MUTANT SURVIVED: $spec"; exit 1
  fi
  echo "killed ($crate): $spec -> $(grep -m1 -o "panicked at [^ ]*" "$tmp/log")"
done <<'LIST'
dex-registry|src/dex-registry/src/registry.rs|--test register_asset_dispatch_emulated|s/        0 => Some(image_byte.wrapping_add(image_byte)),/        0 => Some(image_byte),/
dex-registry|src/dex-registry/src/registry.rs|--test register_asset_dispatch_emulated|s/        1 => Some(image_byte),/        1 => Some(image_byte.wrapping_add(image_byte)),/
dex-registry|src/dex-registry/src/registry.rs|--test register_asset_dispatch_emulated|s/                    Self::require_enabled(state.disabled_state)?;/                    let _ = state.disabled_state;/
dex-registry|src/dex-registry/src/registry.rs|--test register_asset_dispatch_emulated|s/                    self.authorize_hip3_action(pdi, Hip3DeployAction::RegisterAsset, caller)?;/                    self.authorize_hip3_action(pdi, Hip3DeployAction::SetOracle, caller)?;/
dex-registry|src/dex-registry/src/registry.rs|--test register_asset_dispatch_emulated|s/                (AssetRegistrationRoute::Existing(pdi), schema.deployer)/                (AssetRegistrationRoute::Existing(pdi), *caller)/
hl-node|src/hl-node/src/register_asset_fee.rs|--lib register_asset_fee::tests::dispatcher|s/    if token >= spot.tokens.len() {/    if token > spot.tokens.len() {/
hl-node|src/hl-node/src/register_asset_fee.rs|--lib register_asset_fee::tests::dispatcher|s/filter(|\&hold| hold <= balance.total)/filter(|\&hold| hold < balance.total)/
LIST
rm -rf "$tmp"
