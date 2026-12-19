#!/bin/sh
# Rust mutation controls for tests/register_asset_charge_emulated.rs: each edit
# of a temporary copy of src/dex-registry must fail the replay of the #115 oracle.
set -u
root=$(pwd)
pkt=research/work-items/RE-007-i3920-register-asset-charge
tmp=$(mktemp -d "$root/work/i3920-mut.XXXXXX")
while IFS='|' read -r file spec; do
  [ -z "$file" ] && continue
  rm -rf "$tmp/src"; mkdir -p "$tmp/src"
  cp -r "$root/src/dex-registry" "$root/src/node115-date-time-display" "$root/src/node115-hip3-disabled-record" "$root/src/node115-hip3-disabled-state-codec" "$tmp/src/"
  mkdir -p "$tmp/$pkt"
  cp "$root/$pkt/oracle.tsv" "$tmp/$pkt/"
  sed -i "$spec" "$tmp/src/dex-registry/src/$file"
  if cmp -s "$root/src/dex-registry/src/$file" "$tmp/src/dex-registry/src/$file"; then echo "MUTANT NOT APPLIED: $file $spec"; exit 1; fi
  if (cd "$tmp" && CARGO_TARGET_DIR="$root/work/target-mut" cargo test --offline --locked -q --manifest-path src/dex-registry/Cargo.toml --test register_asset_charge_emulated register_asset_charge_matches_node115 >"$tmp/log" 2>&1); then
    echo "MUTANT SURVIVED: $file $spec"; exit 1
  fi
  echo "killed: $file $spec -> $(grep -m1 -o "panicked at [^ ]*" "$tmp/log")"
done <<'LIST'
registry.rs|s/        Some(needed) => needed <= total,/        Some(needed) => needed < total,/
registry.rs|s/    match hold.checked_add(price) {/    match Some(hold.wrapping_add(price)) {/
registry.rs|s/        None => (0, 0),/        None => (u64::MAX, 0),/
registry.rs|s/                Ok(Some((context.price, context.token)))/                Ok(Some((context.price, 0)))/
registry.rs|s/            RegistrationFee::Charge { priced: true, .. } if context.tag as u8 != 0 => {/            RegistrationFee::Charge { priced: true, .. } if context.tag == 1 => {/
registry.rs|s/            RegistrationFee::Charge { priced: true, .. } if context.tag as u8 != 0 => {/            RegistrationFee::Charge { priced: true, .. } if false => {/
registry.rs|s/        state.n_reserve_deployments_used = state.n_reserve_deployments_used.saturating_add(1);/        state.n_reserve_deployments_used = state.n_reserve_deployments_used.saturating_add(2);/
LIST
rm -rf "$tmp"
