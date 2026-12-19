#!/bin/sh
# Rust mutation controls for src/hl-node/src/register_asset_fee.rs: each edit of a
# temporary copy of src/hl-node (other crates linked, not copied) must fail the
# replay of the #115 oracle.
set -u
root=$(pwd)
pkt=research/work-items/RE-007-i3920-register-asset-transfer
tmp=$(mktemp -d "$root/work/i3920-mut.XXXXXX")
mkdir -p "$tmp/src"
for d in "$root"/src/*; do
  [ "$(basename "$d")" = hl-node ] || ln -s "$d" "$tmp/src/$(basename "$d")"
done
ln -s "$root/research" "$tmp/research"
file=src/hl-node/src/register_asset_fee.rs
while IFS='|' read -r spec; do
  [ -z "$spec" ] && continue
  rm -rf "$tmp/src/hl-node"
  mkdir -p "$tmp/src/hl-node"
  (cd "$root/src/hl-node" && tar cf - --exclude=./target .) | (cd "$tmp/src/hl-node" && tar xf -)
  sed -i "$spec" "$tmp/$file"
  if cmp -s "$root/$file" "$tmp/$file"; then echo "MUTANT NOT APPLIED: $spec"; exit 1; fi
  if (cd "$tmp/src/hl-node" && CARGO_TARGET_DIR="$root/work/target-mut" cargo test --offline --locked -q --lib registration_fee_transfer_matches_node115 >"$tmp/log" 2>&1); then
    echo "MUTANT SURVIVED: $spec"; exit 1
  fi
  echo "killed: $spec -> $(grep -m1 -o "panicked at [^ ]*" "$tmp/log")"
done <<'LIST'
s/    if token >= spot.tokens.len() {/    if token > spot.tokens.len() {/
s/    if price != 0 {/    if true {/
s/        let balance = row.entry(token).or_default();/        let Some(balance) = row.get_mut(\&token) else { return Err(TAG_REGISTRATION_UNPAID) };/
s/filter(|\&hold| hold <= balance.total)/filter(|\&hold| hold < balance.total)/
s/    if let (Some(context), false) = (context, reserve) {/    if let (Some(context), true) = (context, reserve) {/
s/        .apply_delta(token, true, price, false, |_| None)/        .apply_delta(token, true, price, true, |_| None)/
s/    \*fees = fees.saturating_add(price);/    *fees = fees.wrapping_add(price);/
s/    let token_name = if token == 0 { "USDC".to_owned() } else { spec.name.clone() };/    let token_name = spec.name.clone();/
s/10f64.powi(i32::from(spec.wei_decimals))/10f64.powi(i32::from(spec.sz_decimals))/
LIST
rm -rf "$tmp"
