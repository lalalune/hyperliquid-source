#!/bin/sh
# Rust mutation controls for tests/register_asset_handler_emulated.rs: each edit
# of a temporary copy of src/dex-registry must fail the replay of the #115 oracle.
set -u
root=$(pwd)
pkt=research/work-items/RE-007-i3920-register-asset-handler
tmp=$(mktemp -d "$root/work/i3920-mut.XXXXXX")
while IFS='|' read -r file spec; do
  [ -z "$file" ] && continue
  rm -rf "$tmp/src"; mkdir -p "$tmp/src"
  cp -r "$root/src/dex-registry" "$root/src/node115-date-time-display" "$root/src/node115-hip3-disabled-record" "$root/src/node115-hip3-disabled-state-codec" "$tmp/src/"
  mkdir -p "$tmp/$pkt"
  cp "$root/$pkt/oracle.tsv" "$tmp/$pkt/"
  sed -i "$spec" "$tmp/src/dex-registry/src/$file"
  if cmp -s "$root/src/dex-registry/src/$file" "$tmp/src/dex-registry/src/$file"; then echo "MUTANT NOT APPLIED: $file $spec"; exit 1; fi
  if (cd "$tmp" && CARGO_TARGET_DIR="$root/work/target-mut" cargo test --offline --locked -q --manifest-path src/dex-registry/Cargo.toml --test register_asset_handler_emulated >"$tmp/log" 2>&1); then
    echo "MUTANT SURVIVED: $file $spec"; exit 1
  fi
  echo "killed: $file $spec -> $(grep -m1 -o "panicked at [^ ]*" "$tmp/log")"
  grep -m1 -E "^  left|^(assertion|.*: )" "$tmp/log"
done <<'LIST'
registry.rs|s/^pub const FREE_ASSET_COUNT: u64 = 3;/pub const FREE_ASSET_COUNT: u64 = 2;/
registry.rs|s/    7 + assets.saturating_sub(used).saturating_sub(3) \/ 5/    8 + assets.saturating_sub(used).saturating_sub(3) \/ 5/
registry.rs|s/    7 + assets.saturating_sub(used).saturating_sub(3) \/ 5/    7 + assets.saturating_sub(used).saturating_sub(2) \/ 5/
registry.rs|s/            if used >= reserve_deployment_allowance(assets, used) {/            if used > reserve_deployment_allowance(assets, used) {/
registry.rs|s/        if reserve \&\& !free {/        if reserve \&\& !free \&\& self.caller != [0; 20] {/
registry.rs|s/        if exchange_tag == 2 {/        if exchange_tag == 2 \&\& free {/
registry.rs|s/            priced: !(reserve \&\& exchange_tag as u8 != 0),/            priced: true,/
registry.rs|s/        let reserve = word_90 \& 1 != 0 \&\& word_98 == 0;/        let reserve = word_90 != 0 \&\& word_98 == 0;/
LIST
rm -rf "$tmp"
