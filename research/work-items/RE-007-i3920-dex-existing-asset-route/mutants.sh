#!/bin/sh
# Rust mutation controls for tests/dex_existing_asset_route_emulated.rs: each edit
# of a temporary copy of src/dex-registry must fail the replay of the #115 oracle.
set -u
root=$(pwd)
pkt=research/work-items/RE-007-i3920-dex-existing-asset-route
tmp=$(mktemp -d "$root/work/i3920-mut.XXXXXX")
while IFS='|' read -r file spec; do
  [ -z "$file" ] && continue
  rm -rf "$tmp/src"; mkdir -p "$tmp/src"
  cp -r "$root/src/dex-registry" "$root/src/node115-date-time-display" "$root/src/node115-hip3-disabled-record" "$root/src/node115-hip3-disabled-state-codec" "$tmp/src/"
  mkdir -p "$tmp/$pkt"
  cp "$root/$pkt/oracle.tsv" "$tmp/$pkt/"
  sed -i "$spec" "$tmp/src/dex-registry/src/$file"
  if cmp -s "$root/src/dex-registry/src/$file" "$tmp/src/dex-registry/src/$file"; then echo "MUTANT NOT APPLIED: $file $spec"; exit 1; fi
  if (cd "$tmp" && CARGO_TARGET_DIR="$root/work/target-mut" cargo test --offline --locked -q --manifest-path src/dex-registry/Cargo.toml --test dex_existing_asset_route_emulated >"$tmp/log" 2>&1); then
    echo "MUTANT SURVIVED: $file $spec"; exit 1
  fi
  echo "killed: $file $spec -> $(grep -m1 -o "panicked at [^ ]*" "$tmp/log")"
  grep -m1 -E "^  left|^(assertion|.*step [0-9]+)" "$tmp/log"
done <<'LIST'
registry/admission.rs|s/let limit = \[15, 100, 100, 150\]/let limit = [16, 100, 100, 150]/
registry/admission.rs|s/let limit = \[15, 100, 100, 150\]/let limit = [15, 100, 100, 149]/
registry/admission.rs|s/if count >= \*limit {/if count > *limit {/
registry/asset.rs|s/if self.records.iter().any(|r| r.name == record.name) {/if false {/
registry/asset.rs|s/^        self.records.pop();/        \/\/ rollback removed/
registry.rs|s/apply(asset, self.get_mut(pdi).map_err(Registry)?, checked)?;/apply(asset, self.get_mut(Pdi(pdi.0 - 1)).map_err(Registry)?, checked)?;/
LIST
rm -rf "$tmp"
