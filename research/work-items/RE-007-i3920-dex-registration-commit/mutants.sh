#!/bin/sh
# Rust mutation controls for tests/dex_registration_commit_emulated.rs: each edit
# of a temporary copy of src/dex-registry must fail the replay of the #115 oracle.
set -u
root=$(pwd)
pkt=research/work-items/RE-007-i3920-dex-registration-commit
tmp=$(mktemp -d "$root/work/i3920-mut.XXXXXX")
while IFS='|' read -r file spec; do
  [ -z "$file" ] && continue
  rm -rf "$tmp/src"; mkdir -p "$tmp/src"
  cp -r "$root/src/dex-registry" "$root/src/node115-date-time-display" "$root/src/node115-hip3-disabled-record" "$root/src/node115-hip3-disabled-state-codec" "$tmp/src/"
  mkdir -p "$tmp/$pkt"
  cp "$root/$pkt/oracle.tsv" "$tmp/$pkt/"
  sed -i "$spec" "$tmp/src/dex-registry/src/$file"
  if cmp -s "$root/src/dex-registry/src/$file" "$tmp/src/dex-registry/src/$file"; then echo "MUTANT NOT APPLIED: $file $spec"; exit 1; fi
  if (cd "$tmp" && CARGO_TARGET_DIR="$root/work/target-mut" cargo test --offline --locked -q --manifest-path src/dex-registry/Cargo.toml --test dex_registration_commit_emulated >"$tmp/log" 2>&1); then
    echo "MUTANT SURVIVED: $file $spec"; exit 1
  fi
  echo "killed: $file $spec -> $(grep -m1 -o "panicked at [^ ]*" "$tmp/log")"
  grep -m1 "^  left" "$tmp/log"
done <<'LIST'
registry/admission.rs|s/const MAX_SUFFIX_BYTES: usize = 9;/const MAX_SUFFIX_BYTES: usize = 10;/
registry/asset.rs|s/if record.decimals > 6 {/if record.decimals > 7 {/
registry/asset.rs|s/if record.key >= 50 \&\& !contains_key/if record.key >= 49 \&\& !contains_key/
registry/decimal.rs|s/(twice == divisor \&\& whole % 2 == 1)/(twice == divisor \&\& whole % 2 == 0)/
registry/decimal.rs|s/(1..=0x7fff_ffff_ffff_fffe)/(1..=0x7fff_ffff_ffff_ffff_u64 as u128)/
registry/oracle.rs|s/initial.stamp = \[0x1a, 0x40, 0xf6,/initial.stamp = [0x1b, 0x40, 0xf6,/
registry/oracle.rs|s/map.insert(id, checked\[1\]);/map.insert(id, checked[0]);/
registry/oracle.rs|s/tables: MarginTables::Flat(\[(50, ())\].into()),/tables: MarginTables::Flat([(51, ())].into()),/
registry.rs|s/                word_108: applied\[1\],/                word_108: applied[0],/
LIST
rm -rf "$tmp"
