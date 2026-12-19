#!/bin/sh
# Rust mutation controls for tests/dex_creation_limits_emulated.rs: each edit
# of a temporary copy of src/dex-registry/src/registry.rs must fail the replay.
set -u
root=$(pwd)
tmp=$(mktemp -d "$root/work/i3920-mut.XXXXXX")
for spec in \
  's/input.perp_count >= 2000/input.perp_count > 2000/' \
  's/state.disabled_state != DisabledState::M \&\& schema.deployer == \*deployer/schema.deployer == *deployer/' \
  's/if name == "spot"/if name == "spt"/' \
  's/if !(1..=50).contains(\&input.full_name.len())/if !(0..=50).contains(\&input.full_name.len())/' \
  's/if input.perp_count != self.len()/if input.perp_count < self.len()/'
do
  rm -rf "$tmp/src"; mkdir -p "$tmp/src"
  cp -r "$root/src/dex-registry" "$root/src/node115-date-time-display" "$root/src/node115-hip3-disabled-record" "$root/src/node115-hip3-disabled-state-codec" "$tmp/src/"
  mkdir -p "$tmp/research/work-items/RE-007-i3920-dex-creation-limits"
  cp "$root/research/work-items/RE-007-i3920-dex-creation-limits/oracle.tsv" "$tmp/research/work-items/RE-007-i3920-dex-creation-limits/"
  sed -i "$spec" "$tmp/src/dex-registry/src/registry.rs"
  if cmp -s "$root/src/dex-registry/src/registry.rs" "$tmp/src/dex-registry/src/registry.rs"; then echo "MUTANT NOT APPLIED: $spec"; exit 1; fi
  if (cd "$tmp" && CARGO_TARGET_DIR="$root/work/target-mut" cargo test --offline --locked -q --manifest-path src/dex-registry/Cargo.toml --test dex_creation_limits_emulated >"$tmp/log" 2>&1); then
    echo "MUTANT SURVIVED: $spec"; exit 1
  fi
  echo "killed: $spec -> $(grep -m1 -o "panicked at [^ ]*\|assertion.*" "$tmp/log" | head -1)"; grep -m1 "^  left\|^  right\|: (" "$tmp/log" | head -2
done
rm -rf "$tmp"
