#!/bin/sh
# Rust mutation controls for tests/dex_creation_success_emulated.rs: each edit
# of a temporary copy of src/dex-registry/src/registry.rs must fail the replay.
set -u
root=$(pwd)
pkt=research/work-items/RE-007-i3920-dex-creation-success
tmp=$(mktemp -d "$root/work/i3920-mut.XXXXXX")
for spec in \
  's/ss: (flag_4d \& 1 != 0).then/ss: (flag_4d \& 1 == 0).then/' \
  's/last_settlement_time: EPOCH,/last_settlement_time: deploy_time,/' \
  's/            disabled_state: 0,/            disabled_state: 1,/' \
  's/sub_deployers.grant(Hip3DeployAction::SetOracle, updater)/sub_deployers.grant(Hip3DeployAction::Hip3StarSetOracle, updater)/' \
  's/pdi: Pdi(input.perp_count),/pdi: Pdi(input.perp_count + 1),/'
do
  rm -rf "$tmp/src"; mkdir -p "$tmp/src"
  cp -r "$root/src/dex-registry" "$root/src/node115-date-time-display" "$root/src/node115-hip3-disabled-record" "$root/src/node115-hip3-disabled-state-codec" "$tmp/src/"
  mkdir -p "$tmp/$pkt"
  cp "$root/$pkt/oracle.tsv" "$tmp/$pkt/"
  sed -i "$spec" "$tmp/src/dex-registry/src/registry.rs"
  if cmp -s "$root/src/dex-registry/src/registry.rs" "$tmp/src/dex-registry/src/registry.rs"; then echo "MUTANT NOT APPLIED: $spec"; exit 1; fi
  if (cd "$tmp" && CARGO_TARGET_DIR="$root/work/target-mut" cargo test --offline --locked -q --manifest-path src/dex-registry/Cargo.toml --test dex_creation_success_emulated >"$tmp/log" 2>&1); then
    echo "MUTANT SURVIVED: $spec"; exit 1
  fi
  echo "killed: $spec -> $(grep -m1 -o "panicked at [^ ]*\|assertion.*" "$tmp/log" | head -1)"; grep -m1 "^  left\|^  right\|: (" "$tmp/log" | head -2
done
rm -rf "$tmp"
