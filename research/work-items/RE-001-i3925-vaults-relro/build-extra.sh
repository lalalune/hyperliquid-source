#!/usr/bin/env bash
# Build the vaults harnesses beyond the six of RE-001-i3925-vaults-rodata-literals/build.sh.
# Usage: build.sh <out dir> (same out dir as the literals build.sh). rustc/cargo 1.95.0, offline.
set -eu
export CARGO_INCREMENTAL=0
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=-Csave-temps
out=${1:?pass an output directory}
mkdir -p "$out"
for p in RE-001-i3925-lower-subaccount-address-ser RE-001-i3925-p01-agent-time-inline RE-001-i3925-p01-delayed-owned-data RE-001-i3925-p01-enum-drop-glue RE-001-i3925-p01-perp-px-check RE-001-i3925-p01-tls-write RE-001-i3925-p01-unit-enum-json-2 RE-001-i3925-p01-unit-enum-json RE-001-i3925-vaults-action-and-subaccount-serialize RE-001-i3925-vaults-btreeset-collect-seq RE-001-i3925-vaults-deposit-iterator RE-001-i3925-vaults-deposit-output-drop RE-001-i3925-vaults-deposit-shares-narrow RE-001-i3925-vaults-holding-value RE-001-i3925-vaults-mode-enum-json RE-001-i3925-vaults-perp-dex-state-json RE-001-i3925-vaults-subaccount-modify-cleanup RE-001-i3925-vaults-subaccount-modify-narrow RE-001-i3925-vaults-vault-drop-glue RE-001-i3925-vaults-vault-rmp-serialize RE-007-node115-vaults-identity-batch-2 RE-007-node115-vaults-identity-batch-3 RE-007-node115-vaults-identity-batch-4 RE-007-node115-vaults-identity-batch-5 RE-007-node115-vaults-identity-batch-6 RE-007-node115-vaults-identity-batch-7 RE-008-alt-vault-oracle-meta; do
  cargo +1.95.0 build --release --locked --offline --target x86_64-unknown-linux-gnu \
    --manifest-path research/work-items/$p/harness/Cargo.toml --target-dir "$out/$p" -j4 >"$out/$p.log" 2>&1 \
    || { echo "build $p failed"; tail -5 "$out/$p.log"; exit 1; }
  echo "$p $(tail -1 "$out/$p.log")"
done
